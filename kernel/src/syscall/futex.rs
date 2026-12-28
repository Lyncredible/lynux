//! futex(2): wait/wake keyed by (address space, user address), or by physical
//! address for process-shared futexes in MAP_SHARED memory (as Linux does).
use super::time::{Deadline, wait_until};
use crate::errno::*;
use crate::sync::SpinLock;
use crate::task::current;
use crate::task::wait::{WaitError, WaitQueue};
use crate::uaccess;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

const FUTEX_WAIT: i32 = 0;
const FUTEX_WAKE: i32 = 1;
const FUTEX_REQUEUE: i32 = 3;
const FUTEX_CMP_REQUEUE: i32 = 4;
const FUTEX_WAKE_OP: i32 = 5;
const FUTEX_WAIT_BITSET: i32 = 9;
const FUTEX_WAKE_BITSET: i32 = 10;
const FUTEX_LOCK_PI: i32 = 6;
const FUTEX_UNLOCK_PI: i32 = 7;
const FUTEX_TRYLOCK_PI: i32 = 8;
const FUTEX_CMP_REQUEUE_PI: i32 = 12;
const FUTEX_WAIT_REQUEUE_PI: i32 = 11;
const FUTEX_LOCK_PI2: i32 = 13;
const FUTEX_PRIVATE_FLAG: i32 = 128;
const FUTEX_CLOCK_REALTIME: i32 = 256;
/// Key space for shared futexes: (SHARED, physical address).
const SHARED: u64 = u64::MAX;

/// One waiter, queued in arrival order. A wake dequeues it and sets `woken`,
/// so each wake reaches exactly one waiter that was queued before it.
struct Waiter {
    woken: AtomicBool,
    bitset: u32,
    wq: WaitQueue,
    /// PI: waiting for the lock (handed over on unlock), and its global tid.
    pi: AtomicBool,
    tid: u32,
    /// FUTEX_WAIT_REQUEUE_PI: the PI futex it may be requeued to.
    target: Option<(u64, u64)>,
    /// Handed the lock by a dying owner: the new owner marks OWNER_DIED.
    died: AtomicBool,
    /// The futex it is queued on; a requeue changes it while holding both
    /// queue locks.
    key: SpinLock<(u64, u64)>,
    /// Of an io_uring request: the first of its futexes woken, which this
    /// is one of.
    first: Option<(Arc<AtomicUsize>, usize)>,
}

impl Waiter {
    /// Dequeued by a wake (with the queue locked).
    fn mark(&self) {
        if let Some((first, i)) = &self.first {
            let _ = first.compare_exchange(NONE, *i, Ordering::AcqRel, Ordering::Relaxed);
        }
        self.woken.store(true, Ordering::Release);
    }
    /// Tell whoever waits, after `mark`, without locks.
    fn rouse(&self) {
        match self.first {
            Some(_) => crate::task::wait::poll_wake(),
            None => self.wq.wake_all(),
        }
    }
}

const NONE: usize = usize::MAX;

struct Futex {
    queue: SpinLock<VecDeque<Arc<Waiter>>>,
    /// PI: the global tid of the owner its waiters wait for (0: none).
    pi_owner: AtomicU32,
}

static FUTEXES: SpinLock<BTreeMap<(u64, u64), Arc<Futex>>> = SpinLock::new(BTreeMap::new());

/// The futex key for `addr`; Linux get_futex_key. A shared key needs the
/// page mapped; private ones are checked when the value is read.
fn key(addr: u64, shared: bool) -> KResult<(u64, u64)> {
    if addr & 3 != 0 {
        return Err(EINVAL);
    }
    let mm = current().mm();
    if shared {
        let mut m = mm.inner.lock();
        let Some(v) = m.find(addr) else {
            return Err(EFAULT);
        };
        let ours = !v.shared();
        m.prefault(addr, 4, false)?;
        if !ours {
            if let Some(e) = crate::mm::paging::get_pte(m.root, addr & !0xfff) {
                return Ok((SHARED, (e & crate::mm::paging::ADDR_MASK) + (addr & 0xfff)));
            }
        }
    } else if addr > crate::mm::paging::USER_TOP - 4 {
        return Err(EFAULT);
    }
    Ok((mm.root(), addr))
}

fn get(k: (u64, u64)) -> Arc<Futex> {
    FUTEXES
        .lock()
        .entry(k)
        .or_insert_with(|| {
            Arc::new(Futex {
                queue: SpinLock::new(VecDeque::new()),
                pi_owner: AtomicU32::new(0),
            })
        })
        .clone()
}

fn gc(k: (u64, u64)) {
    let mut m = FUTEXES.lock();
    // The count first: at 1, nobody has the futex or can get it, so its
    // queue stays empty. The other way round, a waiter could queue between
    // the two checks and be lost.
    if m.get(&k)
        .is_some_and(|f| Arc::strong_count(f) == 1 && f.queue.lock().is_empty())
    {
        m.remove(&k);
    }
}

/// Wake up to `n` waiters whose bitset intersects `bitset`, oldest first.
fn wake_key(k: (u64, u64), n: u32, bitset: u32) -> KResult<u32> {
    let f = match FUTEXES.lock().get(&k) {
        Some(f) => f.clone(),
        None => return Ok(0),
    };
    let mut woken = Vec::new();
    {
        let mut q = f.queue.lock();
        // PI waiters are woken only by unlock or requeue: Linux refuses.
        if q.iter()
            .any(|w| w.pi.load(Ordering::Relaxed) || w.target.is_some())
        {
            return Err(EINVAL);
        }
        let mut i = 0;
        while i < q.len() && (woken.len() as u32) < n {
            if q[i].bitset & bitset != 0 {
                let w = q.remove(i).unwrap();
                w.mark();
                woken.push(w);
            } else {
                i += 1;
            }
        }
    }
    for w in &woken {
        w.rouse();
    }
    drop(f);
    gc(k);
    Ok(woken.len() as u32)
}

/// Wake from kernel context (clear_child_tid).
pub fn wake(addr: u64, n: u32) -> u32 {
    key(addr, true).map_or(0, |k| wake_key(k, n, u32::MAX).unwrap_or(0))
}

/// Remove `me` from whichever queue it is on; whether it was still queued.
fn dequeue(me: &Arc<Waiter>) -> bool {
    loop {
        let k = *me.key.lock();
        let Some(f) = FUTEXES.lock().get(&k).cloned() else {
            return false;
        };
        let mut q = f.queue.lock();
        if *me.key.lock() != k {
            continue; // Requeued meanwhile.
        }
        let before = q.len();
        q.retain(|w| !Arc::ptr_eq(w, me));
        let queued = q.len() != before;
        drop(q);
        drop(f);
        gc(k);
        return queued;
    }
}

/// Wake up to `nr_wake` waiters on `k1` and move up to `nr_requeue` more
/// to `k2`; the number woken plus moved.
fn requeue(k1: (u64, u64), k2: (u64, u64), nr_wake: u32, nr_requeue: u32) -> KResult<u32> {
    let Some(f1) = FUTEXES.lock().get(&k1).cloned() else {
        return Ok(0);
    };
    let f2 = get(k2);
    let mut woken = Vec::new();
    let mut moved = 0;
    {
        let same = Arc::ptr_eq(&f1, &f2);
        // Two queue locks in key order; one when the keys are equal.
        let (mut q1, mut q2) = if same {
            (f1.queue.lock(), None)
        } else if k1 < k2 {
            let a = f1.queue.lock();
            (a, Some(f2.queue.lock()))
        } else {
            let b = f2.queue.lock();
            (f1.queue.lock(), Some(b))
        };
        // Waiters for FUTEX_CMP_REQUEUE_PI: Linux refuses.
        if q1
            .iter()
            .any(|w| w.target.is_some() || w.pi.load(Ordering::Relaxed))
        {
            return Err(EINVAL);
        }
        while woken.len() < nr_wake as usize {
            let Some(w) = q1.pop_front() else { break };
            w.mark();
            woken.push(w);
        }
        while moved < nr_requeue {
            match q2.as_mut() {
                Some(q2) => {
                    let Some(w) = q1.pop_front() else { break };
                    *w.key.lock() = k2;
                    q2.push_back(w);
                }
                // Requeueing onto the same futex keeps the order.
                None if (moved as usize) < q1.len() => {}
                None => break,
            }
            moved += 1;
        }
    }
    for w in &woken {
        w.rouse();
    }
    drop((f1, f2));
    gc(k1);
    gc(k2);
    Ok(woken.len() as u32 + moved)
}

fn waiter(key: (u64, u64), bitset: u32, target: Option<(u64, u64)>) -> Arc<Waiter> {
    Arc::new(Waiter {
        woken: AtomicBool::new(false),
        bitset,
        wq: WaitQueue::new(),
        key: SpinLock::new(key),
        pi: AtomicBool::new(false),
        tid: current().tid(),
        target,
        died: AtomicBool::new(false),
        first: None,
    })
}

/// One futex of a wait: its key, address and expected value.
struct Want {
    key: (u64, u64),
    addr: u64,
    val: u32,
    bitset: u32,
    target: Option<(u64, u64)>,
}

/// The futexes an io_uring request waits for, until dropped.
pub struct Held {
    ws: Vec<Arc<Waiter>>,
    first: Arc<AtomicUsize>,
}

impl Held {
    fn new(wants: &[Want]) -> KResult<Held> {
        let first = Arc::new(AtomicUsize::new(NONE));
        let ws = (wants.iter().enumerate())
            .map(|(i, a)| {
                let mut w = waiter(a.key, a.bitset, None);
                // Not shared yet.
                Arc::get_mut(&mut w).unwrap().first = Some((first.clone(), i));
                w
            })
            .collect();
        let h = Held { ws, first };
        for (w, a) in h.ws.iter().zip(wants) {
            get(a.key).queue.lock().push_back(w.clone());
        }
        // After queueing, so a wake after a change finds us.
        let check = wants
            .iter()
            .try_for_each(|a| match uaccess::read::<u32>(a.addr)? {
                v if v != a.val => Err(EAGAIN),
                _ => Ok(()),
            });
        match check {
            Err(e) if h.stop().is_none() => Err(e),
            _ => Ok(h),
        }
    }

    /// The index of the futex woken first.
    pub fn woken(&self) -> Option<usize> {
        Some(self.first.load(Ordering::Acquire)).filter(|&i| i != NONE)
    }

    /// Wait no longer; the index if a wake came first.
    pub fn stop(&self) -> Option<usize> {
        self.ws.iter().for_each(|w| {
            dequeue(w);
        });
        self.woken()
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Queue on every futex, then check the values, then sleep until one is
/// woken. The index of the last one woken; otherwise EFAULT, EAGAIN,
/// ETIMEDOUT, or EINTR when a signal interrupted the sleep.
fn wait_multi(wants: &[Want], deadline: Option<Deadline>) -> KResult<usize> {
    let ws: Vec<Arc<Waiter>> = wants
        .iter()
        .map(|w| waiter(w.key, w.bitset, w.target))
        .collect();
    // Queue before checking the values, so a wake after a change finds us.
    for (w, a) in ws.iter().zip(wants) {
        get(a.key).queue.lock().push_back(w.clone());
    }
    let check = wants
        .iter()
        .try_for_each(|a| match uaccess::read::<u32>(a.addr) {
            Ok(v) if v != a.val => Err(EAGAIN),
            r => r.map(|_| ()),
        });
    let r = check.and_then(|_| {
        let qs: Vec<&WaitQueue> = ws.iter().map(|w| &w.wq).collect();
        wait_until(&qs, deadline, true, || {
            ws.iter()
                .any(|w| w.woken.load(Ordering::Acquire))
                .then_some(())
        })
        .map_err(|e| match e {
            WaitError::TimedOut => ETIMEDOUT,
            _ => EINTR,
        })
    });
    // Still queued unless a wake took us; a wake that raced with a timeout
    // or signal counts (it was spent on us).
    let mut last = None;
    for (i, w) in ws.iter().enumerate() {
        if !dequeue(w) && w.woken.load(Ordering::Acquire) {
            last = Some(i);
        }
    }
    match (last, r) {
        (Some(i), _) => Ok(i),
        (None, Err(e)) => Err(e),
        (None, Ok(())) => Err(EAGAIN),
    }
}

fn wait(
    addr: u64,
    val: u32,
    deadline: Option<Deadline>,
    shared: bool,
    bitset: u32,
) -> KResult<u64> {
    if bitset == 0 {
        return Err(EINVAL);
    }
    let key = key(addr, shared)?;
    match wait_multi(
        &[Want {
            key,
            addr,
            val,
            bitset,
            target: None,
        }],
        deadline,
    ) {
        Ok(_) => Ok(0),
        // As Linux: untimed waits restart under SA_RESTART; timed ones
        // resume with the same deadline only when no handler runs.
        Err(EINTR) => match deadline {
            None => Err(ERESTARTSYS),
            Some(d) => {
                current().inner.lock().restart = Some(alloc::boxed::Box::new(move || {
                    wait(addr, val, Some(d), shared, bitset)
                }));
                Err(ERESTART_RESTARTBLOCK)
            }
        },
        Err(e) => Err(e),
    }
}

/// Atomically apply `f` to the u32 at user address `addr`; the old value.
fn user_rmw(addr: u64, f: impl Fn(u32) -> u32) -> KResult<u32> {
    if addr & 3 != 0 {
        return Err(EINVAL);
    }
    let mm = current().mm();
    // The page stays mapped while the address space lock is held.
    let mut m = mm.inner.lock();
    m.prefault(addr, 4, true)?;
    let a = unsafe { AtomicU32::from_ptr(addr as *mut u32) };
    let mut old = a.load(Ordering::Relaxed);
    loop {
        match a.compare_exchange_weak(old, f(old), Ordering::SeqCst, Ordering::Relaxed) {
            Ok(_) => return Ok(old),
            Err(v) => old = v,
        }
    }
}

/// A non-PI robust mutex stores the owning TID in its low 30 bits.
/// The pointer's low bit marks PI entries, which have a different protocol.
fn owner_died(entry: u64, offset: u64, tid: u32, pending: bool) -> KResult<()> {
    const WAITERS: u32 = 1 << 31;
    const OWNER_DIED: u32 = 1 << 30;
    const TID: u32 = OWNER_DIED - 1;
    let pi = entry & 1 != 0;
    let addr = (entry & !1).wrapping_add(offset);
    let old = user_rmw(addr, |v| {
        if v & TID == tid {
            (v & WAITERS) | OWNER_DIED
        } else {
            v
        }
    })?;
    // Death during unlock can leave the word cleared but a wake pending.
    // PI waiters get the lock from exit_pi instead.
    if !pi && ((pending && old & TID == 0) || (old & TID == tid && old & WAITERS != 0)) {
        wake(addr, 1);
    }
    Ok(())
}

/// Called while the outgoing address space is still current, on both
/// exit and exec. The list is untrusted and can be circular or fault.
pub fn exit_robust_list() {
    let head = core::mem::take(&mut current().inner.lock().robust_list);
    if head == 0 {
        return;
    }
    let Ok([mut entry, offset, pending]) = uaccess::read::<[u64; 3]>(head) else {
        return;
    };
    let tid = crate::pidns::vnr(current().tid());
    for _ in 0..2048 {
        let ptr = entry & !1;
        if ptr == head {
            break;
        }
        let next = uaccess::read::<u64>(ptr);
        if ptr != pending & !1 && owner_died(entry, offset, tid, false).is_err() {
            return;
        }
        let Ok(link) = next else {
            return;
        };
        entry = link;
    }
    if pending & !1 != 0 {
        let _ = owner_died(pending, offset, tid, true);
    }
}

/// The deadline for a waiting op. FUTEX_WAIT is relative; the others are
/// absolute on CLOCK_MONOTONIC, or CLOCK_REALTIME with the flag (and always
/// for FUTEX_LOCK_PI).
fn timeout(cmd: i32, utime: u64, realtime: bool) -> KResult<Option<Deadline>> {
    if utime == 0 {
        return Ok(None);
    }
    let [s, ns]: [i64; 2] = uaccess::read(utime)?;
    if s < 0 || !(0..1_000_000_000).contains(&ns) {
        return Err(EINVAL);
    }
    let t = (s as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ns as u64);
    let now = crate::arch::time::monotonic_ns();
    Ok(Some(if cmd == FUTEX_WAIT {
        Deadline::Mono(now.saturating_add(t))
    } else if realtime || cmd == FUTEX_LOCK_PI {
        // A wall-clock time: follows clock steps.
        Deadline::Wall(t)
    } else {
        Deadline::Mono(crate::ns::clock_from_ns(1, t))
    }))
}

/// A legacy wake count: a signed int, and as Linux checks it only after
/// each wake, zero or negative still wakes one.
fn nr(v: u32) -> u32 {
    (v as i32).max(1) as u32
}

/// Sign-extend a 12-bit FUTEX_WAKE_OP field.
fn sext12(v: u32) -> i32 {
    ((v << 20) as i32) >> 20
}

pub fn sys_futex(addr: u64, op: i32, val: u32, utime: u64, addr2: u64, val3: u32) -> KResult<u64> {
    let realtime = op & FUTEX_CLOCK_REALTIME != 0;
    let sh = op & FUTEX_PRIVATE_FLAG == 0;
    // Linux's FUTEX_CMD_MASK: every bit but the private and clock flags, so
    // stray high bits make an unknown command (ENOSYS).
    let cmd = op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
    if realtime
        && !matches!(
            cmd,
            FUTEX_WAIT_BITSET | FUTEX_WAIT_REQUEUE_PI | FUTEX_LOCK_PI2
        )
    {
        return Err(ENOSYS);
    }
    let deadline = match cmd {
        FUTEX_WAIT | FUTEX_WAIT_BITSET | FUTEX_LOCK_PI | FUTEX_LOCK_PI2 | FUTEX_WAIT_REQUEUE_PI => {
            timeout(cmd, utime, realtime)?
        }
        _ => None,
    };
    match cmd {
        FUTEX_WAIT => wait(addr, val, deadline, sh, u32::MAX),
        FUTEX_WAIT_BITSET => wait(addr, val, deadline, sh, val3),
        FUTEX_WAKE => Ok(wake_key(key(addr, sh)?, nr(val), u32::MAX)? as u64),
        FUTEX_WAKE_BITSET => {
            if val3 == 0 {
                return Err(EINVAL);
            }
            Ok(wake_key(key(addr, sh)?, nr(val), val3)? as u64)
        }
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            let nr_requeue = utime as u32;
            if (val as i32) < 0 || (nr_requeue as i32) < 0 {
                return Err(EINVAL);
            }
            let k1 = key(addr, sh)?;
            let k2 = key(addr2, sh)?;
            if cmd == FUTEX_CMP_REQUEUE {
                let cur: u32 = uaccess::read(addr)?;
                if cur != val3 {
                    return Err(EAGAIN);
                }
            }
            Ok(requeue(k1, k2, val, nr_requeue)? as u64)
        }
        FUTEX_WAKE_OP => {
            let k1 = key(addr, sh)?;
            let k2 = key(addr2, sh)?;
            let op_ = (val3 >> 28) & 7;
            let cmp = (val3 >> 24) & 15;
            let mut oparg = sext12(val3 >> 12) as u32;
            let cmparg = sext12(val3);
            if (val3 >> 28) & 8 != 0 {
                oparg = 1 << (oparg & 31);
            }
            if addr2 > crate::mm::paging::USER_TOP - 4 {
                return Err(EFAULT);
            }
            if op_ > 4 {
                return Err(ENOSYS);
            }
            let old = user_rmw(addr2, |old| match op_ {
                0 => oparg,
                1 => old.wrapping_add(oparg),
                2 => old | oparg,
                3 => old & !oparg,
                _ => old ^ oparg,
            })? as i32;
            // As Linux, an unknown comparison fails after the update.
            let c = match cmp {
                0 => old == cmparg,
                1 => old != cmparg,
                2 => old < cmparg,
                3 => old <= cmparg,
                4 => old > cmparg,
                5 => old >= cmparg,
                _ => return Err(ENOSYS),
            };
            let mut n = wake_key(k1, nr(val), u32::MAX)?;
            if c {
                n += wake_key(k2, nr(utime as u32), u32::MAX)?;
            }
            Ok(n as u64)
        }
        FUTEX_LOCK_PI | FUTEX_LOCK_PI2 => lock_pi(addr, sh, deadline, false),
        FUTEX_TRYLOCK_PI => lock_pi(addr, sh, None, true),
        FUTEX_UNLOCK_PI => unlock_pi(addr, sh),
        FUTEX_WAIT_REQUEUE_PI => wait_requeue_pi(addr, val, deadline, addr2, sh),
        FUTEX_CMP_REQUEUE_PI => {
            let nr_requeue = utime as u32;
            if val != 1 || (nr_requeue as i32) < 0 {
                return Err(EINVAL);
            }
            cmp_requeue_pi(addr, nr_requeue, addr2, val3, sh)
        }
        _ => Err(ENOSYS),
    }
}

// ---- futex2: futex_wake, futex_wait, futex_requeue, futex_waitv ----

const FUTEX2_SIZE_MASK: u32 = 3;
const FUTEX2_SIZE_U32: u32 = 2;
const FUTEX2_NUMA: u32 = 4;
/// SIZE, NUMA, MPOL and PRIVATE.
const FUTEX2_VALID: u32 = 0x8f;
pub const FUTEX_WAITV_MAX: u32 = 128;

/// futex2 flags: (shared, numa). Only 32-bit futexes exist.
fn flags2(f: u32) -> KResult<(bool, bool)> {
    if f & !FUTEX2_VALID != 0 || f & FUTEX2_SIZE_MASK != FUTEX2_SIZE_U32 {
        return Err(EINVAL);
    }
    Ok((f & FUTEX_PRIVATE_FLAG as u32 == 0, f & FUTEX2_NUMA != 0))
}

/// A value or mask must fit the futex size.
fn fits(v: u64) -> KResult<u32> {
    u32::try_from(v).map_err(|_| EINVAL)
}

/// With FUTEX2_NUMA a node id follows the value: one node here, and "any"
/// (-1) is filled in as node 0, as Linux does.
fn key2(addr: u64, shared: bool, numa: bool) -> KResult<(u64, u64)> {
    if numa {
        if addr & 7 != 0 {
            return Err(EINVAL);
        }
        match uaccess::read::<u32>(addr + 4)? {
            0 => {}
            u32::MAX => uaccess::write::<u32>(addr + 4, 0)?,
            _ => return Err(EINVAL),
        }
    }
    key(addr, shared)
}

/// An absolute futex2 timeout on CLOCK_MONOTONIC or CLOCK_REALTIME.
fn timeout2(ts: u64, clockid: i32) -> KResult<Option<Deadline>> {
    if ts == 0 {
        return Ok(None);
    }
    let realtime = match clockid {
        0 => true,
        1 => false,
        _ => return Err(EINVAL),
    };
    timeout(FUTEX_WAIT_BITSET, ts, realtime)
}

/// struct futex_waitv entries: (address, value, shared, numa).
fn parse_waitv(p: u64, n: u32) -> KResult<Vec<(u64, u32, bool, bool)>> {
    (0..n as u64)
        .map(|i| {
            let [val, uaddr, fl]: [u64; 3] = uaccess::read(p + i * 24)?;
            if fl >> 32 != 0 {
                return Err(EINVAL);
            }
            let (sh, numa) = flags2(fl as u32)?;
            Ok((uaddr, fits(val)?, sh, numa))
        })
        .collect()
}

/// What io_uring checks of FUTEX_WAIT and FUTEX_WAKE at submission.
pub fn check2(flags: u32, val: u64, mask: u64) -> KResult<()> {
    flags2(flags)?;
    fits(val)?;
    match fits(mask)? {
        0 => Err(EINVAL),
        _ => Ok(()),
    }
}

/// And of FUTEX_WAITV.
pub fn check_waitv(p: u64, n: u32) -> KResult<()> {
    parse_waitv(p, n).map(|_| ())
}

/// io_uring's FUTEX_WAIT.
pub fn hold(addr: u64, val: u64, mask: u64, flags: u32) -> KResult<Held> {
    let (sh, numa) = flags2(flags)?;
    Held::new(&[Want {
        key: key2(addr, sh, numa)?,
        addr,
        val: fits(val)?,
        bitset: fits(mask)?,
        target: None,
    }])
}

/// io_uring's FUTEX_WAITV.
pub fn holdv(p: u64, n: u32) -> KResult<Held> {
    Held::new(&wants(p, n)?)
}

fn wants(waiters: u64, nr: u32) -> KResult<Vec<Want>> {
    parse_waitv(waiters, nr)?
        .into_iter()
        .map(|(addr, val, sh, numa)| {
            Ok(Want {
                key: key2(addr, sh, numa)?,
                addr,
                val,
                bitset: u32::MAX,
                target: None,
            })
        })
        .collect()
}

pub fn sys_futex_wake(addr: u64, mask: u64, nr: i32, flags: u32) -> KResult<u64> {
    let (sh, numa) = flags2(flags)?;
    let mask = fits(mask)?;
    if mask == 0 {
        return Err(EINVAL);
    }
    let k = key2(addr, sh, numa)?;
    if nr == 0 {
        return Ok(0);
    }
    Ok(wake_key(k, nr.max(1) as u32, mask)? as u64)
}

pub fn sys_futex_wait(
    addr: u64,
    val: u64,
    mask: u64,
    flags: u32,
    ts: u64,
    clockid: i32,
) -> KResult<u64> {
    let (sh, numa) = flags2(flags)?;
    let (val, mask) = (fits(val)?, fits(mask)?);
    let deadline = timeout2(ts, clockid)?;
    if mask == 0 {
        return Err(EINVAL);
    }
    let key = key2(addr, sh, numa)?;
    match wait_multi(
        &[Want {
            key,
            addr,
            val,
            bitset: mask,
            target: None,
        }],
        deadline,
    ) {
        Ok(_) => Ok(0),
        Err(EINTR) => Err(ERESTARTSYS),
        Err(e) => Err(e),
    }
}

/// Wait on up to 128 futexes; the index of the one woken.
pub fn sys_futex_waitv(waiters: u64, nr: u32, flags: u32, ts: u64, clockid: i32) -> KResult<u64> {
    if flags != 0 || nr == 0 || nr > FUTEX_WAITV_MAX || waiters == 0 {
        return Err(EINVAL);
    }
    let deadline = timeout2(ts, clockid)?;
    let wants = wants(waiters, nr)?;
    match wait_multi(&wants, deadline) {
        Ok(i) => Ok(i as u64),
        Err(EINTR) => Err(ERESTARTSYS),
        Err(e) => Err(e),
    }
}

/// Requeue from waiters[0] to waiters[1] if waiters[0] still holds its value.
pub fn sys_futex_requeue(waiters: u64, flags: u32, nr_wake: i32, nr_requeue: i32) -> KResult<u64> {
    if flags != 0 || waiters == 0 {
        return Err(EINVAL);
    }
    let v = parse_waitv(waiters, 2)?;
    let ((a1, val, sh1, numa1), (a2, _, sh2, numa2)) = (v[0], v[1]);
    if sh1 != sh2 || nr_wake < 0 || nr_requeue < 0 {
        return Err(EINVAL);
    }
    let k1 = key2(a1, sh1, numa1)?;
    let k2 = key2(a2, sh2, numa2)?;
    if uaccess::read::<u32>(a1)? != val {
        return Err(EAGAIN);
    }
    Ok(requeue(k1, k2, nr_wake as u32, nr_requeue as u32)? as u64)
}

// ---- priority-inheritance futexes ----
//
// The word holds the owner's tid, FUTEX_WAITERS while the kernel has
// waiters, and FUTEX_OWNER_DIED. Unlock hands the lock to the oldest
// waiter. Lynux has no real-time priorities, so nothing is boosted.

const FUTEX_WAITERS: u32 = 1 << 31;
const FUTEX_OWNER_DIED: u32 = 1 << 30;
const FUTEX_TID_MASK: u32 = FUTEX_OWNER_DIED - 1;

/// Compare and exchange the user word; whether it held `old`.
fn user_cmpxchg(addr: u64, old: u32, new: u32) -> KResult<bool> {
    Ok(user_rmw(addr, |v| if v == old { new } else { v })? == old)
}

fn me_vtid() -> u32 {
    crate::pidns::vnr(current().tid())
}

/// A waiter handed the lock: when its owner died, record that, as Linux.
fn took_over(addr: u64, w: &Waiter) -> KResult<u64> {
    if w.died.load(Ordering::Acquire) {
        let me = me_vtid();
        loop {
            let v: u32 = uaccess::read(addr)?;
            if user_cmpxchg(addr, v, me | FUTEX_OWNER_DIED | FUTEX_WAITERS)? {
                break;
            }
        }
    }
    Ok(0)
}

/// Sleep as a PI waiter until handed the lock.
fn pi_sleep(addr: u64, w: &Arc<Waiter>, deadline: Option<Deadline>) -> Result<u64, WaitError> {
    let r = wait_until(&[&w.wq], deadline, true, || {
        w.woken.load(Ordering::Acquire).then_some(())
    });
    if !dequeue(w) && w.woken.load(Ordering::Acquire) {
        return Ok(took_over(addr, w).unwrap_or(0));
    }
    r.map(|_| 0)
}

fn lock_pi(addr: u64, sh: bool, deadline: Option<Deadline>, trylock: bool) -> KResult<u64> {
    let k = key(addr, sh)?;
    let me = me_vtid();
    loop {
        let f = get(k);
        let mut q = f.queue.lock();
        let uval: u32 = uaccess::read(addr)?;
        let owner = uval & FUTEX_TID_MASK;
        if owner == me {
            return Err(EDEADLK);
        }
        if owner == 0 {
            let waiting = q.iter().any(|w| w.pi.load(Ordering::Relaxed));
            let new = me | (uval & FUTEX_OWNER_DIED) | if waiting { FUTEX_WAITERS } else { 0 };
            if user_cmpxchg(addr, uval, new)? {
                return Ok(0);
            }
            continue;
        }
        // Linux marks the word before looking for the owner.
        if uval & FUTEX_WAITERS == 0 && !user_cmpxchg(addr, uval, uval | FUTEX_WAITERS)? {
            continue;
        }
        let Some(ot) = crate::pidns::find_task(owner) else {
            return Err(ESRCH);
        };
        if ot.exiting.load(Ordering::SeqCst) {
            return Err(ESRCH);
        }
        if trylock {
            return Err(EAGAIN);
        }
        f.pi_owner.store(ot.tid(), Ordering::SeqCst);
        if ot.exiting.load(Ordering::SeqCst) {
            if !q.iter().any(|w| w.pi.load(Ordering::Relaxed)) {
                f.pi_owner.store(0, Ordering::Relaxed);
            }
            return Err(ESRCH);
        }
        let w = waiter(k, 0, None);
        w.pi.store(true, Ordering::Relaxed);
        q.push_back(w.clone());
        drop(q);
        drop(f);
        return match pi_sleep(addr, &w, deadline) {
            Ok(r) => Ok(r),
            Err(WaitError::TimedOut) => Err(ETIMEDOUT),
            // As Linux, a signal restarts the lock (the deadline is absolute).
            Err(_) => Err(ERESTARTNOINTR),
        };
    }
}

fn unlock_pi(addr: u64, sh: bool) -> KResult<u64> {
    let k = key(addr, sh)?;
    let me = me_vtid();
    loop {
        let f = get(k);
        let mut q = f.queue.lock();
        let uval: u32 = uaccess::read(addr)?;
        if uval & FUTEX_TID_MASK != me {
            return Err(EPERM);
        }
        if let Some(i) = q.iter().position(|w| w.pi.load(Ordering::Relaxed)) {
            let w = q[i].clone();
            let new = FUTEX_WAITERS | crate::pidns::vnr(w.tid);
            if !user_cmpxchg(addr, uval, new)? {
                continue;
            }
            q.remove(i);
            f.pi_owner.store(w.tid, Ordering::Relaxed);
            w.woken.store(true, Ordering::Release);
            drop(q);
            w.wq.wake_all();
            return Ok(0);
        }
        if user_cmpxchg(addr, uval, 0)? {
            f.pi_owner.store(0, Ordering::Relaxed);
            drop(q);
            drop(f);
            gc(k);
            return Ok(0);
        }
    }
}

/// A thread exits: hand each PI lock it held with waiters to the oldest,
/// who marks it FUTEX_OWNER_DIED. Called after `exiting` is set (SeqCst),
/// so no new waiter can start waiting for it.
pub fn exit_pi(tid: u32) {
    let held: Vec<Arc<Futex>> = FUTEXES
        .lock()
        .values()
        .filter(|f| f.pi_owner.load(Ordering::SeqCst) == tid)
        .cloned()
        .collect();
    for f in held {
        let mut q = f.queue.lock();
        if f.pi_owner.load(Ordering::SeqCst) != tid {
            continue;
        }
        let Some(i) = q.iter().position(|w| w.pi.load(Ordering::Relaxed)) else {
            f.pi_owner.store(0, Ordering::Relaxed);
            continue;
        };
        let w = q.remove(i).unwrap();
        f.pi_owner.store(w.tid, Ordering::Relaxed);
        w.died.store(true, Ordering::Release);
        w.woken.store(true, Ordering::Release);
        drop(q);
        w.wq.wake_all();
    }
}

/// FUTEX_WAIT_REQUEUE_PI: wait on `addr` until FUTEX_CMP_REQUEUE_PI moves
/// us to the PI futex `addr2`, and return owning it.
fn wait_requeue_pi(
    addr: u64,
    val: u32,
    deadline: Option<Deadline>,
    addr2: u64,
    sh: bool,
) -> KResult<u64> {
    let k1 = key(addr, sh)?;
    let k2 = key(addr2, sh)?;
    if k1 == k2 {
        return Err(EINVAL);
    }
    let w = waiter(k1, 0, Some(k2));
    get(k1).queue.lock().push_back(w.clone());
    match uaccess::read::<u32>(addr) {
        Ok(v) if v == val => {}
        r => {
            dequeue(&w);
            return Err(r.err().unwrap_or(EAGAIN));
        }
    }
    match pi_sleep(addr2, &w, deadline) {
        Ok(r) => Ok(r),
        Err(WaitError::TimedOut) => Err(ETIMEDOUT),
        // Already requeued: the value has changed, as Linux reports.
        Err(_) if w.pi.load(Ordering::Relaxed) => Err(EAGAIN),
        Err(_) => Err(ERESTARTNOINTR),
    }
}

/// FUTEX_CMP_REQUEUE_PI: take `addr2` for the oldest waiter if it is free,
/// and requeue up to `nr_requeue` more to wait for it.
fn cmp_requeue_pi(addr: u64, nr_requeue: u32, addr2: u64, cmpval: u32, sh: bool) -> KResult<u64> {
    let k1 = key(addr, sh)?;
    let k2 = key(addr2, sh)?;
    if k1 == k2 {
        return Err(EINVAL);
    }
    if uaccess::read::<u32>(addr)? != cmpval {
        return Err(EAGAIN);
    }
    let (f1, f2) = (get(k1), get(k2));
    let (mut q1, mut q2) = if k1 < k2 {
        let a = f1.queue.lock();
        (a, f2.queue.lock())
    } else {
        let b = f2.queue.lock();
        (f1.queue.lock(), b)
    };
    if q1.iter().any(|w| w.target != Some(k2)) {
        return Err(EINVAL);
    }
    let mut count = 0;
    let mut handed = None;
    if let Some(top) = q1.front().cloned() {
        let uval: u32 = uaccess::read(addr2)?;
        let owner = uval & FUTEX_TID_MASK;
        let more =
            (q1.len() > 1 && nr_requeue > 0) || q2.iter().any(|w| w.pi.load(Ordering::Relaxed));
        if owner == 0 {
            let new = crate::pidns::vnr(top.tid)
                | (uval & FUTEX_OWNER_DIED)
                | if more { FUTEX_WAITERS } else { 0 };
            if !user_cmpxchg(addr2, uval, new)? {
                return Err(EAGAIN);
            }
            q1.pop_front();
            f2.pi_owner.store(top.tid, Ordering::Relaxed);
            top.woken.store(true, Ordering::Release);
            handed = Some(top);
            count += 1;
        } else if nr_requeue > 0 {
            let ot = crate::pidns::find_task(owner).ok_or(ESRCH)?;
            if uval & FUTEX_WAITERS == 0 && !user_cmpxchg(addr2, uval, uval | FUTEX_WAITERS)? {
                return Err(EAGAIN);
            }
            f2.pi_owner.store(ot.tid(), Ordering::SeqCst);
            if ot.exiting.load(Ordering::SeqCst) {
                if !q2.iter().any(|w| w.pi.load(Ordering::Relaxed)) {
                    f2.pi_owner.store(0, Ordering::Relaxed);
                }
                return Err(ESRCH);
            }
        }
    }
    let mut moved = 0;
    while moved < nr_requeue {
        let Some(w) = q1.pop_front() else { break };
        *w.key.lock() = k2;
        w.pi.store(true, Ordering::Relaxed);
        q2.push_back(w);
        moved += 1;
    }
    drop((q1, q2));
    if let Some(w) = handed {
        w.wq.wake_all();
    }
    drop((f1, f2));
    gc(k1);
    Ok((count + moved) as u64)
}
