//! futex(2): wait/wake keyed by (address space, user address), or by physical
//! address for process-shared futexes in MAP_SHARED memory (as Linux does).
use crate::errno::*;
use crate::sync::SpinLock;
use crate::task::current;
use crate::task::wait::{WaitError, WaitQueue, wait_event};
use crate::uaccess;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const FUTEX_WAIT: i32 = 0;
const FUTEX_WAKE: i32 = 1;
const FUTEX_REQUEUE: i32 = 3;
const FUTEX_CMP_REQUEUE: i32 = 4;
const FUTEX_WAKE_OP: i32 = 5;
const FUTEX_WAIT_BITSET: i32 = 9;
const FUTEX_WAKE_BITSET: i32 = 10;
const FUTEX_LOCK_PI: i32 = 6;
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
    /// The futex it is queued on; a requeue changes it while holding both
    /// queue locks.
    key: SpinLock<(u64, u64)>,
}

struct Futex {
    queue: SpinLock<VecDeque<Arc<Waiter>>>,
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
        if v.shared() {
            m.prefault(addr, 4, false)?;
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
            })
        })
        .clone()
}

fn gc(k: (u64, u64)) {
    let mut m = FUTEXES.lock();
    if let Some(f) = m.get(&k) {
        if f.queue.lock().is_empty() && Arc::strong_count(f) == 1 {
            m.remove(&k);
        }
    }
}

/// Wake up to `n` waiters whose bitset intersects `bitset`, oldest first.
fn wake_key(k: (u64, u64), n: u32, bitset: u32) -> u32 {
    let f = match FUTEXES.lock().get(&k) {
        Some(f) => f.clone(),
        None => return 0,
    };
    let mut woken = Vec::new();
    {
        let mut q = f.queue.lock();
        let mut i = 0;
        while i < q.len() && (woken.len() as u32) < n {
            if q[i].bitset & bitset != 0 {
                let w = q.remove(i).unwrap();
                w.woken.store(true, Ordering::Release);
                woken.push(w);
            } else {
                i += 1;
            }
        }
    }
    for w in &woken {
        w.wq.wake_all();
    }
    drop(f);
    gc(k);
    woken.len() as u32
}

/// Wake from kernel context (clear_child_tid).
pub fn wake(addr: u64, n: u32) -> u32 {
    key(addr, true).map_or(0, |k| wake_key(k, n, u32::MAX))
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
fn requeue(k1: (u64, u64), k2: (u64, u64), nr_wake: u32, nr_requeue: u32) -> u32 {
    let Some(f1) = FUTEXES.lock().get(&k1).cloned() else {
        return 0;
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
        while woken.len() < nr_wake as usize {
            let Some(w) = q1.pop_front() else { break };
            w.woken.store(true, Ordering::Release);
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
        w.wq.wake_all();
    }
    drop((f1, f2));
    gc(k1);
    gc(k2);
    woken.len() as u32 + moved
}

/// One futex of a wait: its key, address and expected value.
struct Want {
    key: (u64, u64),
    addr: u64,
    val: u32,
    bitset: u32,
}

/// Queue on every futex, then check the values, then sleep until one is
/// woken. The index of the last one woken; otherwise EFAULT, EAGAIN,
/// ETIMEDOUT, or EINTR when a signal interrupted the sleep.
fn wait_multi(wants: &[Want], deadline: Option<u64>) -> KResult<usize> {
    let ws: Vec<Arc<Waiter>> = wants
        .iter()
        .map(|w| {
            Arc::new(Waiter {
                woken: AtomicBool::new(false),
                bitset: w.bitset,
                wq: WaitQueue::new(),
                key: SpinLock::new(w.key),
            })
        })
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
        wait_event(&qs, deadline, true, || {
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

fn wait(addr: u64, val: u32, deadline: Option<u64>, shared: bool, bitset: u32) -> KResult<u64> {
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
    if entry & 1 != 0 {
        return Ok(());
    }
    let addr = entry.wrapping_add(offset);
    let old = user_rmw(addr, |v| {
        if v & TID == tid {
            (v & WAITERS) | OWNER_DIED
        } else {
            v
        }
    })?;
    // Death during unlock can leave the word cleared but a wake pending.
    if (pending && old & TID == 0) || (old & TID == tid && old & WAITERS != 0) {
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
    let tid = crate::pidns::vnr(current().tid);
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
fn timeout(cmd: i32, utime: u64, realtime: bool) -> KResult<Option<u64>> {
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
        now.saturating_add(t)
    } else if realtime || cmd == FUTEX_LOCK_PI {
        now.saturating_add(t.saturating_sub(crate::arch::time::realtime_ns()))
    } else {
        crate::ns::clock_from_ns(1, t)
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
    let cmd = op & 0x7f;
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
        FUTEX_WAKE => Ok(wake_key(key(addr, sh)?, nr(val), u32::MAX) as u64),
        FUTEX_WAKE_BITSET => {
            if val3 == 0 {
                return Err(EINVAL);
            }
            Ok(wake_key(key(addr, sh)?, nr(val), val3) as u64)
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
            Ok(requeue(k1, k2, val, nr_requeue) as u64)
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
            let mut n = wake_key(k1, nr(val), u32::MAX);
            if c {
                n += wake_key(k2, nr(utime as u32), u32::MAX);
            }
            Ok(n as u64)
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
const FUTEX_WAITV_MAX: u32 = 128;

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
fn timeout2(ts: u64, clockid: i32) -> KResult<Option<u64>> {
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
    Ok(wake_key(k, nr.max(1) as u32, mask) as u64)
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
    let wants = parse_waitv(waiters, nr)?
        .into_iter()
        .map(|(addr, val, sh, numa)| {
            Ok(Want {
                key: key2(addr, sh, numa)?,
                addr,
                val,
                bitset: u32::MAX,
            })
        })
        .collect::<KResult<Vec<_>>>()?;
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
    Ok(requeue(k1, k2, nr_wake as u32, nr_requeue as u32) as u64)
}
