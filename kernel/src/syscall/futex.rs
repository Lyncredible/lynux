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

fn wait(addr: u64, val: u32, deadline: Option<u64>, shared: bool, bitset: u32) -> KResult<u64> {
    if bitset == 0 {
        return Err(EINVAL);
    }
    let k = key(addr, shared)?;
    let f = get(k);
    let me = Arc::new(Waiter {
        woken: AtomicBool::new(false),
        bitset,
        wq: WaitQueue::new(),
        key: SpinLock::new(k),
    });
    // Queue before checking the value, so a wake after the change finds us.
    f.queue.lock().push_back(me.clone());
    let cur: KResult<u32> = uaccess::read(addr);
    let r = match cur {
        Err(e) => Err(e),
        Ok(v) if v != val => Err(EAGAIN),
        Ok(_) => match wait_event(&[&me.wq], deadline, true, || {
            me.woken.load(Ordering::Acquire).then_some(())
        }) {
            Ok(()) => Ok(0),
            Err(WaitError::TimedOut) => Err(ETIMEDOUT),
            // As Linux: untimed waits restart under SA_RESTART; timed ones
            // resume with the same deadline only when no handler runs.
            Err(WaitError::Interrupted) => match deadline {
                None => Err(ERESTARTSYS),
                Some(d) => {
                    current().inner.lock().restart = Some(alloc::boxed::Box::new(move || {
                        wait(addr, val, Some(d), shared, bitset)
                    }));
                    Err(ERESTART_RESTARTBLOCK)
                }
            },
        },
    };
    // Still queued unless a wake took us; a wake that raced with a timeout
    // or signal counts (it was spent on us).
    drop(f);
    let queued = dequeue(&me);
    if !queued && me.woken.load(Ordering::Acquire) {
        return Ok(0);
    }
    r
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
