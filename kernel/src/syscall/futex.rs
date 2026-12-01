//! futex(2): wait/wake keyed by (address space, user address), or by physical
//! address for process-shared futexes in MAP_SHARED memory (as Linux does).
use crate::errno::*;
use crate::sync::SpinLock;
use crate::task::current;
use crate::task::wait::{WaitError, WaitQueue, wait_event};
use crate::uaccess;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;

const FUTEX_WAIT: i32 = 0;
const FUTEX_WAKE: i32 = 1;
const FUTEX_REQUEUE: i32 = 3;
const FUTEX_CMP_REQUEUE: i32 = 4;
const FUTEX_WAKE_OP: i32 = 5;
const FUTEX_WAIT_BITSET: i32 = 9;
const FUTEX_WAKE_BITSET: i32 = 10;
const FUTEX_PRIVATE_FLAG: i32 = 128;
const FUTEX_CLOCK_REALTIME: i32 = 256;
/// Key space for shared futexes: (SHARED, physical address).
const SHARED: u64 = u64::MAX;

struct Futex {
    wq: WaitQueue,
    /// Number of tokens handed out by wake (consumed by waiters).
    wakeups: SpinLock<u32>,
    waiters: SpinLock<u32>,
}

static FUTEXES: SpinLock<BTreeMap<(u64, u64), Arc<Futex>>> = SpinLock::new(BTreeMap::new());

fn key(addr: u64, shared: bool) -> (u64, u64) {
    let mm = current().mm();
    if shared {
        let mut m = mm.inner.lock();
        if m.find(addr).is_some_and(|v| v.shared()) && m.prefault(addr, 4, false).is_ok() {
            if let Some(e) = crate::mm::paging::get_pte(m.root, addr & !0xfff) {
                return (SHARED, (e & crate::mm::paging::ADDR_MASK) + (addr & 0xfff));
            }
        }
    }
    (mm.root(), addr)
}

fn get(k: (u64, u64)) -> Arc<Futex> {
    FUTEXES
        .lock()
        .entry(k)
        .or_insert_with(|| {
            Arc::new(Futex {
                wq: WaitQueue::new(),
                wakeups: SpinLock::new(0),
                waiters: SpinLock::new(0),
            })
        })
        .clone()
}

fn gc(k: (u64, u64)) {
    let mut m = FUTEXES.lock();
    if let Some(f) = m.get(&k) {
        if *f.waiters.lock() == 0 && Arc::strong_count(f) == 1 {
            m.remove(&k);
        }
    }
}

fn wake_key(k: (u64, u64), n: u32) -> u32 {
    let f = match FUTEXES.lock().get(&k) {
        Some(f) => f.clone(),
        None => return 0,
    };
    let w = *f.waiters.lock();
    let mut tokens = f.wakeups.lock();
    let n = n.min(w.saturating_sub(*tokens));
    *tokens += n;
    drop(tokens);
    if n > 0 {
        f.wq.wake_all();
    }
    n
}

/// Wake from kernel context (clear_child_tid).
pub fn wake(addr: u64, n: u32) -> u32 {
    wake_key(key(addr, true), n)
}

fn wake_sh(addr: u64, n: u32, shared: bool) -> u32 {
    wake_key(key(addr, shared), n)
}

fn wait(addr: u64, val: u32, deadline: Option<u64>, shared: bool) -> KResult<u64> {
    let k = key(addr, shared);
    let f = get(k);
    // Check the value after registering as a waiter so no wake is lost.
    *f.waiters.lock() += 1;
    let cur: KResult<u32> = uaccess::read(addr);
    let r = match cur {
        Err(e) => Err(e),
        Ok(v) if v != val => Err(EAGAIN),
        Ok(_) => match wait_event(&[&f.wq], deadline, true, || {
            let mut t = f.wakeups.lock();
            if *t > 0 {
                *t -= 1;
                Some(())
            } else {
                None
            }
        }) {
            Ok(()) => Ok(0),
            Err(WaitError::TimedOut) => Err(ETIMEDOUT),
            Err(WaitError::Interrupted) => Err(EINTR),
        },
    };
    *f.waiters.lock() -= 1;
    {
        // Don't leave tokens for waiters that left.
        let w = *f.waiters.lock();
        let mut t = f.wakeups.lock();
        if *t > w {
            *t = w;
        }
    }
    drop(f);
    gc(k);
    r
}

fn timeout(op: i32, utime: u64, realtime: bool) -> KResult<Option<u64>> {
    if utime == 0 {
        return Ok(None);
    }
    let [s, ns]: [i64; 2] = uaccess::read(utime)?;
    let t = s as u64 * 1_000_000_000 + ns as u64;
    let now = crate::arch::time::monotonic_ns();
    Ok(Some(if op == FUTEX_WAIT_BITSET {
        // Absolute.
        if realtime {
            now + t.saturating_sub(crate::arch::time::realtime_ns())
        } else {
            crate::ns::clock_from_ns(1, t)
        }
    } else {
        now + t
    }))
}

pub fn sys_futex(addr: u64, op: i32, val: u32, utime: u64, addr2: u64, val3: u32) -> KResult<u64> {
    let realtime = op & FUTEX_CLOCK_REALTIME != 0;
    let sh = op & FUTEX_PRIVATE_FLAG == 0;
    let cmd = op & 0x7f;
    let wake = |a: u64, n: u32| wake_sh(a, n, sh);
    match cmd {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => wait(addr, val, timeout(cmd, utime, realtime)?, sh),
        FUTEX_WAKE | FUTEX_WAKE_BITSET => Ok(wake(addr, val) as u64),
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            if cmd == FUTEX_CMP_REQUEUE {
                let cur: u32 = uaccess::read(addr)?;
                if cur != val3 {
                    return Err(EAGAIN);
                }
            }
            // Simplification: wake everyone instead of requeueing; waiters re-check.
            let n = wake(addr, u32::MAX);
            let _ = addr2;
            Ok(n as u64)
        }
        FUTEX_WAKE_OP => {
            let op_ = (val3 >> 28) & 7;
            let cmp = (val3 >> 24) & 15;
            let mut oparg = (val3 >> 12) & 0xfff;
            let cmparg = val3 & 0xfff;
            if (val3 >> 28) & 8 != 0 {
                oparg = 1 << oparg;
            }
            let old: u32 = uaccess::read(addr2)?;
            let new = match op_ {
                0 => oparg,
                1 => old.wrapping_add(oparg),
                2 => old | oparg,
                3 => old & !oparg,
                4 => old ^ oparg,
                _ => return Err(ENOSYS),
            };
            uaccess::write(addr2, new)?;
            let mut n = wake(addr, val);
            let c = match cmp {
                0 => old == cmparg,
                1 => old != cmparg,
                2 => (old as i32) < cmparg as i32,
                3 => (old as i32) <= cmparg as i32,
                4 => (old as i32) > cmparg as i32,
                5 => (old as i32) >= cmparg as i32,
                _ => false,
            };
            if c {
                n += wake(addr2, utime as u32);
            }
            Ok(n as u64)
        }
        _ => Err(ENOSYS),
    }
}
