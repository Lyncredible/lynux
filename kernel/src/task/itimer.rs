//! ITIMER_REAL / alarm: per-process deadlines delivering SIGALRM.
use super::Process;
use crate::sync::SpinLock;
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};

struct Timer {
    deadline: u64,
    interval: u64,
    proc: Weak<Process>,
}

static TIMERS: SpinLock<BTreeMap<u32, Timer>> = SpinLock::new(BTreeMap::new());

/// Set (value, interval) in ns; returns the previous (remaining, interval).
pub fn set(p: &Arc<Process>, value: u64, interval: u64) -> (u64, u64) {
    let now = crate::arch::time::monotonic_ns();
    let mut t = TIMERS.lock();
    let old = t
        .remove(&p.pid)
        .map(|x| (x.deadline.saturating_sub(now).max(1), x.interval))
        .unwrap_or((0, 0));
    if value != 0 {
        t.insert(
            p.pid,
            Timer {
                deadline: now + value,
                interval,
                proc: Arc::downgrade(p),
            },
        );
    }
    old
}

pub fn get(p: &Arc<Process>) -> (u64, u64) {
    let now = crate::arch::time::monotonic_ns();
    TIMERS
        .lock()
        .get(&p.pid)
        .map(|x| (x.deadline.saturating_sub(now), x.interval))
        .unwrap_or((0, 0))
}

pub fn tick(now: u64) {
    let mut fire = alloc::vec::Vec::new();
    {
        let mut t = TIMERS.lock();
        t.retain(|_, x| {
            if x.deadline > now {
                return true;
            }
            if let Some(p) = x.proc.upgrade() {
                fire.push(p);
            }
            if x.interval > 0 {
                x.deadline = now + x.interval;
                true
            } else {
                false
            }
        });
    }
    for p in fire {
        super::signal::send_process(&p, super::signal::SIGALRM);
    }
}
