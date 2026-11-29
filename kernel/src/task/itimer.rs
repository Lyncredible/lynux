//! ITIMER_REAL / alarm and POSIX timers (timer_create): deadlines checked by
//! the timer tick, delivering a signal to the process or one thread.
use super::{Process, Task};
use crate::sync::SpinLock;
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};

/// Timer id used for ITIMER_REAL.
const ITIMER: i32 = -1;

struct Timer {
    /// Monotonic ns; 0 = disarmed.
    deadline: u64,
    interval: u64,
    proc: Weak<Process>,
    /// Clock id (absolute timer_settime is relative to it).
    clock: i32,
    /// SIGEV_THREAD_ID target.
    thread: Option<Weak<Task>>,
    /// 0 = SIGEV_NONE.
    signo: u32,
    value: u64,
    /// Expirations since the signal was queued (timer_getoverrun).
    overrun: u32,
    /// Signal queued and not yet consumed.
    fired: bool,
}

static TIMERS: SpinLock<BTreeMap<(u32, i32), Timer>> = SpinLock::new(BTreeMap::new());

fn arm(x: &mut Timer, now: u64, value: u64, interval: u64) -> (u64, u64) {
    let old = if x.deadline == 0 {
        (0, x.interval)
    } else {
        (x.deadline.saturating_sub(now).max(1), x.interval)
    };
    x.deadline = if value == 0 { 0 } else { now + value };
    x.interval = interval;
    x.overrun = 0;
    old
}

/// ITIMER_REAL: set (value, interval) in ns; returns the previous (remaining, interval).
pub fn set(p: &Arc<Process>, value: u64, interval: u64) -> (u64, u64) {
    let now = crate::arch::time::monotonic_ns();
    let mut t = TIMERS.lock();
    let x = t.entry((p.pid, ITIMER)).or_insert_with(|| Timer {
        deadline: 0,
        interval: 0,
        proc: Arc::downgrade(p),
        clock: 1,
        thread: None,
        signo: super::signal::SIGALRM,
        value: 0,
        overrun: 0,
        fired: false,
    });
    arm(x, now, value, interval)
}

pub fn get(p: &Arc<Process>) -> (u64, u64) {
    gettime(p, ITIMER).unwrap_or((0, 0))
}

/// timer_create: returns the new id. `value` None means the id itself.
pub fn create(
    p: &Arc<Process>,
    clock: i32,
    signo: u32,
    thread: Option<&Arc<Task>>,
    value: Option<u64>,
) -> i32 {
    let mut t = TIMERS.lock();
    let id = (0..).find(|i| !t.contains_key(&(p.pid, *i))).unwrap();
    t.insert(
        (p.pid, id),
        Timer {
            deadline: 0,
            interval: 0,
            proc: Arc::downgrade(p),
            clock,
            thread: thread.map(Arc::downgrade),
            signo,
            value: value.unwrap_or(id as u64),
            overrun: 0,
            fired: false,
        },
    );
    id
}

pub fn settime(p: &Process, id: i32, value: u64, interval: u64) -> Option<(u64, u64)> {
    let now = crate::arch::time::monotonic_ns();
    TIMERS
        .lock()
        .get_mut(&(p.pid, id))
        .map(|x| arm(x, now, value, interval))
}

pub fn gettime(p: &Process, id: i32) -> Option<(u64, u64)> {
    let now = crate::arch::time::monotonic_ns();
    TIMERS.lock().get(&(p.pid, id)).map(|x| {
        let rem = if x.deadline == 0 {
            0
        } else {
            x.deadline.saturating_sub(now).max(1)
        };
        (rem, x.interval)
    })
}

pub fn clock(p: &Process, id: i32) -> Option<i32> {
    TIMERS.lock().get(&(p.pid, id)).map(|x| x.clock)
}

pub fn overrun(p: &Process, id: i32) -> Option<u32> {
    TIMERS.lock().get(&(p.pid, id)).map(|x| x.overrun)
}

pub fn delete(p: &Process, id: i32) -> bool {
    id >= 0 && TIMERS.lock().remove(&(p.pid, id)).is_some()
}

/// exec and exit drop POSIX timers (ITIMER_REAL survives exec).
pub fn exec(p: &Process) {
    TIMERS.lock().retain(|k, _| k.0 != p.pid || k.1 == ITIMER);
}

/// siginfo for a timer signal being delivered: (timer id, overrun, sigval).
pub fn take_info(p: &Process, sig: u32) -> Option<(i32, u32, u64)> {
    let mut t = TIMERS.lock();
    let (k, x) = t
        .range_mut((p.pid, 0)..=(p.pid, i32::MAX))
        .find(|(_, x)| x.fired && x.signo == sig)?;
    x.fired = false;
    let r = (k.1, x.overrun, x.value);
    x.overrun = 0;
    Some(r)
}

pub fn tick(now: u64) {
    let mut fire = alloc::vec::Vec::new();
    {
        let mut t = TIMERS.lock();
        t.retain(|k, x| {
            let Some(p) = x.proc.upgrade() else {
                return false;
            };
            if x.deadline == 0 || x.deadline > now {
                return true;
            }
            let missed = match (now - x.deadline).checked_div(x.interval) {
                Some(m) => {
                    x.deadline += (m + 1) * x.interval;
                    m
                }
                None => {
                    x.deadline = 0;
                    0
                }
            };
            if x.signo == 0 {
                return true;
            }
            if x.fired && k.1 != ITIMER {
                // Previous signal still pending: count an overrun.
                x.overrun = x.overrun.saturating_add(missed as u32 + 1);
            } else {
                x.fired = true;
                x.overrun = missed as u32;
                fire.push((p, x.thread.as_ref().and_then(|w| w.upgrade()), x.signo));
            }
            true
        });
    }
    for (p, th, sig) in fire {
        match th {
            Some(t) => super::signal::send_thread(&t, sig),
            None => super::signal::send_process(&p, sig),
        }
    }
}
