//! ITIMER_REAL / alarm and POSIX timers (timer_create): deadlines checked by
//! the timer tick, delivering a signal to the process or one thread.
//!
//! Pending signals are bitmasks, so each POSIX timer expiry also queues a
//! notification carrying the timer's identity; the dequeue paths consume it
//! (`consume`) to fill siginfo. A timer has at most one notification queued;
//! expirations meanwhile count as overruns.
use super::{Process, Task};
use crate::sync::SpinLock;
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

/// Timer id used for ITIMER_REAL.
const ITIMER: i32 = -1;

/// (timer id, overrun, sigval) of a consumed timer notification.
pub type TimerInfo = (i32, u32, u64);

struct Timer {
    /// Monotonic ns; 0 = disarmed.
    deadline: u64,
    interval: u64,
    proc: Weak<Process>,
    /// Clock id (absolute timer_settime is relative to it).
    clock: i32,
    /// SIGEV_THREAD_ID target (thread-directed even once it has exited).
    thread: Option<Weak<Task>>,
    /// 0 = SIGEV_NONE.
    signo: u32,
    value: u64,
    /// A notification is queued and not yet consumed.
    queued: bool,
    /// Expirations while the notification was queued.
    overrun: u32,
    /// Overrun of the last consumed notification (timer_getoverrun).
    last_overrun: u32,
}

struct Note {
    pid: u32,
    id: i32,
    signo: u32,
    /// Thread-directed: only this thread consumes it.
    tid: Option<u32>,
}

struct State {
    timers: BTreeMap<(u32, i32), Timer>,
    notes: Vec<Note>,
}

static STATE: SpinLock<State> = SpinLock::new(State {
    timers: BTreeMap::new(),
    notes: Vec::new(),
});

fn arm(x: &mut Timer, now: u64, value: u64, interval: u64) -> (u64, u64) {
    let old = if x.deadline == 0 {
        (0, x.interval)
    } else {
        (x.deadline.saturating_sub(now).max(1), x.interval)
    };
    x.deadline = if value == 0 { 0 } else { now + value };
    x.interval = interval;
    old
}

fn new_timer(
    p: &Arc<Process>,
    clock: i32,
    signo: u32,
    thread: Option<&Arc<Task>>,
    value: u64,
) -> Timer {
    Timer {
        deadline: 0,
        interval: 0,
        proc: Arc::downgrade(p),
        clock,
        thread: thread.map(Arc::downgrade),
        signo,
        value,
        queued: false,
        overrun: 0,
        last_overrun: 0,
    }
}

/// ITIMER_REAL: set (value, interval) in ns; returns the previous (remaining, interval).
pub fn set(p: &Arc<Process>, value: u64, interval: u64) -> (u64, u64) {
    let now = crate::arch::time::monotonic_ns();
    let mut st = STATE.lock();
    let x = st
        .timers
        .entry((p.pid, ITIMER))
        .or_insert_with(|| new_timer(p, 1, super::signal::SIGALRM, None, 0));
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
    let mut st = STATE.lock();
    let id = (0..)
        .find(|i| !st.timers.contains_key(&(p.pid, *i)))
        .unwrap();
    let t = new_timer(p, clock, signo, thread, value.unwrap_or(id as u64));
    st.timers.insert((p.pid, id), t);
    id
}

pub fn settime(p: &Process, id: i32, value: u64, interval: u64) -> Option<(u64, u64)> {
    let now = crate::arch::time::monotonic_ns();
    STATE
        .lock()
        .timers
        .get_mut(&(p.pid, id))
        .map(|x| arm(x, now, value, interval))
}

pub fn gettime(p: &Process, id: i32) -> Option<(u64, u64)> {
    let now = crate::arch::time::monotonic_ns();
    STATE.lock().timers.get(&(p.pid, id)).map(|x| {
        let rem = if x.deadline == 0 {
            0
        } else {
            x.deadline.saturating_sub(now).max(1)
        };
        (rem, x.interval)
    })
}

pub fn clock(p: &Process, id: i32) -> Option<i32> {
    STATE.lock().timers.get(&(p.pid, id)).map(|x| x.clock)
}

/// timer_getoverrun: the overrun count of the last delivered notification.
pub fn overrun(p: &Process, id: i32) -> Option<u32> {
    STATE
        .lock()
        .timers
        .get(&(p.pid, id))
        .map(|x| x.last_overrun)
}

pub fn delete(p: &Process, id: i32) -> bool {
    let mut st = STATE.lock();
    st.notes.retain(|n| !(n.pid == p.pid && n.id == id));
    id >= 0 && st.timers.remove(&(p.pid, id)).is_some()
}

/// exec and exit drop POSIX timers (ITIMER_REAL survives exec).
pub fn exec(p: &Process) {
    let mut st = STATE.lock();
    st.timers.retain(|k, _| k.0 != p.pid || k.1 == ITIMER);
    st.notes.retain(|n| n.pid != p.pid);
}

/// Called when thread `tid` dequeues `sig` (from its own pending set if
/// `own`, else the process's). Consumes the matching timer notification, if
/// any. Returns its details and whether another notification for `sig`
/// remains for the same pending set (the caller re-raises the bit).
pub fn consume(pid: u32, tid: u32, sig: u32, own: bool) -> (Option<TimerInfo>, bool) {
    let mut st = STATE.lock();
    let target = |n: &Note| {
        n.pid == pid
            && n.signo == sig
            && if own {
                n.tid == Some(tid)
            } else {
                n.tid.is_none()
            }
    };
    let Some(i) = st.notes.iter().position(target) else {
        return (None, false);
    };
    let n = st.notes.remove(i);
    let more = st.notes.iter().any(target);
    let info = st.timers.get_mut(&(pid, n.id)).map(|x| {
        x.queued = false;
        x.last_overrun = core::mem::take(&mut x.overrun);
        (n.id, x.last_overrun, x.value)
    });
    (info, more)
}

pub fn tick(now: u64) {
    enum To {
        Proc(Arc<Process>),
        Thread(Arc<Task>),
    }
    let mut fire = Vec::new();
    {
        let mut st = STATE.lock();
        let State { timers, notes } = &mut *st;
        timers.retain(|k, x| {
            let Some(p) = x.proc.upgrade() else {
                notes.retain(|n| !(n.pid == k.0 && n.id == k.1));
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
            if k.1 == ITIMER {
                fire.push((To::Proc(p), x.signo));
                return true;
            }
            // Ignored and unblocked: nothing would be queued.
            let discard = super::signal::discarded(&p, x.signo);
            let to = match &x.thread {
                None => To::Proc(p),
                Some(w) => match w.upgrade() {
                    Some(t) => To::Thread(t),
                    None => {
                        // Target thread gone: discard (never redirect to the
                        // process), including a notification it left queued.
                        notes.retain(|n| !(n.pid == k.0 && n.id == k.1));
                        x.queued = false;
                        x.overrun = 0;
                        return true;
                    }
                },
            };
            if x.queued {
                x.overrun = x.overrun.saturating_add(missed as u32 + 1);
                return true;
            }
            if discard {
                return true;
            }
            x.queued = true;
            x.overrun = missed as u32;
            notes.push(Note {
                pid: k.0,
                id: k.1,
                signo: x.signo,
                tid: match &to {
                    To::Thread(t) => Some(t.tid),
                    To::Proc(_) => None,
                },
            });
            fire.push((to, x.signo));
            true
        });
    }
    for (to, sig) in fire {
        match to {
            To::Thread(t) => super::signal::send_thread(&t, sig),
            To::Proc(p) => super::signal::send_process(&p, sig),
        }
    }
}
