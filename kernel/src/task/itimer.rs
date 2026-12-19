//! ITIMER_REAL / alarm and POSIX timers (timer_create): deadlines checked by
//! the timer tick, delivering a signal to the process or one thread.
//!
//! A POSIX timer expiry queues a `Note` in its target's pending set
//! (signal::send_timer), where dequeue consumes it (`consumed`). A timer has
//! at most one notification queued; expirations meanwhile count as overruns.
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
    /// As given to timer_create, for /proc/PID/timers: (sigev_notify,
    /// sigev_signo); and a creation sequence number.
    sev: (i32, i32),
    seq: u64,
}

static SEQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// /proc/PID/timers: the process's POSIX timers, newest first.
pub fn proc_timers(p: &Process) -> alloc::string::String {
    let st = STATE.lock();
    let mut v: Vec<(&i32, &Timer)> = st
        .timers
        .range((p.pid, 0)..=(p.pid, i32::MAX))
        .map(|((_, id), t)| (id, t))
        .collect();
    v.sort_by_key(|(_, t)| core::cmp::Reverse(t.seq));
    let mut s = alloc::string::String::new();
    for (id, t) in v {
        let (notify, signo) = t.sev;
        let kind = match notify & !4 {
            0 => "signal",
            1 => "none",
            _ => "thread",
        };
        let (who, n) = match t.thread.as_ref().and_then(|w| w.upgrade()) {
            Some(th) if notify & 4 != 0 => ("tid", crate::pidns::vnr(th.tid)),
            _ => ("pid", crate::pidns::vnr(p.pid)),
        };
        s += &alloc::format!(
            "ID: {id}\nsignal: {signo}/{:016x}\nnotify: {kind}/{who}.{n}\nClockID: {}\n",
            t.value,
            t.clock
        );
    }
    s
}

struct State {
    timers: BTreeMap<(u32, i32), Timer>,
}

// Lock order: a pending set's lock (task inner / process sig) before STATE.
static STATE: SpinLock<State> = SpinLock::new(State {
    timers: BTreeMap::new(),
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
        sev: (0, signo as i32),
        seq: SEQ.fetch_add(1, core::sync::atomic::Ordering::Relaxed),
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

/// timer_create: returns the new id (`want`, if given: EBUSY if taken).
/// `value` None means the id itself.
pub fn create(
    p: &Arc<Process>,
    clock: i32,
    signo: u32,
    thread: Option<&Arc<Task>>,
    value: Option<u64>,
    sev: (i32, i32),
    want: Option<i32>,
) -> crate::errno::KResult<i32> {
    let mut st = STATE.lock();
    let id = match want {
        Some(id) if st.timers.contains_key(&(p.pid, id)) => return Err(crate::errno::EBUSY),
        Some(id) => id,
        None => (0..)
            .find(|i| !st.timers.contains_key(&(p.pid, *i)))
            .unwrap(),
    };
    let mut t = new_timer(p, clock, signo, thread, value.unwrap_or(id as u64));
    t.sev = sev;
    st.timers.insert((p.pid, id), t);
    Ok(id)
}

pub fn settime(p: &Process, id: i32, value: u64, interval: u64) -> Option<(u64, u64)> {
    let now = crate::arch::time::monotonic_ns();
    STATE
        .lock()
        .timers
        .get_mut(&(p.pid, id))
        .filter(|_| id >= 0)
        .map(|x| arm(x, now, value, interval))
}

pub fn gettime(p: &Process, id: i32) -> Option<(u64, u64)> {
    let now = crate::arch::time::monotonic_ns();
    // Negative ids are internal (ITIMER_REAL), never a POSIX timer.
    STATE
        .lock()
        .timers
        .get(&(p.pid, id))
        .filter(|_| id >= 0)
        .map(|x| {
            let rem = if x.deadline == 0 {
                0
            } else {
                x.deadline.saturating_sub(now).max(1)
            };
            (rem, x.interval)
        })
}

pub fn clock(p: &Process, id: i32) -> Option<i32> {
    STATE
        .lock()
        .timers
        .get(&(p.pid, id))
        .filter(|_| id >= 0)
        .map(|x| x.clock)
}

/// timer_getoverrun: the overrun count of the last delivered notification.
pub fn overrun(p: &Process, id: i32) -> Option<u32> {
    STATE
        .lock()
        .timers
        .get(&(p.pid, id))
        .filter(|_| id >= 0)
        .map(|x| x.last_overrun)
}

pub fn delete(p: &Process, id: i32) -> bool {
    let gone = id >= 0 && STATE.lock().timers.remove(&(p.pid, id)).is_some();
    if gone {
        super::signal::purge_timer_notes(p, Some(id));
    }
    gone
}

/// exec drops POSIX timers (ITIMER_REAL survives exec).
pub fn exec(p: &Process) {
    STATE
        .lock()
        .timers
        .retain(|k, _| k.0 != p.pid || k.1 == ITIMER);
    super::signal::purge_timer_notes(p, None);
}

/// A queued notification of timer `id` was dequeued: returns siginfo details
/// and records its overrun for timer_getoverrun.
pub fn consumed(p: &Process, id: i32, value: u64) -> TimerInfo {
    let mut st = STATE.lock();
    let overrun = st.timers.get_mut(&(p.pid, id)).map_or(0, |x| {
        x.queued = false;
        x.last_overrun = core::mem::take(&mut x.overrun);
        x.last_overrun
    });
    (id, overrun, value)
}

/// A notification of timer `id` was discarded or flushed unconsumed.
pub fn unqueue(p: &Process, id: i32) {
    if let Some(x) = STATE.lock().timers.get_mut(&(p.pid, id)) {
        x.queued = false;
        x.overrun = 0;
    }
}

pub fn tick(now: u64) {
    enum Fire {
        Alarm(Arc<Process>, u32),
        Timer(Arc<Process>, Option<Arc<Task>>, super::signal::Note, i32),
    }
    let mut fire = Vec::new();
    {
        let mut st = STATE.lock();
        st.timers.retain(|k, x| {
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
            if k.1 == ITIMER {
                fire.push(Fire::Alarm(p, x.signo));
                return true;
            }
            let thread = match &x.thread {
                None => None,
                Some(w) => match w.upgrade() {
                    Some(t) => Some(t),
                    None => {
                        // Target thread gone (its pending notes with it):
                        // discard, never redirect to the process.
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
            // Tentatively queued; undone below if delivery queues nothing.
            x.queued = true;
            x.overrun = missed as u32;
            let note = super::signal::Note {
                signo: x.signo,
                kind: super::signal::NoteKind::Timer {
                    id: k.1,
                    value: x.value,
                },
            };
            fire.push(Fire::Timer(p, thread, note, k.1));
            true
        });
    }
    for f in fire {
        match f {
            Fire::Alarm(p, sig) => super::signal::send_process(&p, sig),
            Fire::Timer(p, t, note, id) => {
                if !super::signal::send_timer(&p, t.as_ref(), note) {
                    unqueue(&p, id);
                }
            }
        }
    }
}
