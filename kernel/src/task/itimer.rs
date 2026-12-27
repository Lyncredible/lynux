//! Interval timers (setitimer: ITIMER_REAL / alarm, ITIMER_VIRTUAL,
//! ITIMER_PROF) and POSIX timers (timer_create): deadlines checked by the
//! timer tick, delivering a signal to the process or one thread. A timer on
//! a CPU-time clock counts that process's or thread's CPU time instead of
//! wall time.
//!
//! A POSIX timer expiry queues a `Note` in its target's pending set
//! (signal::send_timer), where dequeue consumes it (`consumed`). A timer has
//! at most one notification queued; expirations meanwhile count as overruns.
use super::{Process, Task};
use crate::errno::{EINVAL, ESRCH, KResult};
use crate::sync::SpinLock;
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

/// Timer ids used for setitimer's ITIMER_REAL, ITIMER_VIRTUAL and
/// ITIMER_PROF (`-1 - which`).
const ITIMER: i32 = -1;
const ITIMER_LAST: i32 = -3;

/// What a CPU-time timer counts: a process's or one thread's time.
#[derive(Clone)]
pub enum CpuSrc {
    Process(Weak<Process>),
    Thread(Weak<Task>),
}

/// A CPU-time clock: the source and Linux's CPUCLOCK kind (0 PROF: user
/// plus system, 1 VIRT: user only, both in ticks; 2 SCHED: exact).
#[derive(Clone)]
pub struct CpuClock {
    pub src: CpuSrc,
    pub kind: i32,
}

impl CpuClock {
    /// The clock's current value in ns; None once its process or thread
    /// is gone.
    fn now(&self) -> Option<u64> {
        use super::acct::{process_runtime, process_ticks};
        let sched = self.kind == 2;
        let (u, s) = match &self.src {
            CpuSrc::Process(p) if sched => return Some(process_runtime(&*p.upgrade()?)),
            CpuSrc::Thread(t) if sched => return Some(t.upgrade()?.runtime_ns()),
            CpuSrc::Process(p) => process_ticks(&*p.upgrade()?),
            CpuSrc::Thread(t) => t.upgrade()?.times.get(),
        };
        Some(if self.kind == 1 { u } else { u + s })
    }
}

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
    /// A CPU-time clock: deadlines are in that clock's ns.
    cpu: Option<CpuClock>,
    /// Armed with TIMER_ABSTIME on a wall clock: follows clock steps.
    wall: bool,
    /// How far before boot a step moved the deadline (ns), when it then
    /// reads 1: the expiry is due, and the next keeps its phase.
    behind: u64,
}

/// The current time on a timer's clock (None: its CPU clock's owner is gone).
fn clock_now(cpu: &Option<CpuClock>, mono: u64) -> Option<u64> {
    match cpu {
        None => Some(mono),
        Some(c) => c.now(),
    }
}

/// A timer's clock, cloned out so its time can be read without STATE held
/// (reading CPU time takes the process's thread list lock).
fn cpu_of(p: &Process, id: i32) -> Option<Option<CpuClock>> {
    STATE.lock().timers.get(&(p.pid, id)).map(|x| x.cpu.clone())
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
            Some(th) if notify & 4 != 0 => ("tid", crate::pidns::vnr(th.tid())),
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
        cpu: None,
        wall: false,
        behind: 0,
    }
}

/// setitimer: set interval timer `which` (0 REAL, 1 VIRTUAL, 2 PROF) to
/// (value, interval) in ns; returns the previous (remaining, interval).
pub fn set(p: &Arc<Process>, which: i32, value: u64, interval: u64) -> (u64, u64) {
    let cpu = (which != 0).then(|| CpuClock {
        src: CpuSrc::Process(Arc::downgrade(p)),
        kind: if which == 1 { 1 } else { 0 },
    });
    let now = clock_now(&cpu, crate::arch::time::monotonic_ns()).unwrap_or(0);
    let signo = match which {
        0 => super::signal::SIGALRM,
        1 => super::signal::SIGVTALRM,
        _ => super::signal::SIGPROF,
    };
    let mut st = STATE.lock();
    let x = st.timers.entry((p.pid, ITIMER - which)).or_insert_with(|| {
        let mut t = new_timer(p, 1, signo, None, 0);
        t.cpu = cpu;
        t
    });
    arm(x, now, value, interval)
}

/// getitimer: (remaining, interval) of interval timer `which`.
pub fn get(p: &Arc<Process>, which: i32) -> (u64, u64) {
    remaining(p, ITIMER - which).unwrap_or((0, 0))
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
    cpu: Option<CpuClock>,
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
    t.cpu = cpu;
    st.timers.insert((p.pid, id), t);
    Ok(id)
}

/// Arm POSIX timer `id`: the previous (remaining, interval). With `abs`, a
/// CPU-time timer's `value` is a time on its own clock (Linux samples the
/// timer's thread or process, not the caller). ESRCH once that thread or
/// process is gone, as Linux.
pub fn settime(p: &Process, id: i32, value: u64, interval: u64, abs: bool) -> KResult<(u64, u64)> {
    // Negative ids are internal (the interval timers), never a POSIX timer.
    if id < 0 {
        return Err(EINVAL);
    }
    let cpu = cpu_of(p, id).ok_or(EINVAL)?;
    let now = clock_now(&cpu, crate::arch::time::monotonic_ns()).ok_or(ESRCH)?;
    let value = if abs && cpu.is_some() && value != 0 {
        value.saturating_sub(now).max(1)
    } else {
        value
    };
    STATE
        .lock()
        .timers
        .get_mut(&(p.pid, id))
        .map(|x| {
            // CLOCK_REALTIME, CLOCK_REALTIME_ALARM, CLOCK_TAI.
            x.wall = abs && value != 0 && matches!(x.clock, 0 | 8 | 11);
            x.behind = 0;
            arm(x, now, value, interval)
        })
        .ok_or(EINVAL)
}

/// The wall clock was stepped by `delta` ns: absolute wall-clock timers
/// keep their wall-clock deadline, so it moves by -delta in monotonic
/// terms. One now past is due at the next tick, which counts the periods
/// missed since it as overruns and keeps its phase.
/// CLOCK_TAI moves by `delta + tai`.
pub fn clock_was_set(delta: i64, tai: i64) {
    for x in STATE.lock().timers.values_mut() {
        let delta = if x.clock == 11 { delta + tai } else { delta };
        if !x.wall || x.deadline == 0 || delta == 0 {
            continue;
        }
        let d = x.deadline as i128 - x.behind as i128 - delta as i128;
        x.deadline = d.max(1) as u64;
        x.behind = (1 - d).clamp(0, u64::MAX as i128) as u64;
    }
}

/// Whether POSIX timer `id` counts CPU time.
pub fn is_cpu(p: &Process, id: i32) -> bool {
    id >= 0 && matches!(cpu_of(p, id), Some(Some(_)))
}

pub fn gettime(p: &Process, id: i32) -> Option<(u64, u64)> {
    if id < 0 {
        return None;
    }
    remaining(p, id)
}

fn remaining(p: &Process, id: i32) -> Option<(u64, u64)> {
    // A CPU-time timer whose thread or process is gone reads as disarmed,
    // interval included (Linux posix_cpu_timer_get).
    let Some(now) = clock_now(&cpu_of(p, id)?, crate::arch::time::monotonic_ns()) else {
        return Some((0, 0));
    };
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

/// exec drops POSIX timers (the interval timers survive exec).
pub fn exec(p: &Process) {
    STATE
        .lock()
        .timers
        .retain(|k, _| k.0 != p.pid || (ITIMER_LAST..=ITIMER).contains(&k.1));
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
    // CPU-time timers: read their clocks first, without STATE held.
    let cpus: Vec<((u32, i32), CpuClock)> = STATE
        .lock()
        .timers
        .iter()
        .filter(|(_, x)| x.deadline != 0)
        .filter_map(|(k, x)| Some((*k, x.cpu.clone()?)))
        .collect();
    let cpu_now: BTreeMap<(u32, i32), Option<u64>> =
        cpus.into_iter().map(|(k, c)| (k, c.now())).collect();
    {
        let mut st = STATE.lock();
        st.timers.retain(|k, x| {
            let Some(p) = x.proc.upgrade() else {
                return false;
            };
            let now = match &x.cpu {
                None => now,
                // Armed since the clocks were read: next tick.
                Some(_) => match cpu_now.get(k) {
                    Some(Some(n)) => *n,
                    _ => return true,
                },
            };
            if x.deadline == 0 || x.deadline > now {
                return true;
            }
            // The true deadline, which a clock step may have put before boot.
            let base = x.deadline as i128 - core::mem::take(&mut x.behind) as i128;
            let missed = match (now as i128 - base).checked_div(x.interval as i128) {
                Some(m) => {
                    x.deadline = (base + (m + 1) * x.interval as i128) as u64;
                    m.min(u64::MAX as i128) as u64
                }
                None => {
                    x.deadline = 0;
                    0
                }
            };
            if x.signo == 0 {
                return true;
            }
            if (ITIMER_LAST..=ITIMER).contains(&k.1) {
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
