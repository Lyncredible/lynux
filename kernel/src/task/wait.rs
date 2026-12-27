//! Wait queues and timed sleeps.
use super::{State, Task, current, current_arc, wake};
use crate::errno::*;
use crate::sync::{SpinLock, irq_restore, irq_save};
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

pub struct WaitQueue {
    waiters: SpinLock<Vec<Weak<Task>>>,
}

impl WaitQueue {
    pub const fn new() -> WaitQueue {
        WaitQueue {
            waiters: SpinLock::new(Vec::new()),
        }
    }
    fn add(&self, t: &Arc<Task>) {
        self.waiters.lock().push(Arc::downgrade(t));
    }
    fn remove(&self, t: &Arc<Task>) {
        self.waiters
            .lock()
            .retain(|w| w.strong_count() > 0 && !core::ptr::eq(w.as_ptr(), Arc::as_ptr(t)));
    }
    pub fn wake_all(&self) {
        let ws: Vec<Weak<Task>> = core::mem::take(&mut *self.waiters.lock());
        for w in ws {
            if let Some(t) = w.upgrade() {
                wake(&t);
            }
        }
    }
}

/// Woken whenever any pollable object changes state (poll/select re-check).
pub static POLL_WAIT: WaitQueue = WaitQueue::new();

static POLL_GEN: AtomicU64 = AtomicU64::new(0);

pub fn poll_wake() {
    POLL_GEN.fetch_add(1, Ordering::SeqCst);
    POLL_WAIT.wake_all();
}

/// Bumped by every poll_wake (epoll edge-triggered bookkeeping).
pub fn poll_generation() -> u64 {
    POLL_GEN.load(Ordering::SeqCst)
}

static TIMERS: SpinLock<BTreeMap<(u64, u64), Weak<Task>>> = SpinLock::new(BTreeMap::new());
static TIMER_SEQ: AtomicU64 = AtomicU64::new(0);

/// The pending sleep deadlines (monotonic ns), soonest first
/// (/proc/timer_list's hrtimer_wakeup timers).
pub fn deadlines() -> Vec<u64> {
    TIMERS.lock().keys().map(|k| k.0).collect()
}

/// Wake tasks whose deadline passed (called from the timer interrupt).
pub fn run_timers(now: u64) {
    crate::console::wake_readers();
    let mut expired = Vec::new();
    {
        let mut t = TIMERS.lock();
        while let Some((&k, _)) = t.first_key_value() {
            if k.0 > now {
                break;
            }
            expired.push(t.remove(&k).unwrap());
        }
    }
    for w in expired {
        if let Some(t) = w.upgrade() {
            wake(&t);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum WaitError {
    Interrupted,
    TimedOut,
}

impl From<WaitError> for Errno {
    fn from(e: WaitError) -> Errno {
        match e {
            WaitError::Interrupted => EINTR,
            WaitError::TimedOut => ETIMEDOUT,
        }
    }
}

/// Sleep until `cond` returns Some, a signal arrives (if `interruptible`),
/// or the monotonic `deadline` (ns) passes.
pub fn wait_event<T>(
    queues: &[&WaitQueue],
    deadline: Option<u64>,
    interruptible: bool,
    cond: impl FnMut() -> Option<T>,
) -> Result<T, WaitError> {
    wait_inner(queues, deadline, interruptible, false, cond)
}

/// Sleep uninterruptibly until `cond` returns Some, but end (Interrupted)
/// on SIGKILL (Linux TASK_KILLABLE).
pub fn wait_killable<T>(
    queues: &[&WaitQueue],
    cond: impl FnMut() -> Option<T>,
) -> Result<T, WaitError> {
    let me = current_arc();
    me.killable.store(true, Ordering::Release);
    let r = wait_inner(queues, None, false, true, cond);
    me.killable.store(false, Ordering::Release);
    r
}

fn wait_inner<T>(
    queues: &[&WaitQueue],
    deadline: Option<u64>,
    interruptible: bool,
    killable: bool,
    mut cond: impl FnMut() -> Option<T>,
) -> Result<T, WaitError> {
    let me = current_arc();
    // io_uring work of this thread ends the wait (Linux task work with
    // TWA_SIGNAL): any poll wakeup may make it ready; timeouts are due
    // at their deadline.
    let uring = interruptible && crate::io_uring::interrupts();
    loop {
        let irq = irq_save();
        // Mark ourselves asleep, then queue up, then check, so that a wakeup
        // racing with the check (from another CPU) is not lost. Asleep
        // first: wake_all empties a queue and wakes only sleeping tasks, so
        // one queued while still Running would be dropped unwoken.
        me.set_state(if interruptible {
            State::Interruptible
        } else {
            State::Uninterruptible
        });
        for q in queues {
            q.add(&me);
        }
        if uring {
            POLL_WAIT.add(&me);
        }
        // Once queued: another thread may bring a timeout forward.
        let wake_at = match (
            deadline,
            uring.then(crate::io_uring::next_deadline).flatten(),
        ) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let tkey = wake_at.map(|d| {
            let k = (d, TIMER_SEQ.fetch_add(1, Ordering::Relaxed));
            TIMERS.lock().insert(k, Arc::downgrade(&me));
            k
        });
        if uring && crate::io_uring::work_ready() {
            me.notify.store(true, Ordering::Release);
        }
        let r = if let Some(v) = cond() {
            Some(Ok(v))
        } else if (interruptible && current().signal_pending())
            || (killable && super::signal::fatal_pending(current()))
        {
            Some(Err(WaitError::Interrupted))
        } else if deadline.is_some_and(|d| crate::arch::time::monotonic_ns() >= d) {
            Some(Err(WaitError::TimedOut))
        } else {
            None
        };
        if r.is_some() {
            super::set_running();
        } else {
            super::schedule();
        }
        if let Some(k) = tkey {
            TIMERS.lock().remove(&k);
        }
        for q in queues {
            q.remove(&me);
        }
        if uring {
            POLL_WAIT.remove(&me);
        }
        irq_restore(irq);
        if let Some(r) = r {
            return r;
        }
    }
}

/// Sleep for `ns` nanoseconds (interruptible). Returns remaining ns if interrupted.
pub fn sleep_ns(ns: u64) -> Result<(), u64> {
    let deadline = crate::arch::time::monotonic_ns() + ns;
    match wait_event::<()>(&[], Some(deadline), true, || None) {
        Err(WaitError::Interrupted) => {
            Err(deadline.saturating_sub(crate::arch::time::monotonic_ns()))
        }
        _ => Ok(()),
    }
}
