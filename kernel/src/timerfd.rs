//! timerfd(2): a timer whose expirations are read as a count from an fd.
//! Armed timers are kept in a registry and expired by the timer tick, which
//! wakes readers and pollers.
use crate::errno::*;
use crate::fs::*;
use crate::sync::SpinLock;
use crate::task::wait::{WaitQueue, poll_wake, wait_event};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

pub const TFD_TIMER_ABSTIME: i32 = 1;
pub const TFD_TIMER_CANCEL_ON_SET: i32 = 2;

#[derive(Default)]
struct State {
    /// Monotonic ns; 0 = disarmed.
    deadline: u64,
    interval: u64,
    /// Expirations not yet read.
    ticks: u64,
    /// Pollers were told of them: once until they are read, as Linux's timer
    /// only goes on then.
    told: bool,
    /// Armed with an absolute wall-clock time: follows clock steps.
    wall: bool,
    /// TFD_TIMER_CANCEL_ON_SET, and a step happened since (ECANCELED).
    cancel: bool,
    canceled: bool,
    /// The last timerfd_settime flags (fdinfo).
    flags: i32,
}

pub struct TimerFd {
    pub clock: i32,
    st: SpinLock<State>,
    head: crate::epoll::PollHead,
    wq: WaitQueue,
    ino: u64,
}

static ARMED: SpinLock<Vec<Weak<TimerFd>>> = SpinLock::new(Vec::new());
/// Timers armed with an absolute wall-clock time.
static WALL: SpinLock<Vec<Weak<TimerFd>>> = SpinLock::new(Vec::new());

impl TimerFd {
    pub fn new(clock: i32) -> Arc<TimerFd> {
        Arc::new(TimerFd {
            clock,
            st: SpinLock::new(State::default()),
            wq: WaitQueue::new(),
            head: crate::epoll::PollHead::new(),
            ino: procfs_ino(),
        })
    }

    /// Arm with the first expiry `delay` ns from now (None disarms). A
    /// first expiry already past counts the periods since then, keeping
    /// the phase. Returns the old (remaining, interval); unread
    /// expirations are discarded.
    /// `wall`: an absolute CLOCK_REALTIME time, with `cancel` for
    /// TFD_TIMER_CANCEL_ON_SET.
    pub fn set(
        self: &Arc<Self>,
        delay: Option<i64>,
        interval: u64,
        wall: bool,
        cancel: bool,
    ) -> (u64, u64) {
        let now = crate::arch::time::monotonic_ns();
        let (old, armed, fired) = {
            let mut s = self.st.lock();
            expire(&mut s, now);
            let old = remaining(&s, now);
            s.ticks = 0;
            s.interval = interval;
            s.wall = wall && delay.is_some();
            s.cancel = s.wall && cancel;
            s.canceled = false;
            s.deadline = match delay {
                None => 0,
                Some(d) if d > 0 => now + d as u64,
                Some(d) => {
                    let ago = d.unsigned_abs();
                    match ago.checked_div(interval) {
                        Some(m) => {
                            s.ticks = m + 1;
                            now + interval - ago % interval
                        }
                        None => {
                            s.ticks = 1;
                            0
                        }
                    }
                }
            };
            s.told = s.ticks > 0;
            (old, s.deadline != 0, s.ticks > 0)
        };
        if fired {
            self.wq.wake_all();
            self.head.wake(POLLIN);
        }
        let me = |w: &Weak<TimerFd>| core::ptr::eq(w.as_ptr(), Arc::as_ptr(self));
        if armed {
            let mut a = ARMED.lock();
            a.retain(|w| w.strong_count() > 0 && !me(w));
            a.push(Arc::downgrade(self));
        }
        let mut w = WALL.lock();
        w.retain(|x| x.strong_count() > 0 && !me(x));
        if self.st.lock().wall {
            w.push(Arc::downgrade(self));
        }
        old
    }

    pub fn get(&self) -> (u64, u64) {
        let now = crate::arch::time::monotonic_ns();
        let mut s = self.st.lock();
        expire(&mut s, now);
        remaining(&s, now)
    }

    pub fn set_flags(&self, flags: i32) {
        self.st.lock().flags = flags;
    }

    /// TFD_IOC_SET_TICKS.
    pub fn set_ticks(&self, n: u64) {
        self.st.lock().ticks = n;
        self.wq.wake_all();
        self.head.wake(POLLIN);
    }
}

fn remaining(s: &State, now: u64) -> (u64, u64) {
    let r = if s.deadline == 0 {
        0
    } else {
        s.deadline.saturating_sub(now).max(1)
    };
    (r, s.interval)
}

/// Count expirations up to `now`; true if any.
fn expire(s: &mut State, now: u64) -> bool {
    if s.deadline == 0 || s.deadline > now {
        return false;
    }
    match (now - s.deadline).checked_div(s.interval) {
        Some(m) => {
            s.ticks = s.ticks.saturating_add(m + 1);
            s.deadline += (m + 1) * s.interval;
        }
        None => {
            s.ticks = s.ticks.saturating_add(1);
            s.deadline = 0;
        }
    }
    true
}

/// The wall clock was stepped by `delta` ns: absolute wall-clock timers
/// move with it (in monotonic terms), and CANCEL_ON_SET ones are canceled.
pub fn clock_was_set(delta: i64) {
    let now = crate::arch::time::monotonic_ns();
    let timers: Vec<Arc<TimerFd>> = WALL.lock().iter().filter_map(|w| w.upgrade()).collect();
    for t in timers {
        {
            let mut s = t.st.lock();
            if s.deadline != 0 {
                // In monotonic terms the deadline moves by -delta. Past
                // now, count every period elapsed since it and keep the
                // phase (as expire, in i128: it may be before boot).
                let d = s.deadline as i128 - delta as i128;
                let now = now as i128;
                if d > now {
                    s.deadline = d as u64;
                } else if s.interval == 0 {
                    s.ticks = s.ticks.saturating_add(1);
                    s.deadline = 0;
                } else {
                    let iv = s.interval as i128;
                    let m = (now - d) / iv + 1;
                    s.ticks = s.ticks.saturating_add(m.min(u64::MAX as i128) as u64);
                    s.deadline = (d + m * iv).max(1) as u64;
                }
            }
            if s.cancel {
                s.canceled = true;
            }
        }
        t.wq.wake_all();
        t.head.tell(POLLIN);
    }
    poll_wake();
}

/// Timer tick: expire armed timerfds and wake their waiters.
pub fn tick(now: u64) {
    let mut fired = Vec::new();
    ARMED.lock().retain(|w| {
        let Some(t) = w.upgrade() else {
            return false;
        };
        let mut s = t.st.lock();
        // Or someone who asked for the time saw it expire first.
        expire(&mut s, now);
        if s.ticks != 0 && !s.told {
            s.told = true;
            fired.push(t.clone());
        }
        s.deadline != 0
    });
    if !fired.is_empty() {
        for t in fired {
            t.wq.wake_all();
            t.head.tell(POLLIN);
        }
        poll_wake();
    }
}

impl Node for TimerFd {
    fn wchan(&self, w: crate::fs::Wait) -> Option<&'static str> {
        let _ = w;
        Some("do_wait_intr_irq")
    }
    fn fdinfo(&self) -> alloc::string::String {
        let (value, interval) = self.get();
        let (ticks, flags) = {
            let s = self.st.lock();
            (s.ticks, s.flags)
        };
        let ts = |ns: u64| (ns / 1_000_000_000, ns % 1_000_000_000);
        let (v, i) = (ts(value), ts(interval));
        alloc::format!(
            "clockid: {}\nticks: {}\nsettime flags: 0{:o}\nit_value: ({}, {})\nit_interval: ({}, {})\n",
            self.clock,
            ticks,
            flags,
            v.0,
            v.1,
            i.0,
            i.1
        )
    }
    fn stat(&self) -> Stat {
        Stat {
            dev: 10,
            ino: self.ino,
            mode: 0o600,
            nlink: 1,
            ..Default::default()
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn is_stream(&self) -> bool {
        true
    }
    fn read_at(&self, _off: u64, buf: &mut [u8], nb: bool) -> KResult<usize> {
        if buf.len() < 8 {
            return Err(EINVAL);
        }
        let r = wait_event(&[&self.wq], None, true, || {
            let mut s = self.st.lock();
            if core::mem::take(&mut s.canceled) {
                (s.ticks, s.told) = (0, false);
                return Some(Err(ECANCELED));
            }
            expire(&mut s, crate::arch::time::monotonic_ns());
            if s.ticks == 0 {
                return if nb { Some(Err(EAGAIN)) } else { None };
            }
            s.told = false;
            buf[..8].copy_from_slice(&core::mem::take(&mut s.ticks).to_le_bytes());
            Some(Ok(8))
        });
        r.unwrap_or(Err(ERESTARTSYS))
    }
    fn write_at(&self, _off: u64, _buf: &[u8], _nb: bool) -> KResult<usize> {
        Err(EINVAL)
    }
    fn ioctl(&self, cmd: u32, arg: u64) -> KResult<u64> {
        const TFD_IOC_SET_TICKS: u32 = 0x4008_5400;
        if cmd != TFD_IOC_SET_TICKS {
            return Err(ENOTTY);
        }
        let n: u64 = crate::uaccess::read(arg)?;
        if n == 0 {
            return Err(EINVAL);
        }
        self.set_ticks(n);
        Ok(0)
    }
    fn poll_heads(&self, f: &mut dyn FnMut(&crate::epoll::PollHead)) {
        f(&self.head)
    }
    fn poll(&self) -> u16 {
        let mut s = self.st.lock();
        expire(&mut s, crate::arch::time::monotonic_ns());
        if s.ticks > 0 || s.canceled { POLLIN } else { 0 }
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
