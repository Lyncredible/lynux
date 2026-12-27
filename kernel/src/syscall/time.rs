//! Time syscalls.
use crate::arch::time::{monotonic_ns, realtime_ns};
use crate::errno::*;
use crate::ntp::{NTP, STA_NANO};
use crate::task::current;
use crate::uaccess;

pub fn clock_ns(id: i32) -> KResult<u64> {
    match id {
        0 | 5 | 8 => Ok(realtime_ns()), // REALTIME(_COARSE,_ALARM)
        11 => Ok(realtime_ns().saturating_add_signed(crate::arch::time::tai_ns())),
        // MONOTONIC(_RAW,_COARSE), BOOTTIME(_ALARM): offset by the time namespace.
        4 => Ok(crate::ns::clock_to_ns(
            id,
            crate::arch::time::monotonic_raw_ns(),
        )),
        1 | 6 | 7 | 9 => Ok(crate::ns::clock_to_ns(id, monotonic_ns())),
        2 => Ok(crate::task::acct::process_runtime(&current().process)),
        3 => Ok(current().runtime_ns()),
        id if id < 0 => cpu_clock(id),
        _ => Err(EINVAL),
    }
}

/// Dynamic CPU clocks (clock_getcpuclockid / pthread_getcpuclockid):
/// ~pid << 3 | type, with bit 2 set for a thread clock.
fn cpu_clock(id: i32) -> KResult<u64> {
    let pid = (!(id >> 3)) as u32;
    // CPUCLOCK_SCHED is exact, the others count ticks.
    let (ran, (u, s)) = if id & 4 != 0 {
        let t = if pid == 0 {
            Some(crate::task::current_arc())
        } else {
            // Only the caller's own (pid_for_clock).
            crate::pidns::find_task(pid)
                .filter(|t| alloc::sync::Arc::ptr_eq(&t.process, &current().process))
        };
        let t = t.ok_or(EINVAL)?;
        (t.runtime_ns(), t.times.get())
    } else {
        // The caller's own thread number names its process, too.
        let p = if pid == 0 || pid == crate::pidns::vnr(current().tid()) {
            Some(current().process.clone())
        } else {
            crate::pidns::find_process(pid)
        };
        let p = p.ok_or(EINVAL)?;
        use crate::task::acct::{process_runtime, process_ticks};
        (process_runtime(&p), process_ticks(&p))
    };
    Ok(match id & 3 {
        0 => u + s, // CPUCLOCK_PROF
        1 => u,     // CPUCLOCK_VIRT
        2 => ran,   // CPUCLOCK_SCHED
        _ => return Err(EINVAL),
    })
}

fn put_ts(addr: u64, ns: u64) -> KResult<()> {
    uaccess::write::<[i64; 2]>(
        addr,
        [(ns / 1_000_000_000) as i64, (ns % 1_000_000_000) as i64],
    )
}

fn get_ts(addr: u64) -> KResult<u64> {
    let [s, n]: [i64; 2] = uaccess::read(addr)?;
    if s < 0 || !(0..1_000_000_000).contains(&n) {
        return Err(EINVAL);
    }
    Ok(s as u64 * 1_000_000_000 + n as u64)
}

pub fn sys_clock_gettime(id: i32, tp: u64) -> KResult<u64> {
    put_ts(tp, clock_ns(id)?)?;
    Ok(0)
}

pub fn sys_clock_getres(id: i32, tp: u64) -> KResult<u64> {
    clock_ns(id)?;
    process_clock(id)?;
    if tp != 0 {
        // The _COARSE clocks tick (TICK_NSEC); the rest are high-resolution.
        let res = if matches!(id, 5 | 6) {
            1_000_000_000 / crate::arch::time::HZ
        } else {
            1
        };
        put_ts(tp, res)?;
    }
    Ok(0)
}

/// A process's CPU clock takes the number of a thread that isn't the first
/// for reading only.
fn process_clock(id: i32) -> KResult<()> {
    let pid = (!(id >> 3)) as u32;
    if id < 0 && id & 7 < 3 && pid != 0 && crate::pidns::find_process(pid).is_none() {
        return Err(EINVAL);
    }
    Ok(())
}

/// settimeofday's timezone (minutes west, DST type), reported back.
static SYS_TZ: crate::sync::SpinLock<[i32; 2]> = crate::sync::SpinLock::new([0, 0]);
/// Wakes absolute CLOCK_REALTIME sleepers when the clock is stepped.
static CLOCK_WQ: crate::task::wait::WaitQueue = crate::task::wait::WaitQueue::new();
static CLOCK_SEQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// An absolute deadline: monotonic ns, or wall-clock (CLOCK_REALTIME) ns,
/// which a clock step moves.
#[derive(Clone, Copy)]
pub enum Deadline {
    Mono(u64),
    Wall(u64),
    /// On CLOCK_TAI: follows clock steps and TAI offset changes.
    Tai(u64),
}

/// wait_event with a deadline that may be on the wall clock: woken by a
/// clock step, the wait goes on until the new wall-clock deadline.
pub fn wait_until<T>(
    queues: &[&crate::task::wait::WaitQueue],
    dl: Option<Deadline>,
    interruptible: bool,
    mut cond: impl FnMut() -> Option<T>,
) -> Result<T, crate::task::wait::WaitError> {
    use crate::task::wait::{WaitError, wait_event};
    use core::sync::atomic::Ordering::{Acquire, Relaxed};
    let t = match dl {
        None => return wait_event(queues, None, interruptible, cond),
        Some(Deadline::Mono(m)) => return wait_event(queues, Some(m), interruptible, cond),
        Some(Deadline::Wall(t)) => (t, false),
        Some(Deadline::Tai(t)) => (t, true),
    };
    let (t, tai) = t;
    let mut qs = queues.to_vec();
    qs.push(&CLOCK_WQ);
    loop {
        // The sequence first: a step after this load changes it, so the
        // check below (made once registered) catches it even if the step's
        // wake came before. Acquire pairs with step_clock's Release, so a
        // step this load sees is in the time read next.
        let seq = CLOCK_SEQ.load(Acquire);
        let now = if tai {
            clock_ns(11).unwrap_or(0)
        } else {
            realtime_ns()
        };
        if now >= t {
            return cond().ok_or(WaitError::TimedOut);
        }
        let m = monotonic_ns() + (t - now);
        match wait_event(&qs, Some(m), interruptible, || match cond() {
            Some(v) => Some(Some(v)),
            None => (CLOCK_SEQ.load(Relaxed) != seq).then_some(None),
        }) {
            Ok(Some(v)) => return Ok(v),
            Ok(None) | Err(WaitError::TimedOut) => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Step the wall clock to `ns` and let what depends on it follow.
fn step_clock(ns: u64) {
    let d = crate::arch::time::set_realtime(ns);
    // TK_CLEAR_NTP.
    crate::ntp::NTP.lock().clear();
    crate::ntp::stepped();
    crate::timerfd::clock_was_set(d);
    crate::task::itimer::clock_was_set(d, 0);
    CLOCK_SEQ.fetch_add(1, core::sync::atomic::Ordering::Release);
    CLOCK_WQ.wake_all();
}

fn may_set_time() -> KResult<()> {
    if crate::task::cred::capable(crate::task::cred::CAP_SYS_TIME) {
        Ok(())
    } else {
        Err(EPERM)
    }
}

/// A new wall time `ns`, as Linux: not before the boot (monotonic) time.
fn valid_wall(ns: i128) -> KResult<u64> {
    if ns < monotonic_ns() as i128 || ns > (1i128 << 62) {
        return Err(EINVAL);
    }
    Ok(ns as u64)
}

pub fn sys_clock_settime(id: i32, tp: u64) -> KResult<u64> {
    // Linux checks the clock before it reads the time.
    if id > 0 {
        return Err(EINVAL);
    }
    let [s, ns]: [i64; 2] = uaccess::read(tp)?;
    if id != 0 {
        // Only CLOCK_REALTIME is settable (CPU clocks: EPERM).
        return Err(EPERM);
    }
    if s < 0 || !(0..1_000_000_000).contains(&ns) {
        return Err(EINVAL);
    }
    may_set_time()?;
    step_clock(valid_wall(s as i128 * 1_000_000_000 + ns as i128)?);
    Ok(0)
}

pub fn sys_settimeofday(tv: u64, tz: u64) -> KResult<u64> {
    let t = if tv != 0 {
        let [s, us]: [i64; 2] = uaccess::read(tv)?;
        if s < 0 || !(0..1_000_000).contains(&us) {
            return Err(EINVAL);
        }
        Some(s as i128 * 1_000_000_000 + us as i128 * 1000)
    } else {
        None
    };
    let z = if tz != 0 {
        let z: [i32; 2] = uaccess::read(tz)?;
        if !(-15 * 60..=15 * 60).contains(&z[0]) {
            return Err(EINVAL);
        }
        Some(z)
    } else {
        None
    };
    may_set_time()?;
    if let Some(z) = z {
        *SYS_TZ.lock() = z;
        crate::arch::time::vvar_set_tz(z);
    }
    if let Some(t) = t {
        step_clock(valid_wall(t)?);
    }
    Ok(0)
}

pub fn sys_adjtimex(buf: u64) -> KResult<u64> {
    sys_clock_adjtime(0, buf)
}

/// clock_adjtime(2) on CLOCK_REALTIME (struct timex).
pub fn sys_clock_adjtime(id: i32, buf: u64) -> KResult<u64> {
    const ADJ_OFFSET: u32 = 0x1;
    const ADJ_FREQUENCY: u32 = 0x2;
    const ADJ_MAXERROR: u32 = 0x4;
    const ADJ_ESTERROR: u32 = 0x8;
    const ADJ_STATUS: u32 = 0x10;
    const ADJ_TIMECONST: u32 = 0x20;
    const ADJ_TAI: u32 = 0x80;
    const ADJ_SETOFFSET: u32 = 0x100;
    const ADJ_MICRO: u32 = 0x1000;
    const ADJ_NANO: u32 = 0x2000;
    const ADJ_TICK: u32 = 0x4000;
    const ADJ_OFFSET_SINGLESHOT: u32 = 0x8001;
    const ADJ_OFFSET_SS_READ: u32 = 0xa001;
    // Linux copies the timex before looking at the clock.
    let mut tx = [0u8; 208];
    uaccess::read_bytes(buf, &mut tx)?;
    if id != 0 {
        return Err(EINVAL);
    }
    let g = |o: usize| i64::from_le_bytes(tx[o..o + 8].try_into().unwrap());
    let modes = u32::from_le_bytes(tx[0..4].try_into().unwrap());
    let ss = modes == ADJ_OFFSET_SINGLESHOT || modes == ADJ_OFFSET_SS_READ;
    if ss && modes & !(ADJ_OFFSET_SINGLESHOT | ADJ_OFFSET_SS_READ) != 0 {
        return Err(EINVAL);
    }
    if modes != 0 && modes != ADJ_OFFSET_SS_READ {
        may_set_time()?;
    }
    // Validation first (timekeeping_validate_timex).
    if !ss && modes & ADJ_TICK != 0 && !(9000..=11000).contains(&g(88)) {
        return Err(EINVAL);
    }
    // ADJ_SETOFFSET's fraction is ns only with ADJ_NANO in modes.
    let lim = if modes & ADJ_NANO != 0 {
        1_000_000_000
    } else {
        1_000_000
    };
    if !ss && modes & ADJ_SETOFFSET != 0 && !(0..lim).contains(&g(80)) {
        return Err(EINVAL);
    }
    // freq times PPM_SCALE must fit.
    const PPM_SCALE: i64 = 1000 << 16;
    if !ss
        && modes & ADJ_FREQUENCY != 0
        && !(i64::MIN / PPM_SCALE..=i64::MAX / PPM_SCALE).contains(&g(16))
    {
        return Err(EINVAL);
    }
    if !ss && modes & ADJ_SETOFFSET != 0 {
        let d = g(72) as i128 * 1_000_000_000 + g(80) as i128 * (1_000_000_000 / lim) as i128;
        step_clock(valid_wall(realtime_ns() as i128 + d)?);
    }
    let mut tai_d = 0;
    let mut n = NTP.lock();
    let offset = if ss {
        // adjtime (ADJ_ADJTIME): independent of the PLL.
        let old = n.time_adjust;
        if modes == ADJ_OFFSET_SINGLESHOT {
            n.set_adjust(g(8));
        }
        old
    } else {
        // process_adjtimex_modes, in its order.
        if modes & ADJ_STATUS != 0 {
            n.set_status(g(40) as i32 as i64);
        }
        if modes & ADJ_NANO != 0 {
            n.time_status |= STA_NANO;
        }
        if modes & ADJ_MICRO != 0 {
            n.time_status &= !STA_NANO;
        }
        if modes & ADJ_FREQUENCY != 0 {
            n.set_freq(g(16));
        }
        if modes & ADJ_MAXERROR != 0 {
            n.time_maxerror = g(24).clamp(0, crate::ntp::NTP_PHASE_LIMIT);
        }
        if modes & ADJ_ESTERROR != 0 {
            n.time_esterror = g(32).clamp(0, crate::ntp::NTP_PHASE_LIMIT);
        }
        if modes & ADJ_TIMECONST != 0 {
            n.set_constant(g(48));
        }
        if modes & ADJ_TAI != 0 && (0..=crate::ntp::MAX_TAI_OFFSET).contains(&g(48)) {
            tai_d = (g(48) - n.tai as i64) * 1_000_000_000;
            n.tai = g(48) as i32;
            crate::arch::time::set_tai(n.tai);
        }
        if modes & ADJ_OFFSET != 0 {
            n.set_offset(g(8));
        }
        if modes & ADJ_TICK != 0 {
            n.tick_usec = g(88);
        }
        if modes & (ADJ_TICK | ADJ_FREQUENCY | ADJ_OFFSET) != 0 {
            n.frequency_changed();
        }
        n.offset()
    };
    let nano = n.time_status & STA_NANO != 0;
    let now = realtime_ns();
    let (result, sec, tai) = n.result((now / 1_000_000_000) as i64);
    let put = |t: &mut [u8; 208], o: usize, v: i64| t[o..o + 8].copy_from_slice(&v.to_le_bytes());
    put(&mut tx, 8, offset);
    put(&mut tx, 16, n.freq());
    put(&mut tx, 24, n.time_maxerror);
    put(&mut tx, 32, n.time_esterror);
    tx[40..44].copy_from_slice(&(n.time_status as i32).to_le_bytes());
    put(&mut tx, 48, n.time_constant);
    put(&mut tx, 56, 1); // precision (us)
    put(&mut tx, 64, 500 << 16); // tolerance: MAXFREQ_SCALED / PPM_SCALE
    put(&mut tx, 72, sec);
    let frac = now % 1_000_000_000;
    put(&mut tx, 80, if nano { frac } else { frac / 1000 } as i64);
    put(&mut tx, 88, n.tick_usec);
    tx[160..164].copy_from_slice(&tai.to_le_bytes());
    drop(n);
    if tai_d != 0 {
        tai_was_set(tai_d);
    }
    uaccess::write_bytes(buf, &tx)?;
    Ok(result as u64)
}

/// A leap second from ntp::tick: the wall clock moves by `secs` and the
/// TAI offset becomes `tai` (CLOCK_TAI doesn't move), in one update; what
/// depends on the wall clock follows (clock_was_set).
pub fn leap_step(secs: i64, tai: i32) {
    crate::arch::time::leap(secs, tai);
    crate::ntp::stepped();
    let d = secs * 1_000_000_000;
    crate::timerfd::clock_was_set(d);
    crate::task::itimer::clock_was_set(d, -d);
    CLOCK_SEQ.fetch_add(1, core::sync::atomic::Ordering::Release);
    CLOCK_WQ.wake_all();
}

/// ADJ_TAI changed the offset by `d` ns: CLOCK_TAI timers and sleeps
/// follow.
fn tai_was_set(d: i64) {
    crate::task::itimer::clock_was_set(0, d);
    CLOCK_SEQ.fetch_add(1, core::sync::atomic::Ordering::Release);
    CLOCK_WQ.wake_all();
}

pub fn sys_gettimeofday(tv: u64, tz: u64) -> KResult<u64> {
    if tz != 0 {
        uaccess::write::<[i32; 2]>(tz, *SYS_TZ.lock())?;
    }
    if tv != 0 {
        let ns = realtime_ns();
        uaccess::write::<[i64; 2]>(
            tv,
            [
                (ns / 1_000_000_000) as i64,
                ((ns % 1_000_000_000) / 1000) as i64,
            ],
        )?;
    }
    Ok(0)
}

pub fn sys_time(t: u64) -> KResult<u64> {
    let s = realtime_ns() / 1_000_000_000;
    if t != 0 {
        uaccess::write::<i64>(t, s as i64)?;
    }
    Ok(s)
}

pub fn sys_nanosleep(req: u64, rem: u64) -> KResult<u64> {
    let ns = get_ts(req)?;
    sleep_until(monotonic_ns().saturating_add(ns), rem)
}

/// A relative sleep to monotonic `deadline`. Interrupted, the time left
/// goes to `rem`, and it resumes to the same deadline unless a handler
/// runs (Linux restart block).
fn sleep_until(deadline: u64, rem: u64) -> KResult<u64> {
    use crate::task::wait::{WaitError, wait_event};
    match wait_event::<()>(&[], Some(deadline), true, || None) {
        Err(WaitError::Interrupted) => {
            if rem != 0 {
                put_ts(rem, deadline.saturating_sub(monotonic_ns()))?;
            }
            current().inner.lock().restart =
                Some(alloc::boxed::Box::new(move || sleep_until(deadline, rem)));
            Err(ERESTART_RESTARTBLOCK)
        }
        _ => Ok(0),
    }
}

pub fn sys_clock_nanosleep(id: i32, flags: i32, req: u64, rem: u64) -> KResult<u64> {
    // Linux's clockid_to_kclock (EINVAL) and a clock that cannot sleep
    // (EOPNOTSUPP) come before the copy: the thread CPU clock, the raw
    // and coarse clocks, the auxiliary clocks and descriptor clocks.
    match id {
        0 | 1 | 2 | 7 | 8 | 9 | 11 => {}
        3..=6 | 16..=23 => return Err(EOPNOTSUPP),
        i if i < 0 && i & 7 == 3 => return Err(EOPNOTSUPP),
        i if i < 0 => {}
        _ => return Err(EINVAL),
    }
    let ns = get_ts(req)?;
    if id < 0 || id == 2 {
        // CLOCK_PROCESS_CPUTIME_ID is the caller's process clock.
        let id = if id == 2 { !0 << 3 | 2 } else { id };
        return cpu_nanosleep(id, flags & 1 != 0, ns, rem);
    }
    if flags & 1 != 0 && matches!(id, 0 | 8 | 11) {
        // Absolute wall-clock time: follows clock steps.
        let dl = if id == 11 {
            Deadline::Tai(ns)
        } else {
            Deadline::Wall(ns)
        };
        return match wait_until(&[], Some(dl), true, || None::<()>) {
            Ok(()) | Err(crate::task::wait::WaitError::TimedOut) => Ok(0),
            // Absolute: restarts as is unless a handler runs.
            Err(_) => Err(ERESTARTNOHAND),
        };
    }
    let now = clock_ns(id)?;
    if flags & 1 == 0 {
        return sleep_until(monotonic_ns().saturating_add(ns), rem);
    }
    match crate::task::wait::sleep_ns(ns.saturating_sub(now)) {
        Ok(()) => Ok(0),
        Err(_) => Err(ERESTARTNOHAND),
    }
}

pub fn sys_times(buf: u64) -> KResult<u64> {
    use crate::task::acct::{clock_t, process_times};
    let p = &current().process;
    if buf != 0 {
        let (u, s) = process_times(p);
        let (cu, cs) = p.child_times.get();
        uaccess::write::<[i64; 4]>(buf, [u, s, cu, cs].map(|x| clock_t(x) as i64))?;
    }
    Ok(clock_t(monotonic_ns()))
}

// ITIMER_REAL via a per-process deadline checked by the timer tick.
pub fn sys_alarm(secs: u32) -> KResult<u64> {
    let p = &current().process;
    let old = crate::task::itimer::set(
        p,
        0,
        if secs == 0 {
            0
        } else {
            secs as u64 * 1_000_000_000
        },
        0,
    );
    Ok(old.0.div_ceil(1_000_000_000))
}

pub fn sys_setitimer(which: i32, new: u64, old: u64) -> KResult<u64> {
    // Linux reads and checks the new value before looking at `which`.
    let [is, iu, vs, vu]: [i64; 4] = if new != 0 {
        uaccess::read(new)?
    } else {
        [0; 4]
    };
    let valid = |s: i64, u: i64| s >= 0 && (0..1_000_000).contains(&u);
    if !valid(is, iu) || !valid(vs, vu) {
        return Err(EINVAL);
    }
    // ITIMER_REAL counts wall time; ITIMER_VIRTUAL user CPU time and
    // ITIMER_PROF user plus system CPU time.
    if !(0..=2).contains(&which) {
        return Err(EINVAL);
    }
    let interval = is as u64 * 1_000_000_000 + iu as u64 * 1000;
    let value = vs as u64 * 1_000_000_000 + vu as u64 * 1000;
    let (ov, oi) = crate::task::itimer::set(&current().process, which, value, interval);
    if old != 0 {
        uaccess::write::<[i64; 4]>(
            old,
            [
                (oi / 1_000_000_000) as i64,
                ((oi % 1_000_000_000) / 1000) as i64,
                (ov / 1_000_000_000) as i64,
                ((ov % 1_000_000_000) / 1000) as i64,
            ],
        )?;
    }
    Ok(0)
}

pub fn sys_getitimer(which: i32, cur: u64) -> KResult<u64> {
    if !(0..=2).contains(&which) {
        return Err(EINVAL);
    }
    let (v, i) = crate::task::itimer::get(&current().process, which);
    uaccess::write::<[i64; 4]>(
        cur,
        [
            (i / 1_000_000_000) as i64,
            ((i % 1_000_000_000) / 1000) as i64,
            (v / 1_000_000_000) as i64,
            ((v % 1_000_000_000) / 1000) as i64,
        ],
    )?;
    Ok(0)
}

// ---- POSIX timers ----
const SIGEV_SIGNAL: i32 = 0;
const SIGEV_NONE: i32 = 1;
const SIGEV_THREAD_ID: i32 = 4;
const TIMER_ABSTIME: i32 = 1;

/// A clock timer_create accepts; for a CPU-time clock, what it counts.
fn timer_clock(clock: i32) -> KResult<Option<crate::task::itimer::CpuClock>> {
    use crate::task::itimer::{CpuClock, CpuSrc};
    let t = current();
    match clock {
        0 | 1 | 7 | 8 | 9 | 11 => Ok(None),
        // CLOCK_PROCESS_CPUTIME_ID, CLOCK_THREAD_CPUTIME_ID: the caller.
        2 => Ok(Some(CpuClock {
            src: CpuSrc::Process(alloc::sync::Arc::downgrade(&t.process)),
            kind: 2,
        })),
        3 => Ok(Some(CpuClock {
            src: CpuSrc::Thread(alloc::sync::Arc::downgrade(&crate::task::current_arc())),
            kind: 2,
        })),
        // ~pid << 3 | kind, bit 2 for a thread (only the caller's own).
        id if id < 0 && id & 3 != 3 => {
            let pid = (!(id >> 3)) as u32;
            let src = if id & 4 != 0 {
                let th = if pid == 0 {
                    Some(crate::task::current_arc())
                } else {
                    crate::pidns::find_task(pid)
                };
                let th = th
                    .filter(|x| alloc::sync::Arc::ptr_eq(&x.process, &t.process))
                    .ok_or(EINVAL)?;
                CpuSrc::Thread(alloc::sync::Arc::downgrade(&th))
            } else {
                let p = if pid == 0 {
                    Some(t.process.clone())
                } else {
                    crate::pidns::find_process(pid)
                };
                CpuSrc::Process(alloc::sync::Arc::downgrade(&p.ok_or(EINVAL)?))
            };
            Ok(Some(CpuClock { src, kind: id & 3 }))
        }
        _ => Err(EINVAL),
    }
}

pub fn sys_timer_create(clock: i32, sevp: u64, idp: u64) -> KResult<u64> {
    // Linux's order: copy the whole 64-byte sigevent, check the clock,
    // read a requested id (PR_TIMER_CREATE_RESTORE_IDS), then check the
    // sigevent.
    let raw: Option<[u8; 64]> = if sevp == 0 {
        None
    } else {
        Some(uaccess::read(sevp)?)
    };
    let cpu = timer_clock(clock)?;
    let t = current();
    let p = &t.process;
    // The id to use is in *idp (0..INT_MAX).
    let want = if p
        .timer_restore_ids
        .load(core::sync::atomic::Ordering::Relaxed)
    {
        let id = uaccess::read::<i32>(idp)?;
        if id < 0 {
            return Err(EINVAL);
        }
        Some(id)
    } else {
        None
    };
    let mut sev = (SIGEV_SIGNAL, crate::task::signal::SIGALRM as i32);
    let (signo, thread, value) = if let Some(b) = raw {
        let value = u64::from_le_bytes(b[0..8].try_into().unwrap());
        let signo = i32::from_le_bytes(b[8..12].try_into().unwrap());
        let notify = i32::from_le_bytes(b[12..16].try_into().unwrap());
        let tid = i32::from_le_bytes(b[16..20].try_into().unwrap());
        if notify != SIGEV_NONE && !(1..=64).contains(&signo) {
            return Err(EINVAL);
        }
        sev = (notify, signo);
        match notify {
            SIGEV_NONE => (0, None, Some(value)),
            SIGEV_SIGNAL => (signo as u32, None, Some(value)),
            n if n == SIGEV_THREAD_ID | SIGEV_SIGNAL || n == SIGEV_THREAD_ID => {
                let th = crate::pidns::find_task(tid as u32)
                    .filter(|x| alloc::sync::Arc::ptr_eq(&x.process, p))
                    .ok_or(EINVAL)?;
                (signo as u32, Some(th), Some(value))
            }
            _ => return Err(EINVAL),
        }
    } else {
        (crate::task::signal::SIGALRM, None, None)
    };
    let id = crate::task::itimer::create(p, clock, signo, thread.as_ref(), value, sev, want, cpu)?;
    if let Err(e) = uaccess::write::<i32>(idp, id) {
        crate::task::itimer::delete(p, id);
        return Err(e);
    }
    Ok(0)
}

fn its_ns(b: [i64; 2]) -> KResult<u64> {
    if b[0] < 0 || !(0..1_000_000_000).contains(&b[1]) {
        return Err(EINVAL);
    }
    Ok(b[0] as u64 * 1_000_000_000 + b[1] as u64)
}

fn its_write(addr: u64, (value, interval): (u64, u64)) -> KResult<()> {
    let s = |n: u64| [(n / 1_000_000_000) as i64, (n % 1_000_000_000) as i64];
    let (i, v) = (s(interval), s(value));
    uaccess::write::<[i64; 4]>(addr, [i[0], i[1], v[0], v[1]])
}

pub fn sys_timer_settime(id: i32, flags: i32, new: u64, old: u64) -> KResult<u64> {
    let p = &current().process;
    if new == 0 {
        return Err(EINVAL);
    }
    let [is, ins, vs, vns]: [i64; 4] = uaccess::read(new)?;
    let interval = its_ns([is, ins])?;
    let mut value = its_ns([vs, vns])?;
    let abs = flags & TIMER_ABSTIME != 0;
    // A CPU-time timer's absolute time is on its own clock (itimer::settime).
    if abs && value != 0 && !crate::task::itimer::is_cpu(p, id) {
        let clock = crate::task::itimer::clock(p, id).ok_or(EINVAL)?;
        value = value.saturating_sub(clock_ns(clock)?).max(1);
    }
    let prev = crate::task::itimer::settime(p, id, value, interval, abs)?;
    if old != 0 {
        its_write(old, prev)?;
    }
    Ok(0)
}

pub fn sys_timer_gettime(id: i32, cur: u64) -> KResult<u64> {
    let v = crate::task::itimer::gettime(&current().process, id).ok_or(EINVAL)?;
    its_write(cur, v)?;
    Ok(0)
}

pub fn sys_timer_getoverrun(id: i32) -> KResult<u64> {
    crate::task::itimer::overrun(&current().process, id)
        .map(|n| n.min(i32::MAX as u32) as u64)
        .ok_or(EINVAL)
}

pub fn sys_timer_delete(id: i32) -> KResult<u64> {
    if crate::task::itimer::delete(&current().process, id) {
        Ok(0)
    } else {
        Err(EINVAL)
    }
}

/// timerfd_create: CLOCK_REALTIME, MONOTONIC, BOOTTIME and the _ALARM ones.
pub fn sys_timerfd_create(clock: i32, flags: u32) -> KResult<u64> {
    use crate::fd::{File, O_CLOEXEC, O_NONBLOCK, O_RDWR};
    if !matches!(clock, 0 | 1 | 7 | 8 | 9) || flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
        return Err(EINVAL);
    }
    if matches!(clock, 8 | 9) && !crate::task::cred::capable(crate::task::cred::CAP_WAKE_ALARM) {
        return Err(EPERM);
    }
    let f = File::new(
        crate::timerfd::TimerFd::new(clock),
        O_RDWR | (flags & O_NONBLOCK),
        "anon_inode:[timerfd]".into(),
    );
    super::fs::install_fd(f, flags & O_CLOEXEC != 0)
}

fn timerfd(fd: i32) -> KResult<alloc::sync::Arc<crate::timerfd::TimerFd>> {
    let n = super::fs::file(fd)?.node.clone();
    if n.as_any()
        .downcast_ref::<crate::timerfd::TimerFd>()
        .is_none()
    {
        return Err(EINVAL);
    }
    // SAFETY: the concrete type was checked just above.
    Ok(unsafe {
        alloc::sync::Arc::from_raw(alloc::sync::Arc::into_raw(n) as *const crate::timerfd::TimerFd)
    })
}

pub fn sys_timerfd_settime(fd: i32, flags: i32, new: u64, old: u64) -> KResult<u64> {
    use crate::timerfd::{TFD_TIMER_ABSTIME, TFD_TIMER_CANCEL_ON_SET};
    // Linux's order: copy the new value, check flags and value, then the fd.
    let [is, ins, vs, vns]: [i64; 4] = uaccess::read(new)?;
    if flags & !(TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET) != 0 {
        return Err(EINVAL);
    }
    let interval = its_ns([is, ins])?;
    let value = its_ns([vs, vns])?;
    let t = timerfd(fd)?;
    let delay = if value == 0 {
        None
    } else if flags & TFD_TIMER_ABSTIME != 0 {
        let clock = match t.clock {
            8 => 0, // REALTIME_ALARM
            9 => 7, // BOOTTIME_ALARM
            c => c,
        };
        // Relative to now; zero or less = already due.
        let d = value as i128 - clock_ns(clock)? as i128;
        Some(d.clamp(i64::MIN as i128 + 1, i64::MAX as i128) as i64)
    } else {
        Some(value.min(i64::MAX as u64) as i64)
    };
    let wall = flags & TFD_TIMER_ABSTIME != 0 && matches!(t.clock, 0 | 8);
    let prev = t.set(delay, interval, wall, flags & TFD_TIMER_CANCEL_ON_SET != 0);
    t.set_flags(flags);
    if old != 0 {
        its_write(old, prev)?;
    }
    Ok(0)
}

pub fn sys_timerfd_gettime(fd: i32, cur: u64) -> KResult<u64> {
    its_write(cur, timerfd(fd)?.get())?;
    Ok(0)
}

/// Linux's posix_cpu_nsleep: a sleep until a CPU clock reaches the time
/// asked for. A thread clock of the caller itself is EINVAL, as is a clock
/// with no such task or kind. The clock is watched every 10 ms.
fn cpu_nanosleep(id: i32, abs: bool, ns: u64, rem: u64) -> KResult<u64> {
    let pid = (!(id >> 3)) as u32;
    if id & 4 != 0 && (pid == 0 || pid == crate::pidns::vnr(current().tid())) {
        return Err(EINVAL);
    }
    let start = cpu_clock(id)?;
    let target = if abs { ns } else { start.saturating_add(ns) };
    cpu_sleep_until(id, target, abs, rem)
}

fn cpu_sleep_until(id: i32, target: u64, abs: bool, rem: u64) -> KResult<u64> {
    use crate::task::wait::{WaitError, wait_event};
    const STEP: u64 = 10_000_000;
    // The sleeper's own time spent checking does not count: on Linux it
    // is asleep, so it never moves its own process clock.
    let own = || current().runtime_ns();
    let pid = (!(id >> 3)) as u32;
    let mine = pid == 0
        || crate::pidns::find_process(pid)
            .is_some_and(|p| alloc::sync::Arc::ptr_eq(&p, &current().process));
    process_clock(id)?;
    let own0 = own();
    loop {
        // Read before the clock, not to take off more than it counted.
        let ran = own() - own0;
        // A task gone since is no longer a clock to wait on.
        let mut now = cpu_clock(id)?;
        if mine {
            now = now.saturating_sub(ran);
        }
        if now >= target {
            return Ok(0);
        }
        let dl = monotonic_ns() + (target - now).min(STEP);
        if let Err(WaitError::Interrupted) = wait_event::<()>(&[], Some(dl), true, || None) {
            if abs {
                return Err(ERESTARTNOHAND);
            }
            if rem != 0 {
                put_ts(rem, target.saturating_sub(now))?;
            }
            current().inner.lock().restart = Some(alloc::boxed::Box::new(move || {
                cpu_sleep_until(id, target, false, rem)
            }));
            return Err(ERESTART_RESTARTBLOCK);
        }
    }
}
