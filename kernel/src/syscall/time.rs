//! Time syscalls.
use crate::arch::time::{monotonic_ns, realtime_ns};
use crate::errno::*;
use crate::task::current;
use crate::task::wait::sleep_ns;
use crate::uaccess;

fn clock_ns(id: i32) -> KResult<u64> {
    match id {
        0 | 5 | 8 | 11 => Ok(realtime_ns()), // REALTIME(_COARSE), BOOTTIME_ALARM, TAI
        1 | 4 | 6 | 7 => Ok(monotonic_ns()), // MONOTONIC(_RAW,_COARSE), BOOTTIME
        2 | 3 => Ok(monotonic_ns()),         // process/thread CPU time (approx.)
        id if id < 0 => Ok(monotonic_ns()),  // dynamic CPU clocks
        _ => Err(EINVAL),
    }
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
    if tp != 0 {
        put_ts(tp, 1)?;
    }
    Ok(0)
}

pub fn sys_gettimeofday(tv: u64, _tz: u64) -> KResult<u64> {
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
    match sleep_ns(ns) {
        Ok(()) => Ok(0),
        Err(left) => {
            if rem != 0 {
                put_ts(rem, left)?;
            }
            Err(EINTR)
        }
    }
}

pub fn sys_clock_nanosleep(id: i32, flags: i32, req: u64, rem: u64) -> KResult<u64> {
    let ns = get_ts(req)?;
    let now = clock_ns(id)?;
    let dur = if flags & 1 != 0 {
        ns.saturating_sub(now)
    } else {
        ns
    };
    match sleep_ns(dur) {
        Ok(()) => Ok(0),
        Err(left) => {
            if rem != 0 && flags & 1 == 0 {
                put_ts(rem, left)?;
            }
            Err(EINTR)
        }
    }
}

pub fn sys_times(buf: u64) -> KResult<u64> {
    let ticks = monotonic_ns() / 10_000_000;
    if buf != 0 {
        uaccess::write::<[i64; 4]>(buf, [ticks as i64 / 2, ticks as i64 / 2, 0, 0])?;
    }
    Ok(ticks)
}

// ITIMER_REAL via a per-process deadline checked by the timer tick.
pub fn sys_alarm(secs: u32) -> KResult<u64> {
    let p = &current().process;
    let old = crate::task::itimer::set(
        p,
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
    if which != 0 {
        return Ok(0);
    }
    let [is, iu, vs, vu]: [i64; 4] = if new != 0 {
        uaccess::read(new)?
    } else {
        [0; 4]
    };
    let interval = is as u64 * 1_000_000_000 + iu as u64 * 1000;
    let value = vs as u64 * 1_000_000_000 + vu as u64 * 1000;
    let (ov, oi) = crate::task::itimer::set(&current().process, value, interval);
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
    let (v, i) = if which == 0 {
        crate::task::itimer::get(&current().process)
    } else {
        (0, 0)
    };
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
