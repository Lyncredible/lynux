//! /dev/rtc0: the CMOS real-time clock (rtc(4)) — reading and setting the
//! time. No interrupts: update/alarm/periodic requests fail with EINVAL, so
//! hwclock falls back to polling.
use crate::arch::time::{civil_from_days, days_from_civil};
use crate::errno::*;
use crate::fs::*;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

pub const RDEV: u64 = crate::dev::mkdev(248, 0);

const RTC_RD_TIME: u32 = 0x8024_7009;
const RTC_SET_TIME: u32 = 0x4024_700a;
const RTC_AIE_ON: u32 = 0x7001;
const RTC_UIE_OFF: u32 = 0x7004;
const RTC_PIE_ON: u32 = 0x7005;
const RTC_PIE_OFF: u32 = 0x7006;
const RTC_WKALM_SET: u32 = 0x4028_700f;
const RTC_WKALM_RD: u32 = 0x8028_7010;
const RTC_ALM_SET: u32 = 0x4024_7007;
const RTC_ALM_READ: u32 = 0x8024_7008;

/// One opener at a time, as Linux.
static BUSY: AtomicBool = AtomicBool::new(false);

struct Rtc {
    inode: Arc<dyn Node>,
}

pub fn open(inode: Arc<dyn Node>) -> KResult<Arc<dyn Node>> {
    if BUSY.swap(true, Ordering::Acquire) {
        return Err(EBUSY);
    }
    Ok(Arc::new(Rtc { inode }))
}

/// struct rtc_time for Unix seconds `t`.
fn to_tm(t: u64) -> [i32; 9] {
    let days = (t / 86400) as i64;
    let s = (t % 86400) as i32;
    let (y, m, d) = civil_from_days(days);
    let yday = (days - days_from_civil(y, 1, 1)) as i32;
    [
        s % 60,
        s / 60 % 60,
        s / 3600,
        d as i32,
        m as i32 - 1,
        (y - 1900) as i32,
        ((days + 4).rem_euclid(7)) as i32,
        yday,
        0,
    ]
}

/// Unix seconds of a struct rtc_time (rtc_valid_tm: EINVAL if invalid).
fn from_tm(tm: [i32; 9]) -> KResult<u64> {
    let [sec, min, hour, mday, mon, year, ..] = tm;
    let y = year as i64 + 1900;
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if y < 1970
        || !(0..12).contains(&mon)
        || mday < 1
        || mday > dim[mon as usize]
        || !(0..24).contains(&hour)
        || !(0..60).contains(&min)
        || !(0..60).contains(&sec)
    {
        return Err(EINVAL);
    }
    // The CMOS clock keeps a two-digit year from 2000.
    if !(2000..2100).contains(&y) {
        return Err(EINVAL);
    }
    let days = days_from_civil(y, mon as u32 + 1, mday as u32);
    Ok(days as u64 * 86400 + hour as u64 * 3600 + min as u64 * 60 + sec as u64)
}

impl Node for Rtc {
    crate::forward_inode_attrs!();
    fn stat(&self) -> Stat {
        self.inode.stat()
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn is_stream(&self) -> bool {
        true
    }
    fn poll(&self) -> u16 {
        0
    }
    fn read_at(&self, _off: u64, _buf: &mut [u8], _nb: bool) -> KResult<usize> {
        Err(EINVAL) // no interrupts to report
    }
    fn write_at(&self, _off: u64, _buf: &[u8], _nb: bool) -> KResult<usize> {
        Err(EINVAL)
    }
    fn ioctl(&self, cmd: u32, arg: u64) -> KResult<u64> {
        match cmd {
            RTC_RD_TIME => {
                crate::uaccess::write(arg, to_tm(crate::arch::time::rtc_read()))?;
                Ok(0)
            }
            RTC_SET_TIME => {
                if !crate::task::cred::capable(crate::task::cred::CAP_SYS_TIME) {
                    return Err(EACCES);
                }
                let tm: [i32; 9] = crate::uaccess::read(arg)?;
                crate::arch::time::rtc_write(from_tm(tm)?);
                Ok(0)
            }
            RTC_AIE_ON..=RTC_UIE_OFF | RTC_PIE_ON | RTC_PIE_OFF => Err(EINVAL),
            RTC_ALM_SET | RTC_ALM_READ | RTC_WKALM_SET | RTC_WKALM_RD => Err(EINVAL),
            _ => Err(ENOTTY),
        }
    }
    fn release(&self) {
        BUSY.store(false, Ordering::Release);
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
