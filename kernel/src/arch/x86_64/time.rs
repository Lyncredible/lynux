//! PIT tick, TSC-based monotonic clock and CMOS RTC wall time.
use super::io::{inb, outb};
use super::msr::rdtsc;
use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};

pub const HZ: u64 = 1000;
pub static TICKS: AtomicU64 = AtomicU64::new(0);
static TSC_HZ: AtomicU64 = AtomicU64::new(0);
static TSC_BOOT: AtomicU64 = AtomicU64::new(0);
static BOOT_EPOCH: AtomicU64 = AtomicU64::new(0);
/// Wall clock adjustment (clock_settime, adjtimex), ns.
static RT_OFFSET: AtomicI64 = AtomicI64::new(0);
/// adjtime(3) offset still to slew in, ns.
static SLEW_LEFT: AtomicI64 = AtomicI64::new(0);
/// Slew rate: 500 ppm, as Linux (ns per tick).
const SLEW_PER_TICK: i64 = 500_000 / HZ as i64;

pub fn init_pit() {
    let div = (1_193_182 / HZ) as u16;
    unsafe {
        outb(0x43, 0x34);
        outb(0x40, div as u8);
        outb(0x40, (div >> 8) as u8);
    }
}

/// Calibrate the TSC using PIT channel 2 in one-shot mode (~50ms).
pub fn calibrate_tsc() {
    let count: u16 = (1_193_182u64 / 20) as u16; // 50 ms
    unsafe {
        outb(0x61, (inb(0x61) & !0x02) | 0x01); // gate on, speaker off
        outb(0x43, 0xb0); // ch2, lobyte/hibyte, mode 0
        outb(0x42, count as u8);
        outb(0x42, (count >> 8) as u8);
        let t0 = rdtsc();
        while inb(0x61) & 0x20 == 0 {
            core::hint::spin_loop();
        }
        let t1 = rdtsc();
        TSC_HZ.store((t1 - t0) * 20, Ordering::Relaxed);
        TSC_BOOT.store(t0, Ordering::Relaxed);
    }
    BOOT_EPOCH.store(read_rtc(), Ordering::Relaxed);
}

/// Busy-wait `us` microseconds (after TSC calibration).
pub fn delay_us(us: u64) {
    let t0 = rdtsc();
    let n = tsc_hz() * us / 1_000_000;
    while rdtsc() - t0 < n {
        core::hint::spin_loop();
    }
}

pub fn tsc_hz() -> u64 {
    TSC_HZ.load(Ordering::Relaxed)
}

/// Nanoseconds since boot.
pub fn monotonic_ns() -> u64 {
    let hz = TSC_HZ.load(Ordering::Relaxed);
    if hz == 0 {
        return 0; // not calibrated yet (early boot)
    }
    let d = rdtsc() - TSC_BOOT.load(Ordering::Relaxed);
    ((d as u128 * 1_000_000_000) / hz as u128) as u64
}

/// Nanoseconds since the Unix epoch.
pub fn realtime_ns() -> u64 {
    let base = BOOT_EPOCH.load(Ordering::Relaxed) as i128 * 1_000_000_000 + monotonic_ns() as i128;
    (base + RT_OFFSET.load(Ordering::Relaxed) as i128).max(0) as u64
}

/// Step the wall clock to `ns`; returns how far it moved.
pub fn set_realtime(ns: u64) -> i64 {
    let delta = ns as i128 - realtime_ns() as i128;
    let d = delta.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    RT_OFFSET.fetch_add(d, Ordering::Relaxed);
    SLEW_LEFT.store(0, Ordering::Relaxed);
    d
}

/// adjtime(3): slew the wall clock by `ns` (replacing what is left);
/// returns the old remainder.
pub fn set_slew(ns: i64) -> i64 {
    SLEW_LEFT.swap(ns, Ordering::Relaxed)
}

pub fn slew_left() -> i64 {
    SLEW_LEFT.load(Ordering::Relaxed)
}

/// Per tick: move the wall clock toward the adjtime target.
pub fn slew_tick() {
    let left = SLEW_LEFT.load(Ordering::Relaxed);
    if left != 0 {
        let step = left.clamp(-SLEW_PER_TICK, SLEW_PER_TICK);
        RT_OFFSET.fetch_add(step, Ordering::Relaxed);
        SLEW_LEFT.fetch_sub(step, Ordering::Relaxed);
    }
}

/// The CMOS clock, Unix seconds (UTC).
pub fn rtc_read() -> u64 {
    read_rtc()
}

/// Set the CMOS clock to Unix seconds `t` (UTC), in its register format.
pub fn rtc_write(t: u64) {
    let (y, mo, d) = civil_from_days((t / 86400) as i64);
    let s = t % 86400;
    let b = cmos(0x0b);
    let enc = |v: u64| -> u8 {
        if b & 0x04 == 0 {
            (((v / 10) << 4) | (v % 10)) as u8
        } else {
            v as u8
        }
    };
    let mut h = enc(s / 3600);
    if b & 0x02 == 0 {
        // 12-hour mode.
        let hh = s / 3600;
        h = enc(if hh.is_multiple_of(12) { 12 } else { hh % 12 }) | if hh >= 12 { 0x80 } else { 0 };
    }
    let regs = [
        (0, enc(s % 60)),
        (2, enc(s / 60 % 60)),
        (4, h),
        (7, enc(d as u64)),
        (8, enc(mo as u64)),
        (9, enc((y.rem_euclid(100)) as u64)),
        (0x32, enc((y / 100) as u64)), // century
    ];
    unsafe {
        outb(0x70, 0x0b);
        outb(0x71, b | 0x80); // SET: hold updates
        for (r, v) in regs {
            outb(0x70, r);
            outb(0x71, v);
        }
        outb(0x70, 0x0b);
        outb(0x71, b & !0x80);
    }
}

/// Year, month (1-12), day of Unix day `z` (Howard Hinnant's algorithm).
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn cmos(reg: u8) -> u8 {
    unsafe {
        outb(0x70, reg);
        inb(0x71)
    }
}

/// Raw RTC registers: seconds, minutes, hours, day, month, year (2-digit).
pub type RtcRegs = [u8; 6];

fn rtc_snapshot() -> RtcRegs {
    [cmos(0), cmos(2), cmos(4), cmos(7), cmos(8), cmos(9)]
}

fn rtc_updating() -> bool {
    cmos(0x0a) & 0x80 != 0
}

fn read_rtc() -> u64 {
    // Re-read until two consecutive snapshots taken outside an update agree.
    let mut prev = None;
    loop {
        while rtc_updating() {}
        let snap = rtc_snapshot();
        if rtc_updating() {
            prev = None;
            continue;
        }
        if prev == Some(snap) {
            return rtc_to_epoch(snap, cmos(0x0b));
        }
        prev = Some(snap);
    }
}

/// Convert raw RTC registers to Unix seconds given status register B.
pub fn rtc_to_epoch(r: RtcRegs, status_b: u8) -> u64 {
    let bcd = |v: u8| {
        if status_b & 0x04 == 0 {
            (v & 0xf) + (v >> 4) * 10
        } else {
            v
        }
    };
    let pm = r[2] & 0x80 != 0;
    let mut h = bcd(r[2] & 0x7f);
    if status_b & 0x02 == 0 {
        // 12-hour mode: 12 AM = 0, 12 PM = 12.
        h %= 12;
        if pm {
            h += 12;
        }
    }
    let (s, m, d, mo, y) = (bcd(r[0]), bcd(r[1]), bcd(r[3]), bcd(r[4]), bcd(r[5]));
    days_from_civil(2000 + y as i64, mo as u32, d as u32) as u64 * 86400
        + h as u64 * 3600
        + m as u64 * 60
        + s as u64
}

/// Days since 1970-01-01 (Howard Hinnant's algorithm).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = (m as u64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe as i64 - 719468
}
