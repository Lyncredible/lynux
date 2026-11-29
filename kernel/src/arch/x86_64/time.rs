//! PIT tick, TSC-based monotonic clock and CMOS RTC wall time.
use super::io::{inb, outb};
use super::msr::rdtsc;
use core::sync::atomic::{AtomicU64, Ordering};

pub const HZ: u64 = 1000;
pub static TICKS: AtomicU64 = AtomicU64::new(0);
static TSC_HZ: AtomicU64 = AtomicU64::new(0);
static TSC_BOOT: AtomicU64 = AtomicU64::new(0);
static BOOT_EPOCH: AtomicU64 = AtomicU64::new(0);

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

pub fn tsc_hz() -> u64 {
    TSC_HZ.load(Ordering::Relaxed)
}

/// Nanoseconds since boot.
pub fn monotonic_ns() -> u64 {
    let d = rdtsc() - TSC_BOOT.load(Ordering::Relaxed);
    let hz = TSC_HZ.load(Ordering::Relaxed).max(1);
    ((d as u128 * 1_000_000_000) / hz as u128) as u64
}

/// Nanoseconds since the Unix epoch.
pub fn realtime_ns() -> u64 {
    BOOT_EPOCH.load(Ordering::Relaxed) * 1_000_000_000 + monotonic_ns()
}

fn cmos(reg: u8) -> u8 {
    unsafe {
        outb(0x70, reg);
        inb(0x71)
    }
}

fn read_rtc() -> u64 {
    while cmos(0x0a) & 0x80 != 0 {}
    let (mut s, mut m, mut h, mut d, mut mo, mut y) =
        (cmos(0), cmos(2), cmos(4), cmos(7), cmos(8), cmos(9) as u64);
    let b = cmos(0x0b);
    let bcd = |v: u8| (v & 0xf) + (v >> 4) * 10;
    if b & 0x04 == 0 {
        s = bcd(s);
        m = bcd(m);
        h = bcd(h & 0x7f) | (h & 0x80);
        d = bcd(d);
        mo = bcd(mo);
        y = bcd(y as u8) as u64;
    }
    if b & 0x02 == 0 && h & 0x80 != 0 {
        h = ((h & 0x7f) + 12) % 24;
    }
    let year = 2000 + y;
    days_from_civil(year as i64, mo as u32, d as u32) as u64 * 86400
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
