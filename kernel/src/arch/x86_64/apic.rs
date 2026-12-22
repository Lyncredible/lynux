//! Local APIC (x2APIC through MSRs when available, else xAPIC MMIO):
//! inter-processor interrupts and the per-CPU timer of the APs. Device
//! interrupts stay on the 8259 PIC, delivered to the BSP through LINT0.
use super::msr::{rdmsr, rdtsc, wrmsr};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const APIC_BASE_MSR: u32 = 0x1b;
const XAPIC_PHYS: u64 = 0xfee0_0000;

const ID: u32 = 0x20;
const EOI: u32 = 0xb0;
const SVR: u32 = 0xf0;
const ICR_LO: u32 = 0x300;
const ICR_HI: u32 = 0x310;
const LVT_TIMER: u32 = 0x320;
const LVT_LINT0: u32 = 0x350;
const LVT_LINT1: u32 = 0x360;
const LVT_ERROR: u32 = 0x370;
const TIMER_INIT: u32 = 0x380;
const TIMER_CUR: u32 = 0x390;
const TIMER_DIV: u32 = 0x3e0;

pub const VEC_TIMER: u8 = 0xef;
pub const VEC_RESCHED: u8 = 0xf0;
pub const VEC_TLB: u8 = 0xf1;
pub const VEC_STOP: u8 = 0xf2;
pub const VEC_SPURIOUS: u8 = 0xff;

static X2APIC: AtomicBool = AtomicBool::new(false);
/// LAPIC timer counts per millisecond (divider 16).
static TIMER_PER_MS: AtomicU32 = AtomicU32::new(0);

fn read(reg: u32) -> u32 {
    if X2APIC.load(Ordering::Relaxed) {
        rdmsr(0x800 + (reg >> 4)) as u32
    } else {
        unsafe {
            core::ptr::read_volatile(crate::phys_to_virt(XAPIC_PHYS + reg as u64) as *const u32)
        }
    }
}

fn write(reg: u32, v: u32) {
    if X2APIC.load(Ordering::Relaxed) {
        wrmsr(0x800 + (reg >> 4), v as u64);
    } else {
        unsafe {
            core::ptr::write_volatile(crate::phys_to_virt(XAPIC_PHYS + reg as u64) as *mut u32, v)
        }
    }
}

/// Enable this CPU's local APIC. On the BSP, LINT0 passes the 8259's
/// interrupts through (virtual wire mode).
/// `nox2apic` boot option: use xAPIC MMIO even where x2APIC is available
/// (unless firmware already enabled x2APIC).
pub fn init_cpu(bsp: bool, nox2apic: bool) {
    if bsp {
        let on = rdmsr(APIC_BASE_MSR) & (1 << 10) != 0;
        let have = super::cpuid(1, 0).2 & (1 << 21) != 0;
        X2APIC.store(on || (have && !nox2apic), Ordering::Relaxed);
    }
    let mut base = rdmsr(APIC_BASE_MSR) | (1 << 11);
    if X2APIC.load(Ordering::Relaxed) {
        base |= 1 << 10;
    }
    wrmsr(APIC_BASE_MSR, base);
    write(SVR, 0x100 | VEC_SPURIOUS as u32);
    write(LVT_ERROR, 1 << 16);
    write(LVT_TIMER, 1 << 16);
    if bsp {
        write(LVT_LINT0, 0x700); // ExtINT
        write(LVT_LINT1, 0x400); // NMI
    } else {
        write(LVT_LINT0, 1 << 16);
        write(LVT_LINT1, 0x400);
    }
    eoi();
}

pub fn is_x2apic() -> bool {
    X2APIC.load(Ordering::Relaxed)
}

pub fn id() -> u32 {
    let v = read(ID);
    if is_x2apic() { v } else { v >> 24 }
}

pub fn eoi() {
    write(EOI, 0);
}

fn wait_icr() {
    if !is_x2apic() {
        while read(ICR_LO) & (1 << 12) != 0 {
            core::hint::spin_loop();
        }
    }
}

fn send(dest: u32, lo: u32) {
    if is_x2apic() {
        wrmsr(0x830, (dest as u64) << 32 | lo as u64);
    } else {
        // The destination and command are two writes: an interrupt between
        // them sending its own IPI would retarget this one.
        let irq = crate::sync::irq_save();
        wait_icr();
        write(ICR_HI, dest << 24);
        write(ICR_LO, lo);
        wait_icr();
        crate::sync::irq_restore(irq);
    }
}

/// Fixed interrupt `vector` to the CPU with APIC id `dest`.
pub fn send_ipi(dest: u32, vector: u8) {
    send(dest, vector as u32);
}

/// Fixed interrupt `vector` to every CPU but this one.
pub fn send_ipi_others(vector: u8) {
    send(0, 3 << 18 | vector as u32);
}

pub fn send_init(dest: u32) {
    send(dest, 0x4500); // INIT, assert, level
    super::time::delay_us(10_000);
}

pub fn send_sipi(dest: u32, page: u8) {
    send(dest, 0x4600 | page as u32);
    super::time::delay_us(200);
}

/// Measure the timer against the TSC (BSP, once).
pub fn calibrate_timer() {
    write(TIMER_DIV, 3); // divide by 16
    write(LVT_TIMER, 1 << 16);
    write(TIMER_INIT, u32::MAX);
    let t0 = rdtsc();
    let wait = super::time::tsc_hz() / 100; // 10 ms
    while rdtsc() - t0 < wait {
        core::hint::spin_loop();
    }
    let used = u32::MAX - read(TIMER_CUR);
    write(TIMER_INIT, 0);
    TIMER_PER_MS.store((used / 10).max(1), Ordering::Relaxed);
}

/// LAPIC timer counts per second (after the divide-by-16).
pub fn timer_hz() -> u64 {
    TIMER_PER_MS.load(Ordering::Relaxed) as u64 * 1000
}

/// Periodic timer at HZ on this CPU.
pub fn start_timer() {
    let per_tick = TIMER_PER_MS.load(Ordering::Relaxed) * 1000 / super::time::HZ as u32;
    write(TIMER_DIV, 3);
    write(LVT_TIMER, (1 << 17) | VEC_TIMER as u32);
    write(TIMER_INIT, per_tick.max(1));
}
