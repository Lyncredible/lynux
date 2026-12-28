//! Trap dispatch.
use crate::arch::{TrapFrame, apic, pic, read_cr2, time};
use crate::kprintln;
use core::sync::atomic::Ordering;

pub const IRQ_TIMER: u64 = 0x20;
pub const IRQ_COM1: u64 = 0x24;

const EXC_NAMES: [&str; 32] = [
    "divide error",
    "debug",
    "NMI",
    "breakpoint",
    "overflow",
    "bound",
    "invalid opcode",
    "device not available",
    "double fault",
    "coproc overrun",
    "invalid TSS",
    "segment not present",
    "stack fault",
    "general protection",
    "page fault",
    "reserved",
    "x87 FP",
    "alignment check",
    "machine check",
    "SIMD FP",
    "virtualization",
    "control protection",
    "",
    "",
    "",
    "",
    "",
    "",
    "hypervisor injection",
    "VMM communication",
    "security",
    "",
];

#[unsafe(no_mangle)]
extern "C" fn trap_handler(tf: &mut TrapFrame) {
    if tf.from_user() {
        crate::task::current().sysno.store(0, Ordering::Relaxed);
    }
    match tf.vector {
        IRQ_TIMER => {
            crate::smp::count_irq(0);
            time::TICKS.fetch_add(1, Ordering::Relaxed);
            pic::eoi(0);
            crate::timer_tick(tf, true);
        }
        v if v == apic::VEC_TIMER as u64 => {
            crate::smp::count_irq(crate::smp::IRQ_LOC);
            apic::eoi();
            crate::timer_tick(tf, false);
        }
        v if v == apic::VEC_RESCHED as u64 => {
            crate::smp::count_irq(crate::smp::IRQ_RES);
            apic::eoi();
            crate::task::set_need_resched();
        }
        v if v == apic::VEC_TLB as u64 => {
            crate::smp::count_irq(crate::smp::IRQ_TLB);
            crate::smp::handle_tlb();
            apic::eoi();
        }
        v if v == apic::VEC_STOP as u64 => crate::arch::halt_forever(),
        v if v == apic::VEC_SPURIOUS as u64 => crate::smp::count_irq(crate::smp::IRQ_SPU),
        0x21 => {
            crate::smp::count_irq(1);
            crate::kbd::irq();
            pic::eoi(1);
        }
        IRQ_COM1 => {
            crate::smp::count_irq(4);
            while let Some(b) = crate::serial::try_read_byte() {
                crate::serial_rx(b);
            }
            pic::eoi(4);
        }
        0x27 | 0x2f => {} // spurious
        v if v < 32 => exception(tf),
        v => kprintln!("unexpected interrupt {:#x}", v),
    }
    if tf.from_user() {
        crate::return_to_user(tf);
    }
}

fn exception(tf: &mut TrapFrame) {
    if tf.from_user() && crate::user_exception(tf) {
        return;
    }
    if tf.vector == 3 {
        kprintln!("breakpoint at {:#x}", tf.rip);
        return;
    }
    if tf.vector == 1 {
        crate::task::ptrace::debug_kernel(tf);
        return;
    }
    if tf.vector == 13 && !tf.from_user() {
        if let Some(rip) = crate::arch::msr::rdmsr_fixup(tf.rip) {
            tf.rip = rip;
            return;
        }
    }
    let cr2 = read_cr2();
    if tf.vector == 8 && crate::mm::kstack::is_guard(cr2) {
        kprintln!("kernel stack overrun at {:#x}", tf.rip);
        if crate::mm::kstack::OVERRUN.load(core::sync::atomic::Ordering::Relaxed) {
            kprintln!("TEST PASS stack");
            crate::qemu::exit(crate::qemu::EXIT_SUCCESS);
        }
    }
    if tf.vector == 14 && !tf.from_user() && crate::kernel_page_fault(tf, cr2) {
        return;
    }
    if tf.vector == 14
        && cr2 < crate::mm::paging::USER_TOP
        && !tf.from_user()
        && let Some(rip) = crate::uaccess::fixup(tf.rip)
    {
        tf.rip = rip;
        return;
    }
    panic!(
        "{} (vector {}) err={:#x} rip={:#x} cr2={:#x} rsp={:#x}\n{:#x?}",
        EXC_NAMES[tf.vector as usize], tf.vector, tf.error, tf.rip, cr2, tf.rsp, tf
    );
}
