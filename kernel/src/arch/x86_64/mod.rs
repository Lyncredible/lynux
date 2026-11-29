pub mod boot;
pub mod gdt;
pub mod idt;
pub mod io;
pub mod msr;
pub mod pic;
pub mod time;

pub use idt::TrapFrame;

/// Halt forever with interrupts disabled.
pub fn halt_forever() -> ! {
    loop {
        unsafe { core::arch::asm!("cli; hlt") };
    }
}

pub fn enable_interrupts() {
    unsafe { core::arch::asm!("sti") };
}

/// Enable SSE for user mode (FXSAVE-managed state).
pub fn init_fpu() {
    unsafe {
        let mut cr0: u64;
        core::arch::asm!("mov {}, cr0", out(reg) cr0);
        cr0 &= !(1 << 2); // EM
        cr0 |= 1 << 1; // MP
        cr0 &= !(1 << 3); // TS
        core::arch::asm!("mov cr0, {}", in(reg) cr0);
        let mut cr4: u64;
        core::arch::asm!("mov {}, cr4", out(reg) cr4);
        cr4 |= (1 << 9) | (1 << 10); // OSFXSR | OSXMMEXCPT
        core::arch::asm!("mov cr4, {}", in(reg) cr4);
        core::arch::asm!("fninit");
    }
}

pub fn read_cr2() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mov {}, cr2", out(reg) v) };
    v
}
