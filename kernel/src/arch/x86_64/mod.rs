pub mod boot;
pub mod io;

/// Halt forever with interrupts disabled.
pub fn halt_forever() -> ! {
    loop {
        unsafe { core::arch::asm!("cli; hlt") };
    }
}
