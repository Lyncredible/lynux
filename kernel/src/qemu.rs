//! QEMU isa-debug-exit (iobase 0xf4): exit status = (code << 1) | 1.
use crate::arch::io::outl;

pub const EXIT_SUCCESS: u32 = 0x10; // qemu exits 33
pub const EXIT_FAILURE: u32 = 0x11; // qemu exits 35

pub fn exit(code: u32) -> ! {
    unsafe { outl(0xf4, code) };
    crate::arch::halt_forever()
}
