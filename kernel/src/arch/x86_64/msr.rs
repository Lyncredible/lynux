pub const EFER: u32 = 0xc000_0080;
pub const STAR: u32 = 0xc000_0081;
pub const LSTAR: u32 = 0xc000_0082;
pub const FMASK: u32 = 0xc000_0084;
pub const FS_BASE: u32 = 0xc000_0100;
pub const GS_BASE: u32 = 0xc000_0101;
pub const KERNEL_GS_BASE: u32 = 0xc000_0102;

pub fn rdmsr(m: u32) -> u64 {
    let (lo, hi): (u32, u32);
    unsafe { core::arch::asm!("rdmsr", in("ecx") m, out("eax") lo, out("edx") hi) };
    (hi as u64) << 32 | lo as u64
}

pub fn wrmsr(m: u32, v: u64) {
    unsafe {
        core::arch::asm!("wrmsr", in("ecx") m, in("eax") v as u32, in("edx") (v >> 32) as u32)
    };
}

pub fn rdtsc() -> u64 {
    let (lo, hi): (u32, u32);
    unsafe { core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi) };
    (hi as u64) << 32 | lo as u64
}
