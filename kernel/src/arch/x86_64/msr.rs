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

core::arch::global_asm!(
    ".global lynux_rdmsr_safe",
    "lynux_rdmsr_safe:",
    "    mov ecx, edi",
    "    xor r8d, r8d",
    ".global lynux_rdmsr_insn",
    "lynux_rdmsr_insn:",
    "    rdmsr",
    "    shl rdx, 32",
    "    or rax, rdx",
    "    mov r8d, 1",
    ".global lynux_rdmsr_fixup",
    "lynux_rdmsr_fixup:",
    "    mov rdx, r8",
    "    ret",
);

unsafe extern "sysv64" {
    fn lynux_rdmsr_safe(m: u32) -> u128;
    fn lynux_rdmsr_insn();
    fn lynux_rdmsr_fixup();
}

/// rdmsr of an MSR that may not exist: None where it raises #GP.
pub fn rdmsr_safe(m: u32) -> Option<u64> {
    let r = unsafe { lynux_rdmsr_safe(m) };
    (r >> 64 != 0).then_some(r as u64)
}

/// The #GP handler's way out of rdmsr_safe: where to resume, for a fault
/// at its rdmsr.
pub fn rdmsr_fixup(rip: u64) -> Option<u64> {
    (rip == lynux_rdmsr_insn as *const () as u64).then_some(lynux_rdmsr_fixup as *const () as u64)
}
