pub mod acpi;
pub mod apic;
pub mod boot;
pub mod gdt;
pub mod idt;
pub mod io;
pub mod mem;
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

/// CPUID leaf `leaf`, subleaf `sub`: (eax, ebx, ecx, edx).
pub fn cpuid(leaf: u32, sub: u32) -> (u32, u32, u32, u32) {
    let r = core::arch::x86_64::__cpuid_count(leaf, sub);
    (r.eax, r.ebx, r.ecx, r.edx)
}

/// User FPU state components enabled in XCR0 (0: FXSAVE only), and the
/// size of their XSAVE area (standard format).
pub static XCR0: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub static XSIZE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(512);

/// Largest XSAVE area we manage: x87, SSE, AVX and AVX-512 (no AMX).
pub const XSAVE_MAX: usize = 2752;

/// The CPU's MXCSR_MASK (valid MXCSR bits).
pub static MXCSR_MASK: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0xffbf);

fn xsetbv(v: u64) {
    unsafe {
        core::arch::asm!("xsetbv", in("ecx") 0u32, in("eax") v as u32, in("edx") (v >> 32) as u32)
    };
}

/// MSR_PLATFORM_INFO bit 31: CPUID faulting (MSR_MISC_FEATURES_ENABLES bit 0).
pub static CPUID_FAULT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn detect_cpuid_fault() {
    let hv = cpuid(1, 0).2 & (1 << 31) != 0;
    let intel = cpuid(0, 0).1 == 0x756e_6547; // "Genu"
    // Reading MSR_PLATFORM_INFO faults where it does not exist; KVM
    // provides it on every vendor, Intel hardware has it.
    if (hv || intel) && msr::rdmsr(0xce) & (1 << 31) != 0 {
        CPUID_FAULT.store(true, core::sync::atomic::Ordering::Relaxed);
    }
}

pub fn set_cpuid_fault(on: bool) {
    if CPUID_FAULT.load(core::sync::atomic::Ordering::Relaxed) {
        msr::wrmsr(0x140, on as u64);
    }
}

/// CR4.FSGSBASE is on: user mode can change its fs and gs bases without
/// the kernel, which reads them back from the CPU.
pub static FSGSBASE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn fsgsbase() -> bool {
    FSGSBASE.load(core::sync::atomic::Ordering::Relaxed)
}

/// Enable SSE for user mode, and with XSAVE, AVX (and AVX-512): the
/// state is then managed by XSAVE/XRSTOR.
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
        let xsave = cpuid(1, 0).2 & (1 << 26) != 0;
        if xsave {
            cr4 |= 1 << 18; // OSXSAVE
        }
        // FSGSBASE: user mode may read and write its fs and gs bases
        // (Linux enables it, AT_HWCAP2's HWCAP2_FSGSBASE).
        if cpuid(0, 0).0 >= 7 && cpuid(7, 0).1 & 1 != 0 {
            cr4 |= 1 << 16;
            FSGSBASE.store(true, core::sync::atomic::Ordering::Relaxed);
        }
        core::arch::asm!("mov cr4, {}", in(reg) cr4);
        core::arch::asm!("fninit");
        #[repr(align(16))]
        struct Fx([u8; 512]);
        let mut fx = Fx([0; 512]);
        core::arch::asm!("fxsave64 [{}]", in(reg) fx.0.as_mut_ptr());
        let m = u32::from_le_bytes(fx.0[28..32].try_into().unwrap());
        if m != 0 {
            MXCSR_MASK.store(m, core::sync::atomic::Ordering::Relaxed);
        }
        if xsave {
            let (lo, _, _, hi) = cpuid(0xd, 0);
            let have = lo as u64 | (hi as u64) << 32;
            // x87 | SSE, AVX if present, AVX-512 (opmask, ZMM_Hi256,
            // Hi16_ZMM) only as a whole and with AVX.
            let mut x = have & 0x7;
            // BNDREGS and BNDCSR are a pair. Linux still exposes both
            // XSAVE components on CPUs advertising MPX in CPUID.7.
            if have & 0x18 == 0x18 && cpuid(7, 0).1 & (1 << 14) != 0 {
                x |= 0x18;
            }
            if x & 4 != 0 && have & 0xe0 == 0xe0 {
                x |= 0xe0;
            }
            // PKRU too, as Linux: the area then has the size (and layout)
            // debuggers expect (gdb guesses a core's layout from it; AMD's
            // AVX-512 area without PKRU matches none of its layouts).
            x |= have & 0x200;
            xsetbv(x);
            let size = cpuid(0xd, 0).1 as usize;
            if size > XSAVE_MAX {
                x &= 0x7 | 0x200;
                xsetbv(x);
            }
            XCR0.store(x, core::sync::atomic::Ordering::Relaxed);
            XSIZE.store(
                cpuid(0xd, 0).1 as usize,
                core::sync::atomic::Ordering::Relaxed,
            );
        }
    }
}

pub fn read_cr2() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mov {}, cr2", out(reg) v) };
    v
}

/// CR4.TSD: rdtsc/rdtscp in user mode raise #GP (PR_SET_TSC).
pub fn set_tsc_disabled(on: bool) {
    unsafe {
        let mut cr4: u64;
        core::arch::asm!("mov {}, cr4", out(reg) cr4);
        let new = if on { cr4 | 1 << 2 } else { cr4 & !(1 << 2) };
        if new != cr4 {
            core::arch::asm!("mov cr4, {}", in(reg) new);
        }
    }
}
