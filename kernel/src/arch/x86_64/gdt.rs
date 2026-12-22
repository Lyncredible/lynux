//! GDT/TSS laid out like Linux so selectors match (__USER_CS = 0x33, __USER_DS = 0x2b).
use alloc::sync::Arc;
use core::mem::size_of;

/// I/O permission bitmap: a set bit denies user access to that port.
pub type IoBitmap = [u8; 8192];
/// TSS offset of the I/O bitmap, and an offset past the TSS limit, which
/// denies every port.
const IOMAP: u16 = 104;
const IOMAP_NONE: u16 = 0xffff;

pub const KERNEL_CS: u16 = 0x10;
pub const KERNEL_DS: u16 = 0x18;
pub const USER_CS32: u16 = 0x23;
pub const USER_DS: u16 = 0x2b;
pub const USER_CS: u16 = 0x33;
const TSS_SEL: u16 = 0x40;
const LDT_SEL: u16 = 0x50;
/// LDT size in descriptors (asm/ldt.h LDT_ENTRIES).
pub const LDT_ENTRIES: usize = 8192;
pub const GDT_LEN: usize = 16;
/// GDT_ENTRY_CPUNODE: selector 0x7b; its limit is cpu | node << 12 (vgetcpu).
const CPUNODE: usize = 15;

#[repr(C, packed)]
pub struct Tss {
    _r0: u32,
    pub rsp: [u64; 3],
    _r1: u64,
    pub ist: [u64; 7],
    _r2: u64,
    _r3: u16,
    iomap: u16,
    /// The I/O bitmap and the 0xff byte the CPU needs after it.
    bitmap: [u8; 8193],
}

impl Tss {
    pub const fn new() -> Tss {
        Tss {
            _r0: 0,
            rsp: [0; 3],
            _r1: 0,
            ist: [0; 7],
            _r2: 0,
            _r3: 0,
            iomap: IOMAP_NONE,
            bitmap: [0xff; 8193],
        }
    }
}

/// Initial GDT contents (the TSS and LDT descriptors are filled in per CPU).
pub const GDT_INIT: [u64; GDT_LEN] = [
    0,
    0x00cf9a000000ffff, // 0x08 kernel code32
    0x00af9a000000ffff, // 0x10 kernel code64
    0x00cf92000000ffff, // 0x18 kernel data
    0x00cffa000000ffff, // 0x23 user code32
    0x00cff2000000ffff, // 0x2b user data
    0x00affa000000ffff, // 0x33 user code64
    0,
    0, // 0x40 TSS (16 bytes)
    0,
    0, // 0x50 LDT (16 bytes)
    0,
    0, // 0x60..0x70: TLS (unused in 64-bit mode)
    0,
    0,
    0, // 0x78 CPUNODE (per CPU)
];

#[repr(C, packed)]
struct Dtr {
    limit: u16,
    base: u64,
}

/// The CPUNODE descriptor for `cpu` (Linux setup_getcpu): read-only data,
/// DPL 3, the CPU (and NUMA node 0) in the limit.
///
/// # Safety
/// `gdt` must point to this CPU's (static) GDT.
pub unsafe fn set_cpunode(gdt: *mut [u64; GDT_LEN], cpu: u32) {
    let l = cpu as u64 & 0xfff;
    unsafe { (*gdt)[CPUNODE] = (l & 0xffff) | (0xf5 << 40) | ((l >> 16) & 0xf) << 48 | 1 << 54 };
    // rdtscp and rdpid read IA32_TSC_AUX.
    if super::cpuid(0x8000_0001, 0).3 & (1 << 27) != 0 {
        super::msr::wrmsr(0xc000_0103, l);
    }
}

/// Load this CPU's GDT and TSS (in its per-CPU block); `df_top` is the
/// double-fault IST stack.
///
/// # Safety
/// `gdt` and `tss` must point to this CPU's (static) GDT and TSS.
pub unsafe fn init(gdt: *mut [u64; GDT_LEN], tss: *mut Tss, df_top: u64) {
    unsafe {
        (*tss).ist[0] = df_top;
        let base = tss as u64;
        let limit = (size_of::<Tss>() - 1) as u64;
        (*gdt)[8] = (limit & 0xffff)
            | ((base & 0xffffff) << 16)
            | (0x89 << 40)
            | (((limit >> 16) & 0xf) << 48)
            | (((base >> 24) & 0xff) << 56);
        (*gdt)[9] = base >> 32;
        let d = Dtr {
            limit: (size_of::<[u64; GDT_LEN]>() - 1) as u16,
            base: gdt as u64,
        };
        core::arch::asm!(
            "lgdt [{d}]",
            "push {cs}",
            "lea {t}, [rip + 2f]",
            "push {t}",
            "retfq",
            "2:",
            "mov ds, {ds:x}",
            "mov es, {ds:x}",
            "mov ss, {ds:x}",
            "ltr {tss:x}",
            d = in(reg) &d,
            cs = in(reg) KERNEL_CS as u64,
            t = out(reg) _,
            ds = in(reg) KERNEL_DS as u64,
            tss = in(reg) TSS_SEL as u64,
        );
    }
}

/// Shared all-zero I/O bitmap for `iopl(3)`.
pub fn all_ports() -> Arc<IoBitmap> {
    static ALL: crate::sync::SpinLock<Option<Arc<IoBitmap>>> = crate::sync::SpinLock::new(None);
    ALL.lock()
        .get_or_insert_with(|| {
            let b: alloc::boxed::Box<IoBitmap> = alloc::vec![0u8; 8192]
                .into_boxed_slice()
                .try_into()
                .unwrap();
            Arc::from(b)
        })
        .clone()
}

/// Port access for user mode on this CPU (ioperm/iopl); None denies all.
/// The CPU keeps the last bitmap loaded, so switching between tasks that
/// share one copies nothing.
pub fn set_io_bitmap(b: Option<&Arc<IoBitmap>>) {
    let irq = crate::sync::irq_save();
    let cpu = crate::smp::this_cpu();
    let tss = cpu.tss.get();
    // SAFETY: this CPU's TSS and cache, with interrupts off.
    unsafe {
        if let Some(b) = b {
            let loaded = &mut *cpu.io_bitmap.get();
            if !loaded.as_ref().is_some_and(|l| Arc::ptr_eq(l, b)) {
                (&mut (*tss).bitmap)[..8192].copy_from_slice(&b[..]);
                *loaded = Some(b.clone());
            }
            (*tss).iomap = IOMAP;
        } else {
            (*tss).iomap = IOMAP_NONE;
        }
    }
    crate::sync::irq_restore(irq);
}

/// Kernel stack used when entering ring 0 from user mode.
pub fn set_kernel_stack(top: u64) {
    unsafe { (*crate::smp::this_cpu().tss.get()).rsp[0] = top };
}

/// Point this CPU's LDTR at `base`, a table of LDT_ENTRIES descriptors, or
/// at no LDT when `base` is 0.
pub fn load_ldt(base: u64) {
    let c = crate::smp::this_cpu();
    if c.ldt.get() == base {
        return;
    }
    let irq = crate::sync::irq_save();
    // SAFETY: this CPU's GDT, with interrupts off; `base` is a live table of
    // the address space being run (vm::load_ldt).
    unsafe {
        if base == 0 {
            core::arch::asm!("lldt {0:x}", in(reg) 0u64);
        } else {
            let gdt = &mut *c.gdt.get();
            let limit = (LDT_ENTRIES * 8 - 1) as u64;
            gdt[10] = (limit & 0xffff)
                | ((base & 0xffffff) << 16)
                | (0x82 << 40)
                | (((limit >> 16) & 0xf) << 48)
                | (((base >> 24) & 0xff) << 56);
            gdt[11] = base >> 32;
            core::arch::asm!("lldt {0:x}", in(reg) LDT_SEL as u64);
        }
    }
    c.ldt.set(base);
    crate::sync::irq_restore(irq);
}

/// User data segment selectors (ds, es, fs, gs), kept per task like
/// Linux's thread.{ds,es,fsindex,gsindex}.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Segs {
    pub ds: u16,
    pub es: u16,
    pub fs: u16,
    pub gs: u16,
}

/// The selectors in this CPU's segment registers (the current task's user
/// values: the kernel never loads them).
pub fn save_segs() -> Segs {
    let (ds, es, fs, gs): (u64, u64, u64, u64);
    // SAFETY: reading segment registers has no side effects.
    unsafe {
        core::arch::asm!(
            "mov {0:e}, ds", "mov {1:e}, es", "mov {2:e}, fs", "mov {3:e}, gs",
            out(reg) ds, out(reg) es, out(reg) fs, out(reg) gs,
            options(nomem, nostack, preserves_flags),
        );
    }
    Segs {
        ds: ds as u16,
        es: es as u16,
        fs: fs as u16,
        gs: gs as u16,
    }
}

/// Whether `sel` names a present, readable user segment (or is null), so
/// that loading it into a data segment register cannot fault.
fn loadable(sel: u16) -> bool {
    if sel & !3 == 0 {
        return true;
    }
    let (ar, ok, rd): (u64, u8, u8);
    // SAFETY: lar/verr only inspect the descriptor.
    unsafe {
        core::arch::asm!(
            "xor {ar:e}, {ar:e}",
            "lar {ar:e}, {sel:e}",
            "setz {ok}",
            "verr {sel:x}",
            "setz {rd}",
            sel = in(reg) sel as u64,
            ar = out(reg) ar,
            ok = out(reg_byte) ok,
            rd = out(reg_byte) rd,
            options(nomem, nostack),
        );
    }
    ok != 0 && rd != 0 && ar & (1 << 15) != 0 && (ar >> 13) & 3 == 3
}

/// Load `next`'s user segment state on a switch from a task with `prev`
/// selectors. A nonzero fs/gs selector takes its base from the descriptor,
/// as on Linux, unless FSGSBASE is on (the saved base then wins);
/// otherwise `fs_base`/`gs_base` are restored. A selector whose
/// descriptor has gone away (modify_ldt) is loaded as null.
///
/// # Safety
/// Interrupts must be off and GS_BASE must hold the kernel's per-CPU base.
pub unsafe fn load_segs(prev: Segs, next: Segs, fs_base: u64, gs_base: u64) {
    use super::msr;
    let fix = |s: u16| if loadable(s) { s } else { 0 };
    unsafe {
        if prev.ds | next.ds != 0 {
            core::arch::asm!("mov ds, {0:e}", in(reg) fix(next.ds) as u64, options(nostack));
        }
        if prev.es | next.es != 0 {
            core::arch::asm!("mov es, {0:e}", in(reg) fix(next.es) as u64, options(nostack));
        }
        let fs = fix(next.fs);
        if prev.fs | fs != 0 {
            core::arch::asm!("mov fs, {0:e}", in(reg) fs as u64, options(nostack));
        }
        // With FSGSBASE the saved base wins over the descriptor's, which
        // user mode may have overridden (Linux x86_fsgsbase_load).
        let fsgs = super::fsgsbase();
        if fs & !3 == 0 || fsgs {
            msr::wrmsr(msr::FS_BASE, fs_base);
        }
        let gs = fix(next.gs);
        if prev.gs | gs != 0 {
            core::arch::asm!("swapgs", "mov gs, {0:e}", "swapgs", in(reg) gs as u64, options(nostack));
        }
        if gs & !3 == 0 || fsgs {
            msr::wrmsr(msr::KERNEL_GS_BASE, gs_base);
        }
    }
}

/// Null the current task's user data segments (exec, arch_prctl): fs and
/// gs then use the base MSRs.
pub fn clear_segs(which: Segs) {
    let irq = crate::sync::irq_save();
    // SAFETY: interrupts are off around the swapgs pair.
    unsafe {
        if which.ds != 0 {
            core::arch::asm!("mov ds, {0:e}", in(reg) 0u64, options(nostack));
        }
        if which.es != 0 {
            core::arch::asm!("mov es, {0:e}", in(reg) 0u64, options(nostack));
        }
        if which.fs != 0 {
            core::arch::asm!("mov fs, {0:e}", in(reg) 0u64, options(nostack));
        }
        if which.gs != 0 {
            core::arch::asm!("swapgs", "mov gs, {0:e}", "swapgs", in(reg) 0u64, options(nostack));
        }
    }
    crate::sync::irq_restore(irq);
}
