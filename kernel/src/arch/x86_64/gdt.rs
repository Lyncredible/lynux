//! GDT/TSS laid out like Linux so selectors match (__USER_CS = 0x33, __USER_DS = 0x2b).
use core::mem::size_of;

pub const KERNEL_CS: u16 = 0x10;
pub const KERNEL_DS: u16 = 0x18;
pub const USER_CS32: u16 = 0x23;
pub const USER_DS: u16 = 0x2b;
pub const USER_CS: u16 = 0x33;
const TSS_SEL: u16 = 0x40;

#[repr(C, packed)]
pub struct Tss {
    _r0: u32,
    pub rsp: [u64; 3],
    _r1: u64,
    pub ist: [u64; 7],
    _r2: u64,
    _r3: u16,
    iomap: u16,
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
            iomap: 104,
        }
    }
}

/// Initial GDT contents (the TSS descriptor is filled in per CPU).
pub const GDT_INIT: [u64; 10] = [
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
];

#[repr(C, packed)]
struct Dtr {
    limit: u16,
    base: u64,
}

/// Load this CPU's GDT and TSS (in its per-CPU block); `df_top` is the
/// double-fault IST stack.
///
/// # Safety
/// `gdt` and `tss` must point to this CPU's (static) GDT and TSS.
pub unsafe fn init(gdt: *mut [u64; 10], tss: *mut Tss, df_top: u64) {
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
            limit: (size_of::<[u64; 10]>() - 1) as u16,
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

/// Kernel stack used when entering ring 0 from user mode.
pub fn set_kernel_stack(top: u64) {
    unsafe { (*crate::smp::this_cpu().tss.get()).rsp[0] = top };
}
