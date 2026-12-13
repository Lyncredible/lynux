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
