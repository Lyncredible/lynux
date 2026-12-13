//! x86_64 4-level page tables, accessed through the HHDM.
use super::frame;
use crate::phys_to_virt;
use core::sync::atomic::{AtomicU64, Ordering};

pub const P: u64 = 1 << 0;
pub const W: u64 = 1 << 1;
pub const U: u64 = 1 << 2;
/// Accessed.
pub const A: u64 = 1 << 5;
pub const PS: u64 = 1 << 7;
pub const G: u64 = 1 << 8;
/// Software bit: page is copy-on-write.
pub const COW: u64 = 1 << 9;
pub const NX: u64 = 1 << 63;
pub const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;

static KERNEL_ROOT: AtomicU64 = AtomicU64::new(0);

pub fn kernel_root() -> u64 {
    KERNEL_ROOT.load(Ordering::Relaxed)
}

pub fn read_cr3() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mov {}, cr3", out(reg) v) };
    v & ADDR_MASK
}

pub fn write_cr3(v: u64) {
    unsafe { core::arch::asm!("mov cr3, {}", in(reg) v) };
}

pub fn invlpg(va: u64) {
    unsafe { core::arch::asm!("invlpg [{}]", in(reg) va) };
}

/// Extend the boot HHDM (0..4 GiB, 2 MiB pages) with 1 GiB pages up to
/// `top` (at most 512 GiB, one PDPT). Returns the end of what the HHDM
/// now covers: 4 GiB without 1 GiB page support.
pub fn extend_hhdm(top: u64) -> u64 {
    const GIB: u64 = 1 << 30;
    let pdpe1gb = crate::arch::cpuid(0x8000_0001, 0).3 & (1 << 26) != 0;
    if top <= 4 * GIB || !pdpe1gb {
        return top.min(4 * GIB);
    }
    let top = top.div_ceil(GIB).min(512) * GIB;
    let pdpt = unsafe { *table(read_cr3()).add(256) } & ADDR_MASK;
    for g in 4..top / GIB {
        unsafe { *table(pdpt).add(g as usize) = (g * GIB) | P | W | PS | NX };
    }
    write_cr3(read_cr3());
    top
}

/// Adopt the boot page tables and drop the low identity map.
pub fn init() {
    let root = read_cr3();
    KERNEL_ROOT.store(root, Ordering::Relaxed);
    unsafe { *table(root) = 0 };
    write_cr3(root);
}

fn table(p: u64) -> *mut u64 {
    phys_to_virt(p) as *mut u64
}

fn idx(va: u64, level: u32) -> usize {
    ((va >> (12 + 9 * level)) & 511) as usize
}

/// Pointer to the leaf PTE for `va`; allocates intermediate tables if `create`.
pub fn walk(root: u64, va: u64, create: bool) -> Option<*mut u64> {
    let mut t = root;
    for level in (1..4).rev() {
        let e = unsafe { table(t).add(idx(va, level)) };
        let v = unsafe { *e };
        if v & P == 0 {
            if !create {
                return None;
            }
            let n = frame::alloc()?;
            unsafe { *e = n | P | W | U };
            t = n;
        } else {
            if v & PS != 0 {
                return None;
            }
            t = v & ADDR_MASK;
        }
    }
    Some(unsafe { table(t).add(idx(va, 0)) })
}

pub fn map(root: u64, va: u64, pa: u64, flags: u64) -> bool {
    match walk(root, va, true) {
        Some(e) => {
            unsafe { *e = (pa & ADDR_MASK) | flags | P };
            true
        }
        None => false,
    }
}

/// Clear the PTE; returns the old entry if it was present.
pub fn unmap(root: u64, va: u64) -> Option<u64> {
    let e = walk(root, va, false)?;
    let old = unsafe { *e };
    if old & P == 0 {
        return None;
    }
    unsafe { *e = 0 };
    Some(old)
}

pub fn get_pte(root: u64, va: u64) -> Option<u64> {
    let e = walk(root, va, false)?;
    let v = unsafe { *e };
    if v & P != 0 { Some(v) } else { None }
}

pub fn translate(root: u64, va: u64) -> Option<u64> {
    get_pte(root, va).map(|e| (e & ADDR_MASK) | (va & 0xfff))
}

/// New address space sharing the kernel half.
pub fn new_root() -> Option<u64> {
    let r = frame::alloc()?;
    unsafe {
        core::ptr::copy_nonoverlapping(table(kernel_root()).add(256), table(r).add(256), 256);
    }
    Some(r)
}

/// Free the user-half page-table pages (not the mapped frames) and the root.
pub fn free_root(root: u64) {
    fn free_level(t: u64, level: u32) {
        if level > 0 {
            for i in 0..512 {
                let v = unsafe { *table(t).add(i) };
                if v & P != 0 && v & PS == 0 {
                    free_level(v & ADDR_MASK, level - 1);
                }
            }
        }
        frame::decref(t);
    }
    for i in 0..256 {
        let v = unsafe { *table(root).add(i) };
        if v & P != 0 {
            free_level(v & ADDR_MASK, 2);
        }
    }
    frame::decref(root);
}

/// Number of present user pages.
/// Page-table pages below the root that map user addresses (VmPTE).
pub fn count_user_tables(root: u64) -> u64 {
    fn rec(t: u64, level: u32, entries: usize) -> u64 {
        let mut n = 0;
        for i in 0..entries {
            let e = unsafe { *table(t).add(i) };
            if e & P != 0 && e & PS == 0 {
                n += 1;
                if level > 1 {
                    n += rec(e & ADDR_MASK, level - 1, 512);
                }
            }
        }
        n
    }
    rec(root, 3, 256)
}

pub fn count_user_pages(root: u64) -> u64 {
    let mut n = 0;
    for_each_present(root, 0, USER_TOP, &mut |_, e| {
        n += !crate::mm::frame::is_zero(*e & ADDR_MASK) as u64
    });
    n
}

/// Call `f(va, pte)` for every present leaf PTE with `start <= va < end` (user half),
/// skipping absent upper-level tables.
pub fn for_each_present(root: u64, start: u64, end: u64, f: &mut dyn FnMut(u64, &mut u64)) {
    fn rec(t: u64, level: u32, base: u64, start: u64, end: u64, f: &mut dyn FnMut(u64, &mut u64)) {
        let span = 1u64 << (12 + 9 * level);
        for i in 0..512u64 {
            let va = base + i * span;
            if va + span <= start || va >= end {
                continue;
            }
            let e = unsafe { &mut *table(t).add(i as usize) };
            if *e & P == 0 {
                continue;
            }
            if level == 0 {
                f(va, e);
            } else if *e & PS == 0 {
                rec(*e & ADDR_MASK, level - 1, va, start, end, f);
            }
        }
    }
    rec(root, 3, 0, start, end.min(USER_TOP), f);
}

/// Exclusive upper bound of user addresses.
pub const USER_TOP: u64 = 0x0000_8000_0000_0000;

pub fn flush_all() {
    write_cr3(read_cr3());
}
