//! Kernel stacks, each above a hole as large in the kernel's addresses: an
//! overrun faults (and, with no stack to handle that on, is a double fault).

use super::{frame, paging};
use crate::sync::SpinLock;
use alloc::vec::Vec;

const PAGE: u64 = 4096;
pub const SIZE: usize = 64 * 1024;
/// Within one PML4 entry, which every address space has from the start.
const BASE: u64 = 0xffff_c900_0000_0000;
const STRIDE: u64 = 2 * SIZE as u64;
const SLOTS: usize = (1 << 39) / STRIDE as usize;
/// As many unused ones stay mapped.
const KEEP: usize = 64;

struct Stacks {
    /// Mapped and unused, the last used last.
    free: Vec<usize>,
    /// Not mapped.
    holes: Vec<usize>,
    /// The first never used.
    next: usize,
}

static STACKS: SpinLock<Stacks> = SpinLock::new(Stacks {
    free: Vec::new(),
    holes: Vec::new(),
    next: 0,
});

fn bottom(slot: usize) -> u64 {
    BASE + slot as u64 * STRIDE + SIZE as u64
}

fn pages(slot: usize) -> impl Iterator<Item = u64> {
    (0..SIZE as u64 / PAGE).map(move |i| bottom(slot) + i * PAGE)
}

/// Before the first address space is made.
pub fn init() {
    paging::walk(paging::kernel_root(), BASE, true).expect("no memory for kernel stacks");
}

/// The lowest address of a new stack; its contents are any.
pub fn alloc() -> Option<usize> {
    trim();
    let mut s = STACKS.lock();
    if let Some(slot) = s.free.pop() {
        return Some(bottom(slot) as usize);
    }
    let slot = match s.holes.pop() {
        Some(slot) => slot,
        None if s.next < SLOTS => {
            s.next += 1;
            s.next - 1
        }
        None => return None,
    };
    let root = paging::kernel_root();
    for va in pages(slot) {
        let ok = frame::alloc().is_some_and(|p| {
            let ok = paging::map(root, va, p, paging::W | paging::NX);
            if !ok {
                frame::decref(p);
            }
            ok
        });
        if !ok {
            // Never used, so no CPU knows the pages.
            pages(slot)
                .filter_map(|va| paging::unmap(root, va))
                .for_each(|e| frame::decref(e & paging::ADDR_MASK));
            s.holes.push(slot);
            return None;
        }
    }
    Some(bottom(slot) as usize)
}

/// Give back what `alloc` gave. Its pages are kept, as it may be the caller
/// that can't wait for the other CPUs to forget them.
pub fn free(at: usize) {
    let slot = (at as u64 - BASE) / STRIDE;
    STACKS.lock().free.push(slot as usize);
}

/// Unmap the unused stacks beyond `KEEP`.
fn trim() {
    let gone: Vec<usize> = {
        let mut s = STACKS.lock();
        let n = s.free.len().saturating_sub(KEEP);
        s.free.drain(..n).collect()
    };
    if gone.is_empty() {
        return;
    }
    let root = paging::kernel_root();
    let mut frames = Vec::new();
    for va in gone.iter().flat_map(|&slot| pages(slot)) {
        frames.extend(paging::unmap(root, va).map(|e| e & paging::ADDR_MASK));
    }
    paging::flush_all();
    crate::smp::flush_tlb_others(!0);
    frames.into_iter().for_each(frame::decref);
    STACKS.lock().holes.extend(gone);
}

/// Whether `va` is in the hole below a stack.
pub fn is_guard(va: u64) -> bool {
    (BASE..BASE + SLOTS as u64 * STRIDE).contains(&va) && (va - BASE) % STRIDE < SIZE as u64
}

/// In-kernel test (`test=stack`): stacks are reused and given back, and
/// running off the end of one ends in `is_guard`'s double fault.
pub fn ktest() -> ! {
    let mapped = |at: usize| paging::translate(paging::kernel_root(), at as u64).is_some();
    let (before, _) = frame::stats();
    let all: Vec<usize> = (0..200).map(|_| alloc().unwrap()).collect();
    for &at in &all {
        assert!(mapped(at) && mapped(at + SIZE - 1) && !mapped(at - 1) && !mapped(at + SIZE));
        assert!(is_guard(at as u64 - 1) && !is_guard(at as u64));
        unsafe { core::ptr::write_bytes(at as *mut u8, 0x5a, SIZE) };
    }
    all.iter().for_each(|&at| free(at));
    let again = alloc().unwrap();
    assert!(again == all[KEEP + 135]);
    assert!(all.iter().filter(|&&at| mapped(at)).count() == KEEP);
    let (after, _) = frame::stats();
    let kept = KEEP * SIZE / PAGE as usize;
    // And page tables, one for each 2 MiB.
    assert!(before - after >= kept && before - after < kept + 64);
    crate::kprintln!("kernel stacks ok");
    OVERRUN.store(true, core::sync::atomic::Ordering::Relaxed);
    unsafe {
        core::arch::asm!(
            "mov rsp, {}",
            "2: push rax",
            "jmp 2b",
            in(reg) again + SIZE,
            options(noreturn)
        )
    }
}

/// The test runs off its stack on purpose.
pub static OVERRUN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
