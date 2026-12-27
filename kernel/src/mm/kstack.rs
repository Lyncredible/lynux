//! Kernel stacks, each above a hole as large in the kernel's addresses: an
//! overrun faults (and, with no stack to handle that on, is a double fault).

use super::{frame, paging};
use crate::sync::SpinLock;
use alloc::vec::Vec;

const PAGE: u64 = 4096;
pub const SIZE: usize = 64 * 1024;
const PAGES: usize = SIZE / PAGE as usize;
/// With page tables.
const NEEDS: usize = PAGES + 3;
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

/// A stack no task runs on yet.
pub struct Stack(usize);

impl Stack {
    pub fn new() -> Option<Stack> {
        alloc().map(Stack)
    }
    /// For clone: without memory for one, a process is killed for it, maybe
    /// the caller. With no lock held.
    pub fn new_or_kill() -> Option<Stack> {
        for _ in 0..4 {
            let s = Stack::new();
            if s.is_some() {
                return s;
            }
            // Else some was given back meanwhile.
            if !frame::spare(NEEDS, 1) {
                crate::oom::global();
            }
        }
        Stack::new()
    }
    /// Its lowest address, to be given to `free`.
    pub fn take(self) -> usize {
        core::mem::ManuallyDrop::new(self).0
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        free(self.0);
    }
}

/// The lowest address of a new stack; its contents are any.
fn alloc() -> Option<usize> {
    trim(KEEP);
    let mut guard = STACKS.lock();
    let s = &mut *guard;
    if let Some(slot) = s.free.pop() {
        return Some(bottom(slot) as usize);
    }
    // The rest is for what the kernel can't do without.
    if !frame::spare(NEEDS, 1) {
        return None;
    }
    let slot = match s.holes.pop() {
        Some(slot) => slot,
        None if s.next < SLOTS => {
            // Room for all, so that giving one back takes no memory.
            for v in [&mut s.free, &mut s.holes] {
                v.try_reserve(s.next + 1 - v.len()).ok()?;
            }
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

/// Unmap the unused stacks beyond `keep`: whether there were any. It takes no
/// memory.
pub fn trim(keep: usize) -> bool {
    const BATCH: usize = 16;
    let root = paging::kernel_root();
    let mut any = false;
    loop {
        let mut gone = [0; BATCH];
        let n = {
            let mut s = STACKS.lock();
            let n = s.free.len().saturating_sub(keep).min(BATCH);
            for (g, slot) in gone.iter_mut().zip(s.free.drain(..n)) {
                *g = slot;
            }
            n
        };
        if n == 0 {
            return any;
        }
        any = true;
        let mut frames = [None; BATCH * PAGES];
        let all = gone[..n].iter().flat_map(|&slot| pages(slot));
        for (f, va) in frames.iter_mut().zip(all) {
            *f = paging::unmap(root, va).map(|e| e & paging::ADDR_MASK);
        }
        paging::flush_all();
        crate::smp::flush_tlb_others(!0);
        frames.into_iter().flatten().for_each(frame::decref);
        STACKS.lock().holes.extend_from_slice(&gone[..n]);
    }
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
    assert!(trim(0) && !trim(0) && frame::stats().0 == after + (KEEP - 1) * PAGES);
    assert!(mapped(again) && !mapped(all[KEEP + 134]));
    let kept = KEEP * PAGES;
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
