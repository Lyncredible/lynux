//! Large kernel allocations made of single frames, for when memory has no
//! piece as large (vmalloc). Each size, a power of two of pages, has its own
//! part of the addresses, and each allocation a hole after it.

use super::{frame, paging};
use crate::sync::SpinLock;

const PAGE: u64 = 4096;
/// Within one PML4 entry, which every address space has from the start.
const BASE: u64 = 0xffff_c980_0000_0000;
/// Up to 512 MiB.
const SIZES: usize = 18;
const PART: u64 = 1 << 34;
const WORDS: usize = 16;

/// Which are in use, by size. Held as pages are mapped, but not unmapped.
static USED: SpinLock<[[u64; WORDS]; SIZES]> = SpinLock::new([[0; WORDS]; SIZES]);

/// Before the first address space is made.
pub fn init() {
    paging::walk(paging::kernel_root(), BASE, true).expect("no memory for the heap");
}

fn order(n: usize) -> usize {
    n.next_power_of_two().trailing_zeros() as usize
}

fn stride(k: usize) -> u64 {
    2 * (PAGE << k)
}

fn address(k: usize, slot: usize) -> u64 {
    BASE + k as u64 * PART + slot as u64 * stride(k)
}

/// `n` pages, aligned to `n` rounded up to a power of two.
pub fn alloc(n: usize) -> Option<usize> {
    let k = order(n);
    if k >= SIZES {
        return None;
    }
    let slots = ((PART / stride(k)) as usize).min(WORDS * 64);
    let mut used = USED.lock();
    // One that can't be had doesn't take what there is meanwhile.
    if !frame::spare(n + n / 512 + 3, 2) {
        return None;
    }
    let slot = (0..slots).find(|s| used[k][s / 64] & 1 << (s % 64) == 0)?;
    used[k][slot / 64] |= 1 << (slot % 64);
    let (root, at) = (paging::kernel_root(), address(k, slot));
    for i in 0..n as u64 {
        let ok = frame::alloc().is_some_and(|p| {
            let ok = paging::map(root, at + i * PAGE, p, paging::W | paging::NX);
            if !ok {
                frame::decref(p);
            }
            ok
        });
        if !ok {
            drop(used);
            unmap(at, i as usize);
            USED.lock()[k][slot / 64] &= !(1 << (slot % 64));
            return None;
        }
    }
    Some(at as usize)
}

/// Whether `alloc` gave this address.
pub fn has(at: usize) -> bool {
    (BASE..BASE + SIZES as u64 * PART).contains(&(at as u64))
}

/// Unmap and free `n` pages. It takes no memory.
fn unmap(at: u64, n: usize) {
    const BATCH: usize = 128;
    let root = paging::kernel_root();
    for first in (0..n).step_by(BATCH) {
        let mut frames = [None; BATCH];
        for (i, f) in (first..n).zip(frames.iter_mut()) {
            let va = at + i as u64 * PAGE;
            *f = paging::unmap(root, va).map(|e| e & paging::ADDR_MASK);
        }
        paging::flush_all();
        crate::smp::flush_tlb_others(!0);
        frames.into_iter().flatten().for_each(frame::decref);
    }
}

/// Give back what `alloc(n)` gave.
pub fn free(at: usize, n: usize) {
    unmap(at as u64, n);
    let k = order(n);
    let slot = ((at as u64 - address(k, 0)) / stride(k)) as usize;
    USED.lock()[k][slot / 64] &= !(1 << (slot % 64));
}

/// In-kernel test (`test=pieces`): large allocations when no two free frames
/// are neighbours.
pub fn ktest() {
    // All frames, each with the address of the one before.
    let link = |p: u64| crate::phys_to_virt(p) as *mut u64;
    let mut last = 0;
    while let Some(p) = frame::alloc() {
        unsafe { *link(p) = last };
        last = p;
    }
    let give = |odd: u64, mut kept: u64| {
        let mut p = core::mem::take(&mut kept);
        while p != 0 {
            let next = unsafe { *link(p) };
            if p / PAGE % 2 == odd {
                frame::decref(p);
            } else {
                unsafe { *link(p) = kept };
                kept = p;
            }
            p = next;
        }
        kept
    };
    let kept = give(0, last);
    assert!(frame::alloc_contig(2, PAGE as usize).is_none());
    let all = frame::stats().0;
    assert!(alloc(all).is_none() && frame::stats().0 == all);
    let mut before = 0;
    for round in 0..40usize {
        let sizes = [5000, 8192, 300_000, 5_000_000];
        let mut v = sizes.map(|n| alloc::vec![round as u8; n]);
        assert!(v.iter().all(|v| has(v.as_ptr() as usize)));
        for v in &mut v {
            let n = v.len();
            (v[0], v[n / 2], v[n - 1]) = (1, 2, 3);
            v.extend_from_slice(&[4; 100]);
            assert!((v[0], v[n / 2], v[n - 1], v[n + 99]) == (1, 2, 3, 4));
            assert!(v[n - 2] == round as u8 && v.len() == n + 100);
        }
        drop(v);
        // The page tables stay.
        let free = frame::stats().0;
        assert!(round == 0 || free == before);
        before = free;
    }
    assert!(USED.lock().iter().flatten().all(|&w| w == 0));
    give(1, kept);
    assert!(frame::alloc_contig(2, PAGE as usize).is_some());
}
