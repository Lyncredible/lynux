//! Kernel heap: power-of-two size classes carved from frames; large
//! allocations take contiguous frames directly, or `pieces`.
use super::frame::{self, PAGE_SIZE};
use super::pieces;
use crate::phys_to_virt;
use crate::sync::SpinLock;
use core::alloc::{GlobalAlloc, Layout};

const CLASSES: usize = 9; // 16 .. 4096
struct Heap {
    free: [usize; CLASSES], // singly linked free lists (virtual addrs)
}

static HEAP: SpinLock<Heap> = SpinLock::new(Heap { free: [0; CLASSES] });

fn class_of(l: &Layout) -> Option<usize> {
    let sz = l.size().max(l.align()).max(16).next_power_of_two();
    if sz > PAGE_SIZE {
        None
    } else {
        Some(sz.trailing_zeros() as usize - 4)
    }
}

pub struct KHeap;

unsafe impl GlobalAlloc for KHeap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match class_of(&l) {
            Some(c) => {
                let mut h = HEAP.lock();
                if h.free[c] == 0 {
                    let Some(p) = frame::alloc() else {
                        return core::ptr::null_mut();
                    };
                    let base = phys_to_virt(p) as usize;
                    let sz = 16 << c;
                    for off in (0..PAGE_SIZE).step_by(sz).rev() {
                        let obj = base + off;
                        unsafe { *(obj as *mut usize) = h.free[c] };
                        h.free[c] = obj;
                    }
                }
                let obj = h.free[c];
                h.free[c] = unsafe { *(obj as *const usize) };
                obj as *mut u8
            }
            None => {
                let n = l.size().div_ceil(PAGE_SIZE);
                match frame::alloc_contig(n, l.align()) {
                    Some(p) => phys_to_virt(p),
                    None => pieces::alloc(n.max(l.align() / PAGE_SIZE))
                        .map_or(core::ptr::null_mut(), |p| p as *mut u8),
                }
            }
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, l: Layout) {
        match class_of(&l) {
            Some(c) => {
                let mut h = HEAP.lock();
                unsafe { *(ptr as *mut usize) = h.free[c] };
                h.free[c] = ptr as usize;
            }
            None => {
                let n = l.size().div_ceil(PAGE_SIZE);
                if pieces::has(ptr as usize) {
                    return pieces::free(ptr as usize, n.max(l.align() / PAGE_SIZE));
                }
                let p = ptr as u64 - crate::HHDM;
                for i in 0..n as u64 {
                    frame::decref(p + i * PAGE_SIZE as u64);
                }
            }
        }
    }
}

#[global_allocator]
static GLOBAL: KHeap = KHeap;
