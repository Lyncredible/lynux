//! perf ring buffers (kernel/events/ring_buffer.c): a user page
//! (struct perf_event_mmap_page) followed by 2^n data pages that records
//! are written to. A writable mapping makes the reader's data_tail
//! authoritative (records that don't fit are lost); a read-only one is
//! overwritten.
use crate::errno::*;
use crate::fs::{Node, POLLIN, Stat};
use crate::mm::frame;
use crate::sync::SpinLock;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU16, Ordering};

pub const PAGE: u64 = 4096;

// struct perf_event_mmap_page.
const U_LOCK: usize = 8;
const U_INDEX: usize = 12;
const U_OFFSET: usize = 16;
const U_ENABLED: usize = 24;
const U_RUNNING: usize = 32;
const U_CAPS: usize = 40;
const U_PMC_WIDTH: usize = 48;
const U_SIZE: usize = 72;
const U_DATA_HEAD: usize = 1024;
const U_DATA_TAIL: usize = 1032;
const U_DATA_OFFSET: usize = 1040;
const U_DATA_SIZE: usize = 1048;
/// cap_bit0_is_deprecated; no rdpmc or user time (kvm-clock, as the
/// reference guest).
const CAPS: u64 = 2;
/// x86_pmu.cntval_bits of the reference guest's PMU.
const PMC_WIDTH: u16 = 48;

pub struct Ring {
    frames: Vec<u64>,
    pub nr_pages: u64,
    size: u64,
    overwrite: bool,
    watermark: u64,
    st: SpinLock<St>,
    /// rb->poll: POLLIN after a wakeup, until poll() takes it.
    poll: AtomicU16,
    /// Unmapped: the events writing here have no buffer.
    pub dead: AtomicBool,
}

struct St {
    head: u64,
    lost: u64,
    events: u32,
    wakeup: u64,
}

impl Ring {
    /// `watermark`: attr.wakeup_watermark with attr.watermark, else 0.
    pub fn new(nr_pages: u64, writable: bool, watermark: u64) -> KResult<Ring> {
        let mut frames = Vec::new();
        for _ in 0..=nr_pages {
            match frame::alloc() {
                Some(f) => frames.push(f),
                None => {
                    for f in frames {
                        frame::decref(f);
                    }
                    return Err(ENOMEM);
                }
            }
        }
        let size = nr_pages * PAGE;
        let r = Ring {
            frames,
            nr_pages,
            size,
            overwrite: !writable,
            watermark: if watermark != 0 {
                watermark.min(size)
            } else {
                size / 2
            },
            st: SpinLock::new(St {
                head: 0,
                lost: 0,
                events: 0,
                wakeup: 0,
            }),
            poll: AtomicU16::new(0),
            dead: AtomicBool::new(false),
        };
        r.w32(U_SIZE, 96);
        r.w64(U_CAPS, CAPS);
        r.w16(U_PMC_WIDTH, PMC_WIDTH);
        r.w64(U_DATA_OFFSET, PAGE);
        r.w64(U_DATA_SIZE, size);
        Ok(r)
    }

    pub fn frame(&self, idx: u64) -> Option<u64> {
        self.frames.get(idx as usize).copied()
    }

    fn user(&self, off: usize) -> *mut u8 {
        unsafe { crate::phys_to_virt(self.frames[0]).add(off) }
    }
    fn w16(&self, off: usize, v: u16) {
        unsafe { core::ptr::write_volatile(self.user(off) as *mut u16, v) }
    }
    fn w32(&self, off: usize, v: u32) {
        unsafe { core::ptr::write_volatile(self.user(off) as *mut u32, v) }
    }
    fn w64(&self, off: usize, v: u64) {
        unsafe { core::ptr::write_volatile(self.user(off) as *mut u64, v) }
    }
    fn r64(&self, off: usize) -> u64 {
        unsafe { core::ptr::read_volatile(self.user(off) as *const u64) }
    }

    /// perf_event_update_userpage: count and times under the seqcount.
    pub fn update_user(&self, count: u64, enabled: u64, running: u64) {
        let l = unsafe { &*(self.user(U_LOCK) as *const core::sync::atomic::AtomicU32) };
        l.fetch_add(1, Ordering::SeqCst);
        self.w32(U_INDEX, 0);
        self.w64(U_OFFSET, count);
        self.w64(U_ENABLED, enabled);
        self.w64(U_RUNNING, running);
        l.fetch_add(1, Ordering::SeqCst);
    }

    /// Copy `b` into the data area at byte position `pos` (wrapping).
    fn put(&self, mut pos: u64, mut b: &[u8]) {
        while !b.is_empty() {
            let at = pos % self.size;
            let page = 1 + at / PAGE;
            let off = at % PAGE;
            let n = (PAGE - off).min(b.len() as u64) as usize;
            unsafe {
                let p = crate::phys_to_virt(self.frames[page as usize]).add(off as usize);
                core::ptr::copy_nonoverlapping(b.as_ptr(), p, n);
            }
            b = &b[n..];
            pos += n as u64;
        }
    }

    /// perf_output_begin/end: write `rec` (header included); `lost(n)`
    /// builds the PERF_RECORD_LOST that goes first after `n` lost ones.
    /// `wakeup_events`: 0, or the attr's count of samples per wakeup.
    /// Returns whether it was written; false counts it lost.
    pub fn output(&self, rec: &[u8], lost: &dyn Fn(u64) -> Vec<u8>, wakeup_events: u32) -> bool {
        if self.dead.load(Ordering::Relaxed) {
            return true;
        }
        let mut st = self.st.lock();
        let lrec = if st.lost > 0 {
            lost(st.lost)
        } else {
            Vec::new()
        };
        let need = (rec.len() + lrec.len()) as u64;
        let fits = if self.overwrite {
            need <= self.size
        } else {
            let tail = self.r64(U_DATA_TAIL);
            core::sync::atomic::fence(Ordering::Acquire);
            st.head.wrapping_sub(tail).saturating_add(need) <= self.size
        };
        if !fits {
            st.lost += 1;
            return false;
        }
        let head = st.head;
        self.put(head, &lrec);
        self.put(head + lrec.len() as u64, rec);
        st.lost = 0;
        st.head += need;
        core::sync::atomic::fence(Ordering::Release);
        self.w64(U_DATA_HEAD, st.head);
        let mut wake = false;
        if st.head - st.wakeup > self.watermark {
            st.wakeup += self.watermark;
            wake = true;
        }
        if wakeup_events > 0 {
            st.events += 1;
            if st.events >= wakeup_events {
                st.events = 0;
                wake = true;
            }
        }
        drop(st);
        if wake {
            self.poll.store(POLLIN, Ordering::Relaxed);
            crate::task::wait::poll_wake();
        }
        true
    }

    /// perf_poll: the pending wakeup, taken.
    pub fn take_poll(&self) -> u16 {
        self.poll.swap(0, Ordering::Relaxed)
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        for &f in self.frames.iter() {
            frame::decref(f);
        }
    }
}

/// What every mapping of an event's buffer holds: the buffer lives (and
/// stays attached to the event) until the last one is unmapped.
pub struct RingMap {
    pub ring: Arc<Ring>,
    pub ev: Weak<super::Event>,
    pub st: Stat,
}

impl Drop for RingMap {
    fn drop(&mut self) {
        // perf_mmap_close: detach the buffer from every event using it.
        self.ring.dead.store(true, Ordering::Relaxed);
        if let Some(ev) = self.ev.upgrade() {
            let mut rb = ev.rb.lock();
            if rb.as_ref().is_some_and(|r| Arc::ptr_eq(r, &self.ring)) {
                *rb = None;
            }
        }
    }
}

impl Node for RingMap {
    fn stat(&self) -> Stat {
        self.st
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn get_page(&self, idx: u64) -> KResult<u64> {
        self.ring.frame(idx).ok_or(EINVAL)
    }
    fn mmap_vm_flags(&self) -> u32 {
        // VM_DONTCOPY | VM_DONTDUMP (perf_mmap; VM_DONTEXPAND too).
        crate::mm::vm::VM_DONTCOPY | crate::mm::vm::VM_DONTDUMP
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
