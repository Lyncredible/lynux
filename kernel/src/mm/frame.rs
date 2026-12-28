//! Physical frame allocator: bitmap (1 = used) + per-frame refcounts.
use crate::sync::SpinLock;
use crate::{phys_to_virt, pvh};

pub const PAGE_SIZE: usize = 4096;

struct FrameAlloc {
    bitmap: &'static mut [u64],
    /// Each reference takes a mapping (Vma) of its own, so memory runs out
    /// long before 32 bits do.
    refcnt: &'static mut [u32],
    /// Per frame: the memory cgroup it is charged to (0: none), from
    /// crate::cgroup::charge_frame.
    owner: &'static mut [usize],
    nframes: usize,
    /// RAM frames (nframes less holes): the total memory reported.
    ram: usize,
    next: usize,
    free: usize,
}

static FA: SpinLock<Option<FrameAlloc>> = SpinLock::new(None);

/// The firmware memory map, up to 32 entries: (start, end inclusive, type).
static E820: SpinLock<([(u64, u64, u32); 32], usize)> = SpinLock::new(([(0, 0, 0); 32], 0));

/// The firmware memory map as Linux keeps it (page 0 reserved, as
/// trim_first_page): (start, end inclusive, type).
pub fn e820() -> alloc::vec::Vec<(u64, u64, u32)> {
    let (m, n) = *E820.lock();
    m[..n].to_vec()
}

fn align_up(x: u64, a: u64) -> u64 {
    (x + a - 1) & !(a - 1)
}

/// `reserved`: physical ranges (start, end) that must not be handed out.
pub fn init(mm: &[pvh::MemmapEntry], reserved: &[(u64, u64)]) {
    let ram_top = mm
        .iter()
        .filter(|e| e.ty == pvh::MEM_RAM)
        .map(|e| e.addr + e.size)
        .max()
        .unwrap_or(0);
    // Only RAM the HHDM covers is managed.
    let max_phys = super::paging::extend_hhdm(ram_top);
    let top = ram_top.min(max_phys);
    let nframes = (top / PAGE_SIZE as u64) as usize;
    let words = nframes.div_ceil(64);
    let owner_off = align_up((words * 8 + nframes * 4) as u64, 8);
    let meta_bytes = align_up(owner_off + nframes as u64 * 8, PAGE_SIZE as u64);
    // Find a RAM spot for metadata not overlapping reserved ranges.
    let overlaps = |s: u64, e: u64| reserved.iter().any(|&(rs, re)| s < re && rs < e);
    let mut meta = None;
    'outer: for e in mm.iter().filter(|e| e.ty == pvh::MEM_RAM) {
        let mut s = align_up(e.addr.max(1 << 20), PAGE_SIZE as u64);
        let end = (e.addr + e.size).min(max_phys);
        while s + meta_bytes <= end {
            if !overlaps(s, s + meta_bytes) {
                meta = Some(s);
                break 'outer;
            }
            s += PAGE_SIZE as u64 * 256;
        }
    }
    let meta = meta.expect("no room for frame metadata");
    let bitmap = unsafe { core::slice::from_raw_parts_mut(phys_to_virt(meta) as *mut u64, words) };
    let refcnt = unsafe {
        core::slice::from_raw_parts_mut(phys_to_virt(meta + words as u64 * 8) as *mut u32, nframes)
    };
    let owner = unsafe {
        core::slice::from_raw_parts_mut(phys_to_virt(meta + owner_off) as *mut usize, nframes)
    };
    bitmap.fill(!0);
    refcnt.fill(0);
    owner.fill(0);
    let mut fa = FrameAlloc {
        bitmap,
        refcnt,
        owner,
        nframes,
        ram: 0,
        next: 0,
        free: 0,
    };
    for e in mm.iter().filter(|e| e.ty == pvh::MEM_RAM) {
        let s = align_up(e.addr, PAGE_SIZE as u64) / PAGE_SIZE as u64;
        let end = (e.addr + e.size).min(max_phys) / PAGE_SIZE as u64;
        for f in s..end {
            fa.set_free(f as usize);
        }
    }
    fa.ram = fa.free;
    let mut reserve = |s: u64, e: u64| {
        for f in s / PAGE_SIZE as u64..align_up(e, PAGE_SIZE as u64) / PAGE_SIZE as u64 {
            if (f as usize) < nframes {
                fa.set_used(f as usize);
            }
        }
    };
    reserve(0, 1 << 20);
    reserve(meta, meta + meta_bytes);
    for &(s, e) in reserved {
        reserve(s, e);
    }
    *FA.lock() = Some(fa);
    let mut map = E820.lock();
    for e in mm.iter().filter(|e| e.size > 0) {
        let (mut s, end) = (e.addr, e.addr + e.size - 1);
        if s == 0 && e.ty == pvh::MEM_RAM {
            let n = map.1;
            if n < 32 {
                map.0[n] = (0, 0xfff, 2);
                map.1 += 1;
            }
            s = 0x1000;
        }
        let n = map.1;
        if n < 32 && s <= end {
            map.0[n] = (s, end, e.ty);
            map.1 += 1;
        }
    }
}

impl FrameAlloc {
    fn is_used(&self, f: usize) -> bool {
        self.bitmap[f / 64] & (1 << (f % 64)) != 0
    }
    fn set_used(&mut self, f: usize) {
        if !self.is_used(f) {
            self.bitmap[f / 64] |= 1 << (f % 64);
            self.free -= 1;
        }
    }
    fn set_free(&mut self, f: usize) {
        if self.is_used(f) {
            self.bitmap[f / 64] &= !(1 << (f % 64));
            self.free += 1;
        }
    }
    fn reserve(&self) -> usize {
        (self.nframes / 64).max(256)
    }
    fn alloc(&mut self) -> Option<usize> {
        let words = self.bitmap.len();
        for i in 0..words {
            let w = (self.next / 64 + i) % words;
            if self.bitmap[w] != !0 {
                let f = w * 64 + (!self.bitmap[w]).trailing_zeros() as usize;
                if f >= self.nframes {
                    continue;
                }
                self.set_used(f);
                self.next = f + 1;
                return Some(f);
            }
        }
        None
    }
    /// `n` contiguous frames starting at a multiple of `align` frames.
    fn alloc_contig(&mut self, n: usize, align: usize) -> Option<usize> {
        let mut start = 256usize.next_multiple_of(align); // skip low memory
        'search: while start + n <= self.nframes {
            if let Some(f) = (start..start + n).find(|&f| self.is_used(f)) {
                start = (f + 1).next_multiple_of(align);
                continue 'search;
            }
            for f in start..start + n {
                self.set_used(f);
            }
            return Some(start);
        }
        None
    }
}

/// Allocate one zeroed frame with refcount 1. Returns physical address.
pub fn alloc() -> Option<u64> {
    let p = {
        let mut g = FA.lock();
        let fa = g.as_mut().unwrap();
        let f = fa.alloc()?;
        fa.refcnt[f] = 1;
        (f * PAGE_SIZE) as u64
    };
    unsafe { core::ptr::write_bytes(phys_to_virt(p), 0, PAGE_SIZE) };
    Some(p)
}

/// The shared zero page (Linux's ZERO_PAGE): what private anonymous
/// memory reads as until written. Never refcounted or freed.
static ZERO: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn zero_page() -> Option<u64> {
    use core::sync::atomic::Ordering::AcqRel;
    let z = ZERO.load(core::sync::atomic::Ordering::Acquire);
    if z != 0 {
        return Some(z);
    }
    let p = alloc()?;
    match ZERO.compare_exchange(0, p, AcqRel, core::sync::atomic::Ordering::Acquire) {
        Ok(_) => Some(p),
        Err(other) => {
            decref(p);
            Some(other)
        }
    }
}

pub fn is_zero(p: u64) -> bool {
    p != 0 && p == ZERO.load(core::sync::atomic::Ordering::Relaxed)
}

/// A frame for a user page fault: fails while free memory is below the
/// reserve kept for the kernel (heap, page tables), so the OOM killer runs
/// before the kernel itself starves.
pub fn alloc_user() -> Option<u64> {
    if !user_reserve_ok() {
        return None;
    }
    let p = alloc()?;
    crate::cgroup::charge_frame(p);
    Some(p)
}

/// Record the memory cgroup frame `p` is charged to (see `decref`).
pub fn set_owner(p: u64, o: usize) {
    let mut g = FA.lock();
    let fa = g.as_mut().unwrap();
    fa.owner[(p / PAGE_SIZE as u64) as usize] = o;
}

/// Free memory is above the reserve kept from user allocations (for the
/// kernel while the OOM killer frees memory).
pub fn user_reserve_ok() -> bool {
    let g = FA.lock();
    let fa = g.as_ref().unwrap();
    fa.free >= fa.reserve()
}

/// Whether the kernel can have `n` frames and leave that reserve divided by
/// `part`.
pub fn spare(n: usize, part: usize) -> bool {
    let g = FA.lock();
    let fa = g.as_ref().unwrap();
    fa.free >= n + fa.reserve() / part
}

/// Allocate `n` contiguous frames aligned to `align` bytes (power of two,
/// at least a page). Not zeroed; refcount 1 each.
pub fn alloc_contig(n: usize, align: usize) -> Option<u64> {
    let mut g = FA.lock();
    let fa = g.as_mut().unwrap();
    let f = fa.alloc_contig(n, (align / PAGE_SIZE).max(1))?;
    for g in f..f + n {
        fa.refcnt[g] = 1;
    }
    Some((f * PAGE_SIZE) as u64)
}

pub fn incref(p: u64) {
    if is_zero(p) {
        return;
    }
    let mut g = FA.lock();
    let fa = g.as_mut().unwrap();
    let f = (p / PAGE_SIZE as u64) as usize;
    fa.refcnt[f] = fa.refcnt[f].checked_add(1).expect("frame references");
}

/// A counted reference to a frame.
pub struct Page(u64);

impl Page {
    /// Another reference to `p`, which something must hold meanwhile (the
    /// lock of the object it is of).
    pub fn of(p: u64) -> Page {
        incref(p);
        Page(p)
    }
    /// The reference of a frame just allocated.
    pub fn new(p: u64) -> Page {
        Page(p)
    }
    pub fn addr(&self) -> u64 {
        self.0
    }
    /// The reference, now the caller's to drop.
    pub fn into_raw(self) -> u64 {
        core::mem::ManuallyDrop::new(self).0
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        decref(self.0);
    }
}

/// References to a frame; the zero page counts as always shared.
pub fn refcount(p: u64) -> u32 {
    if is_zero(p) {
        return u32::MAX;
    }
    let g = FA.lock();
    g.as_ref().unwrap().refcnt[(p / PAGE_SIZE as u64) as usize]
}

/// Drop a reference; frees the frame when it reaches zero.
pub fn decref(p: u64) {
    if is_zero(p) {
        return;
    }
    let owner = {
        let mut g = FA.lock();
        let fa = g.as_mut().unwrap();
        let f = (p / PAGE_SIZE as u64) as usize;
        assert!(fa.refcnt[f] > 0, "decref of free frame {:#x}", p);
        fa.refcnt[f] -= 1;
        if fa.refcnt[f] != 0 {
            return;
        }
        fa.set_free(f);
        core::mem::take(&mut fa.owner[f])
    };
    // Uncharged outside the allocator lock (it may drop a cgroup).
    if owner != 0 {
        crate::cgroup::uncharge_frame(owner);
    }
}

/// Free a frame range directly (for frames never refcounted, e.g. initrd).
pub fn free_range(s: u64, e: u64) {
    let mut g = FA.lock();
    let fa = g.as_mut().unwrap();
    for f in align_up(s, PAGE_SIZE as u64) / PAGE_SIZE as u64..e / PAGE_SIZE as u64 {
        fa.refcnt[f as usize] = 0;
        fa.set_free(f as usize);
    }
}

pub fn stats() -> (usize, usize) {
    let g = FA.lock();
    let fa = g.as_ref().unwrap();
    (fa.free, fa.ram)
}

/// Zones as Linux's x86-64: DMA below 16 MiB, DMA32 below 4 GiB, Normal
/// above; each (name, first frame, end frame), only those with RAM.
pub fn zones() -> alloc::vec::Vec<(&'static str, usize, usize)> {
    let n = FA.lock().as_ref().unwrap().nframes;
    [
        ("DMA", 0, 1 << 12),
        ("DMA32", 1 << 12, 1 << 20),
        ("Normal", 1 << 20, usize::MAX),
    ]
    .into_iter()
    .filter(|z| z.1 < n)
    .map(|(name, s, e)| (name, s, e.min(n)))
    .collect()
}

/// Free memory in frames `[s, e)` as a buddy allocator would hold it: each
/// free run split into naturally aligned blocks of up to 2^10 frames,
/// counted by order (/proc/buddyinfo).
pub fn buddy_counts(s: usize, e: usize) -> [u64; 11] {
    let g = FA.lock();
    let fa = g.as_ref().unwrap();
    let mut counts = [0u64; 11];
    let mut f = s;
    while f < e {
        if fa.is_used(f) {
            f += 1;
            continue;
        }
        let mut run = f;
        while run < e && !fa.is_used(run) {
            run += 1;
        }
        while f < run {
            let mut o = 10;
            while !f.is_multiple_of(1 << o) || f + (1 << o) > run {
                o -= 1;
            }
            counts[o] += 1;
            f += 1 << o;
        }
    }
    counts
}

/// What /proc/kpagecount, kpageflags and kpagecgroup report for a frame.
pub struct PageInfo {
    /// Times mapped (Linux's mapcount).
    pub count: u64,
    /// KPF_* bits.
    pub flags: u64,
    /// The inode of the memory cgroup it is charged to (0: none).
    pub cgroup: u64,
}

const KPF_UPTODATE: u64 = 1 << 3;
const KPF_LRU: u64 = 1 << 5;
const KPF_BUDDY: u64 = 1 << 10;
const KPF_MMAP: u64 = 1 << 11;
const KPF_ANON: u64 = 1 << 12;
const KPF_SWAPBACKED: u64 = 1 << 14;
const KPF_ZERO_PAGE: u64 = 1 << 24;
const KPF_RESERVED: u64 = 1 << 32;
/// PG_anon_exclusive (Linux's PG_mappedtodisk bit).
const KPF_ANON_EXCLUSIVE: u64 = 1 << 34;

/// Frames covered by the kpage files (Linux's max_pfn).
pub fn max_pfn() -> usize {
    FA.lock().as_ref().unwrap().nframes
}

/// Frames `[first, first + n)` as the kpage files see them (cut at
/// `max_pfn`). Not RAM or never allocated: reserved. Free: a buddy block
/// head as `buddy_counts` splits free runs. Charged to a cgroup: a user
/// anonymous page, exclusive while mapped once. Other kernel memory: no
/// flags.
pub fn page_info(first: usize, n: usize) -> alloc::vec::Vec<PageInfo> {
    let ram = e820();
    let zero = ZERO.load(core::sync::atomic::Ordering::Relaxed) / PAGE_SIZE as u64;
    // Allocated before taking FA: a large heap allocation takes frames.
    let end = (first + n).min(max_pfn());
    let mut out = alloc::vec::Vec::with_capacity(end.saturating_sub(first));
    let g = FA.lock();
    let fa = g.as_ref().unwrap();
    // nframes is fixed after boot; the loop never grows `out`.
    let end = end.min(fa.nframes);
    // Buddy heads of the current 1024-frame window (blocks never cross one).
    let mut win = usize::MAX;
    let mut heads = [false; 1024];
    for f in first..end {
        let is_ram = ram
            .iter()
            .any(|&(s, e, t)| t == 1 && s <= (f * PAGE_SIZE) as u64 && (f * PAGE_SIZE) as u64 <= e);
        let (count, flags, owner) = if !is_ram {
            (0, KPF_RESERVED, 0)
        } else if zero != 0 && f as u64 == zero {
            (0, KPF_ZERO_PAGE | KPF_RESERVED, 0)
        } else if !fa.is_used(f) {
            if f / 1024 != win {
                win = f / 1024;
                heads = [false; 1024];
                let base = win * 1024;
                let top = (base + 1024).min(fa.nframes);
                let mut x = base;
                while x < top {
                    if fa.is_used(x) {
                        x += 1;
                        continue;
                    }
                    let mut run = x;
                    while run < top && !fa.is_used(run) {
                        run += 1;
                    }
                    while x < run {
                        let mut o = 10;
                        while !x.is_multiple_of(1 << o) || x + (1 << o) > run {
                            o -= 1;
                        }
                        heads[x - base] = true;
                        x += 1 << o;
                    }
                }
            }
            (0, if heads[f % 1024] { KPF_BUDDY } else { 0 }, 0)
        } else if fa.owner[f] != 0 {
            let c = fa.refcnt[f] as u64;
            let mut fl = KPF_UPTODATE | KPF_LRU | KPF_MMAP | KPF_ANON | KPF_SWAPBACKED;
            if c == 1 {
                fl |= KPF_ANON_EXCLUSIVE;
            }
            // Read under the allocator lock, which keeps the charge.
            (c, fl, crate::cgroup::owner_ino(fa.owner[f]))
        } else if fa.refcnt[f] == 0 {
            (0, KPF_RESERVED, 0)
        } else {
            (0, 0, 0)
        };
        out.push(PageInfo {
            count,
            flags,
            cgroup: owner,
        });
    }
    out
}
