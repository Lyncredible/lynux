//! User address spaces: VMAs, demand paging, copy-on-write.
use super::frame::{self, PAGE_SIZE};
use super::paging::{self, COW, NX, P, U, USER_TOP, W};
use crate::errno::*;
use crate::fs::Node;
use crate::phys_to_virt;
use crate::sync::SpinLock;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

pub const PROT_READ: u32 = 1;
pub const PROT_WRITE: u32 = 2;
pub const PROT_EXEC: u32 = 4;
pub const MAP_SHARED: u32 = 0x01;
pub const MAP_PRIVATE: u32 = 0x02;
pub const MAP_FIXED: u32 = 0x10;
pub const MAP_ANONYMOUS: u32 = 0x20;
pub const MAP_32BIT: u32 = 0x40;
/// MAP_32BIT window (x86-64 find_start_end).
const LOW_BEGIN: u64 = 0x4000_0000;
const LOW_END: u64 = 0x8000_0000;
pub const MAP_GROWSDOWN: u32 = 0x100;
pub const MAP_NORESERVE: u32 = 0x4000;
pub const MAP_POPULATE: u32 = 0x8000;
pub const MAP_STACK: u32 = 0x20000;
pub const MAP_FIXED_NOREPLACE: u32 = 0x100000;
pub const MAP_LOCKED: u32 = 0x2000;
/// Internal: a shared file mapping whose descriptor isn't writable (no
/// VM_MAYWRITE). Never given by user space (bit 31 is not a MAP_ flag).
pub const MAP_NOMAYWRITE: u32 = 1 << 31;
/// Internal: the mapped descriptor was readable / writable (map_files
/// link modes); moved into `Vma::fmode`.
pub const MAP_FREAD: u32 = 1 << 30;
pub const MAP_FWRITE: u32 = 1 << 29;
/// Internal: a file on a noexec mount (no VM_MAYEXEC).
pub const MAP_NOMAYEXEC: u32 = 1 << 28;

// Vma::vm: Linux VM_ flags beyond protection and mmap flags.
pub const VM_LOCKED: u32 = 1;
pub const VM_LOCKONFAULT: u32 = 2;
/// MADV_DONTFORK: not in a forked child.
pub const VM_DONTCOPY: u32 = 4;
/// MADV_WIPEONFORK: zero-filled in a forked child.
pub const VM_WIPEONFORK: u32 = 8;
pub const VM_DONTDUMP: u32 = 16;
pub const VM_HUGEPAGE: u32 = 32;
pub const VM_NOHUGEPAGE: u32 = 64;
pub const VM_SEQ_READ: u32 = 128;
pub const VM_RAND_READ: u32 = 256;
pub const VM_MERGEABLE: u32 = 512;
/// A shared mapping of a read-only descriptor: can never be writable.
pub const VM_NOMAYWRITE: u32 = 1024;
/// Special mappings ([vdso], [vvar]) are never locked.
pub const VM_SPECIAL: u32 = 2048;
/// Committed memory (private writable, not MAP_NORESERVE); kept once set.
pub const VM_ACCOUNT: u32 = 4096;
/// VM_SOFTDIRTY: new since the last clear_refs 4 (all its pages read as
/// soft-dirty).
pub const VM_SOFTDIRTY: u32 = 8192;
/// Never grown by mremap (EFAULT): perf rings.
pub const VM_DONTEXPAND: u32 = 16384;
/// Unbacked huge pages (MAP_HUGETLB or SHM_HUGETLB with no reservation and
/// none free): every touch is SIGBUS; VM_HUGE_1G marks 1 GiB pages.
pub const VM_HUGETLB: u32 = 32768;
pub const VM_HUGE_1G: u32 = 65536;
/// A file on a noexec mount: can never be executable.
pub const VM_NOMAYEXEC: u32 = 131072;

/// Has or had guard pages (VM_MAYBE_GUARD).
pub const VM_GUARD: u32 = 262144;
/// As many separate guarded ranges as an address space may have: they take
/// kernel memory.
const MAX_GUARDS: usize = 1 << 18;

/// Software PTE bits for soft-dirty tracking: the page was written since
/// clear_refs 4 (SD), or was write-protected by it to notice that (SDWP).
pub const SD: u64 = 1 << 11;
pub const SDWP: u64 = 1 << 52;

/// vm.max_map_count: mappings a process may have.
pub static MAX_MAP_COUNT: AtomicU64 = AtomicU64::new(65530);
/// vm.mmap_min_addr: below it only CAP_SYS_RAWIO maps.
pub static MMAP_MIN_ADDR: AtomicU64 = AtomicU64::new(65536);

/// Whether this task may map something at `addr` (cap_mmap_addr).
pub fn may_map_at(addr: u64) -> KResult<()> {
    let low = addr < MMAP_MIN_ADDR.load(Ordering::Relaxed);
    if low && !crate::task::cred::capable(crate::task::cred::CAP_SYS_RAWIO) {
        return Err(EPERM);
    }
    Ok(())
}

/// Linux's accountable_mapping: private, writable, not MAP_NORESERVE.
fn accountable(prot: u32, flags: u32) -> bool {
    prot & PROT_WRITE != 0 && flags & MAP_SHARED == 0 && flags & MAP_NORESERVE == 0
}

static ANON_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// The mapping has no page to give there: past the file's end, a full
/// filesystem, an unbacked huge page.
pub const NO_PAGE: Errno = ENXIO;

/// In `Vma::anon`: inherited by a fork. Such memory only merges with its own
/// pieces (Linux: an anon_vma_chain that isn't singular).
const FORKED: u64 = 1 << 63;

fn new_anon_id() -> u64 {
    ANON_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}

/// Software PTE bit: page belongs to a MAP_SHARED mapping.
const SHARED: u64 = 1 << 10;

pub const PAGE: u64 = PAGE_SIZE as u64;
pub const STACK_TOP: u64 = 0x7fff_ffff_f000;
pub const STACK_SIZE: u64 = 8 << 20;
pub const MMAP_BOTTOM: u64 = 0x1_0000;

/// Whether any address space maps `node` shared with write possible
/// (VM_SHARED and VM_MAYWRITE): F_SEAL_WRITE is then refused (EBUSY).
pub fn mapped_maywrite(node: &Arc<dyn Node>) -> bool {
    let key = Arc::as_ptr(node) as *const u8;
    let busy = |mm: Arc<Mm>| {
        mm.inner.lock().vmas.values().any(|v| {
            v.flags & 0xf == MAP_SHARED
                && v.vm & VM_NOMAYWRITE == 0
                && v.file
                    .as_ref()
                    .is_some_and(|f| Arc::as_ptr(f) as *const u8 == key)
        })
    };
    mms_from(0).iter().any(|(_, w)| {
        let _w = WALK.lock();
        w.upgrade().is_some_and(busy)
    })
}

/// The last number given and every address space by its number (also those
/// of no thread yet).
type Mms = (u64, BTreeMap<u64, alloc::sync::Weak<Mm>>);
static MMS: crate::sync::SpinLock<Mms> = crate::sync::SpinLock::new((0, BTreeMap::new()));

/// Held while a walk over address spaces has one of them, so that `put`
/// can wait for it.
static WALK: crate::sync::SpinLock<()> = crate::sync::SpinLock::new(());

/// Give up an address space: if this was its last user, its mappings are
/// gone on return, though a walk had it (the parent hears of an exit next).
pub fn put(mm: Arc<Mm>) {
    drop(mm);
    drop(WALK.lock());
}

/// Those numbered `id` and up.
fn mms_from(id: u64) -> Vec<(u64, alloc::sync::Weak<Mm>)> {
    let mms = MMS.lock();
    mms.1.range(id..).map(|(&k, w)| (k, w.clone())).collect()
}

/// The file with this map_key lost its pages: all from `from` on, private
/// copies too (truncate), or those in `holes` (index and frame, which the
/// caller still holds), private copies not (unmap_mapping_range). Called
/// without the lock get_page takes, but with one that keeps the file from
/// growing: new private copies must not go. That one is never taken with
/// an mm lock held, nor where a file is dropped: the last reference to an
/// address space, and to what it maps or polls by aio, may go here, with
/// interrupts off. So no such close may sleep, or cut or write a file.
pub fn cut_file(key: (usize, u64), from: u64, holes: Option<&BTreeMap<u64, u64>>) {
    let mut next = 0;
    loop {
        // Again for those forked meanwhile from one not cut yet.
        let new = mms_from(next);
        let Some(&(last, _)) = new.last() else {
            return;
        };
        next = last + 1;
        for (_, w) in new {
            // The walk may run with interrupts off.
            crate::smp::handle_tlb();
            let _w = WALK.lock();
            if let Some(mm) = w.upgrade() {
                cut_mm(&mm, key, from, holes);
            }
        }
    }
}

fn cut_mm(mm: &Mm, key: (usize, u64), from: u64, holes: Option<&BTreeMap<u64, u64>>) {
    let mut m = mm.inner.lock();
    let mut gone = Vec::new();
    for v in m.vmas.values() {
        if v.file.as_ref().is_none_or(|f| f.map_key() != key) {
            continue;
        }
        let at = v.start + (from * PAGE).saturating_sub(v.offset);
        if at >= v.end {
            continue;
        }
        paging::for_each_present(m.root, at, v.end, &mut |va, e| {
            let frame = *e & paging::ADDR_MASK;
            let idx = (v.offset + (va - v.start)) / PAGE;
            if holes.is_none_or(|h| h.get(&idx) == Some(&frame)) {
                gone.push(frame);
                *e = 0;
                paging::invlpg(va);
            }
        });
    }
    m.release(gone);
}

pub fn page_down(x: u64) -> u64 {
    x & !(PAGE - 1)
}
pub fn page_up(x: u64) -> u64 {
    (x + PAGE - 1) & !(PAGE - 1)
}

#[derive(Clone)]
pub struct Vma {
    pub start: u64,
    pub end: u64,
    pub prot: u32,
    pub flags: u32,
    pub file: Option<Arc<dyn Node>>,
    /// File offset of `start`.
    pub offset: u64,
    /// Display name for /proc/self/maps ("[stack]", path...).
    pub name: String,
    /// mseal(2): the mapping can no longer be unmapped, moved or changed.
    pub sealed: bool,
    /// NUMA policy set by mbind(2).
    pub policy: MemPolicy,
    /// VM_* flags (locked, madvise advice, ...).
    pub vm: u32,
    /// prctl(PR_SET_VMA_ANON_NAME) name of anonymous memory.
    pub anon_name: Option<String>,
    /// The mapped descriptor's access: 1 read, 2 write (map_files).
    pub fmode: u8,
    /// Identity of the anonymous memory (Linux's anon_vma): given at the
    /// first private page; split pieces share it; 0 = none yet. Mappings
    /// with different ones never merge.
    pub anon: u64,
    /// Anonymous memory in use that mremap moved: how far back it was
    /// (Linux keeps its vm_pgoff). It only merges with what moved alike.
    pub moved: u64,
    /// The mapped file's path now (renames; " (deleted)").
    pub live: Option<Arc<crate::fs::live::LivePath>>,
}

/// A NUMA memory policy (mode MPOL_DEFAULT: none). There is one node, so
/// only what get_mempolicy(2) reports is kept: the mode, its flags and the
/// first word of the node mask (the user's mask for static or relative
/// policies, else the nodes in effect).
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct MemPolicy {
    pub mode: u16,
    pub flags: u16,
    pub nodes: u64,
}

impl Vma {
    /// Whether nothing that mprotect, madvise, mlock, mbind, mseal or prctl
    /// changes differs.
    fn same_kind(&self, o: &Vma) -> bool {
        (self.prot, self.vm, self.sealed) == (o.prot, o.vm, o.sealed)
            && self.policy == o.policy
            && self.anon_name == o.anon_name
    }

    /// mprotect_fixup.
    fn set_prot(&mut self, prot: u32) {
        if self.prot == prot {
            return;
        }
        if accountable(prot, self.flags) && self.vm & VM_SPECIAL == 0 {
            self.vm |= VM_ACCOUNT;
        } else if prot & PROT_WRITE == 0 && self.file.is_none() && !self.shared() && self.anon == 0
        {
            // Read-only again and never faulted: no longer accounted, so it
            // merges with its neighbours.
            self.vm &= !VM_ACCOUNT;
        }
        self.prot = prot;
    }

    pub fn shared(&self) -> bool {
        self.flags & MAP_SHARED != 0
    }
    pub fn pte_flags(&self, writable: bool) -> u64 {
        let mut f = P | U;
        if writable {
            f |= W;
        }
        if self.prot & PROT_EXEC == 0 {
            f |= NX;
        }
        if self.shared() {
            f |= SHARED;
        }
        f
    }
}

/// Executable layout recorded at exec (/proc/PID/stat), as Linux's ELF
/// loader: code from the executable PT_LOAD segments, data from the last.
#[derive(Clone, Copy, Default)]
pub struct Layout {
    pub start_code: u64,
    pub end_code: u64,
    pub start_data: u64,
    pub end_data: u64,
    /// Initial stack pointer (argc).
    pub start_stack: u64,
    /// Top of the top-down mmap area (0: the default), set at exec.
    pub mmap_base: u64,
}

/// /proc/sys/kernel/randomize_va_space: 0 none, 1 stack/mmap/vdso/PIE,
/// 2 also brk.
pub static RANDOMIZE_VA_SPACE: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(2);

/// Most the stack top is moved down (STACK_RND_MASK pages).
pub const STACK_RND_MAX: u64 = 0x3f_ffff << 12;

/// arch_mmap_rnd: mmap_rnd_bits (32, as /proc/sys/vm reports) of pages.
pub fn mmap_rnd() -> u64 {
    (crate::dev::random_u64() & ((1 << 32) - 1)) << 12
}

/// Linux's mmap_base: below the stack's rlimit plus the guard gap (and the
/// stack's random range), kept between 128 MiB and 5/6 of the address
/// space, then `rnd` lower.
pub fn mmap_base(stack_rlimit: u64, random: bool, rnd: u64) -> u64 {
    const GUARD: u64 = 256 * PAGE;
    let pad = GUARD + if random { STACK_RND_MAX } else { 0 };
    // Values close to RLIM_INFINITY would overflow: kept as they are.
    let gap = stack_rlimit.checked_add(pad).unwrap_or(stack_rlimit);
    let gap = gap.clamp(128 << 20, STACK_TOP / 6 * 5);
    page_up(STACK_TOP - gap - rnd)
}

pub struct MmInner {
    pub root: u64,
    pub vmas: BTreeMap<u64, Vma>,
    pub layout: Layout,
    pub brk_start: u64,
    pub brk: u64,
    pub exe: Option<String>,
    pub arg_start: u64,
    pub arg_end: u64,
    pub env_start: u64,
    pub env_end: u64,
    /// TLB entries of other CPUs may be stale (flushed on unlock).
    stale: bool,
    /// Frames to release once no TLB can still reach them.
    deferred: Vec<u64>,
    /// The auxiliary vector given at exec (/proc/<pid>/auxv).
    pub auxv: Vec<u8>,
    /// VM_ flags every new mapping gets (mlockall MCL_FUTURE).
    pub def_vm: u32,
    /// Guarded pages (MADV_GUARD_INSTALL), start to end: any access is
    /// SIGSEGV. All are mapped, none has a page.
    guards: BTreeMap<u64, u64>,
}

/// The lock of an address space. Changes that leave other CPUs' TLB
/// entries stale (unmap, protection downgrade, copy on write) are flushed
/// there when the lock is released, before the frames they freed go back.
pub struct MmLock {
    lock: SpinLock<MmInner>,
    /// CPUs with this address space in CR3.
    active: core::sync::atomic::AtomicU64,
}

pub struct MmGuard<'a> {
    g: Option<crate::sync::SpinLockGuard<'a, MmInner>>,
    active: &'a core::sync::atomic::AtomicU64,
}

impl MmLock {
    fn new(m: MmInner) -> MmLock {
        MmLock {
            lock: SpinLock::new(m),
            active: core::sync::atomic::AtomicU64::new(0),
        }
    }
    pub fn lock(&self) -> MmGuard<'_> {
        MmGuard {
            g: Some(self.lock.lock()),
            active: &self.active,
        }
    }
    /// None if this CPU already holds it (a fault while the lock is held).
    pub fn lock_unless_held(&self) -> Option<MmGuard<'_>> {
        Some(MmGuard {
            g: Some(self.lock.lock_unless_held()?),
            active: &self.active,
        })
    }
    pub fn get_mut(&mut self) -> &mut MmInner {
        self.lock.get_mut()
    }
}

impl core::ops::Deref for MmGuard<'_> {
    type Target = MmInner;
    fn deref(&self) -> &MmInner {
        self.g.as_ref().unwrap()
    }
}
impl core::ops::DerefMut for MmGuard<'_> {
    fn deref_mut(&mut self) -> &mut MmInner {
        self.g.as_mut().unwrap()
    }
}

impl Drop for MmGuard<'_> {
    fn drop(&mut self) {
        let mut g = self.g.take().unwrap();
        if !g.stale {
            return;
        }
        g.stale = false;
        let frames = core::mem::take(&mut g.deferred);
        drop(g);
        let me = 1u64 << crate::smp::cpu_id();
        let others = self.active.load(core::sync::atomic::Ordering::SeqCst) & !me;
        if others != 0 {
            crate::smp::flush_tlb_others(others);
        }
        for f in frames {
            frame::decref(f);
        }
    }
}

/// Load `mm` into CR3 on this CPU (if it isn't already).
pub fn activate(mm: &Mm) {
    use core::sync::atomic::Ordering::SeqCst;
    let c = crate::smp::this_cpu();
    let old = c.mm.get();
    if core::ptr::eq(old, mm) {
        return;
    }
    let bit = 1u64 << c.id;
    mm.inner.active.fetch_or(bit, SeqCst);
    paging::write_cr3(mm.root);
    if !old.is_null() {
        unsafe { (*old).inner.active.fetch_and(!bit, SeqCst) };
    }
    c.mm.set(mm);
    // After joining `active`, so a concurrent install_ldt either sees this
    // CPU or is seen here.
    load_ldt(mm);
}

pub struct Mm {
    pub inner: MmLock,
    /// Its number in MMS.
    id: u64,
    /// Page table root (fixed for the Mm's life).
    root: u64,
    /// Active Linux AIO contexts belonging to this address space.
    pub aio: crate::sync::SpinLock<BTreeMap<u64, Arc<crate::aio::AioCtx>>>,
    /// Registered userfaultfd handlers watching ranges in this address space.
    pub uffds: crate::sync::SpinLock<Vec<alloc::sync::Weak<crate::userfaultfd::UserfaultFd>>>,
    /// Per-address-space Local Descriptor Table (modify_ldt(2)), inherited
    /// on fork: allocated whole on first write, then fixed for the Mm's life
    /// so CPUs running it can keep it in LDTR.
    pub ldt: crate::sync::SpinLock<Option<alloc::boxed::Box<[u64]>>>,
    /// Address of the LDT table, 0 for none (read lock-free on switch).
    pub ldt_base: core::sync::atomic::AtomicU64,
}

impl Mm {
    /// Install a new LDT table (first modify_ldt write, `slot` being the
    /// locked empty `ldt`) and make every CPU running this address space
    /// load it.
    pub fn install_ldt(
        &self,
        slot: &mut Option<alloc::boxed::Box<[u64]>>,
        table: alloc::boxed::Box<[u64]>,
    ) {
        use core::sync::atomic::Ordering::SeqCst;
        let base = table.as_ptr() as u64;
        *slot = Some(table);
        self.ldt_base.store(base, SeqCst);
        load_ldt(self);
        let others = self.inner.active.load(SeqCst);
        crate::smp::flush_tlb_others(others);
    }
}

/// Load the LDT of `mm` into this CPU's LDTR (switch, IPI).
pub fn load_ldt(mm: &Mm) {
    crate::arch::gdt::load_ldt(mm.ldt_base.load(core::sync::atomic::Ordering::SeqCst));
}

impl Drop for Mm {
    fn drop(&mut self) {
        MMS.lock().1.remove(&self.id);
        let m = self.inner.get_mut();
        let mut n = 0u32;
        paging::for_each_present(m.root, 0, USER_TOP, &mut |_, e| {
            frame::decref(*e & paging::ADDR_MASK);
            *e = 0;
            // A walk may do this with interrupts off.
            n += 1;
            if n.is_multiple_of(1024) {
                let irq = crate::sync::irq_save();
                crate::smp::handle_tlb();
                crate::sync::irq_restore(irq);
            }
        });
        paging::free_root(m.root);
    }
}

impl Mm {
    pub fn new() -> KResult<Arc<Mm>> {
        let root = paging::new_root().ok_or(ENOMEM)?;
        let mut mms = MMS.lock();
        mms.0 += 1;
        let id = mms.0;
        let mm = Arc::new(Mm {
            root,
            id,
            aio: crate::sync::SpinLock::new(BTreeMap::new()),
            uffds: crate::sync::SpinLock::new(Vec::new()),
            ldt: crate::sync::SpinLock::new(None),
            ldt_base: core::sync::atomic::AtomicU64::new(0),
            inner: MmLock::new(MmInner {
                stale: false,
                deferred: Vec::new(),
                root,
                vmas: BTreeMap::new(),
                layout: Layout::default(),
                def_vm: 0,
                guards: BTreeMap::new(),
                brk_start: 0,
                brk: 0,
                exe: None,
                arg_start: 0,
                arg_end: 0,
                env_start: 0,
                env_end: 0,
                auxv: Vec::new(),
            }),
        });
        mms.1.insert(id, Arc::downgrade(&mm));
        Ok(mm)
    }

    pub fn root(&self) -> u64 {
        self.root
    }

    /// Duplicate for fork: private writable pages become COW in both.
    pub fn fork(&self) -> KResult<Arc<Mm>> {
        let child = Mm::new()?;
        {
            let mut src = self.inner.lock();
            let mut dst = child.inner.lock();
            // As Linux's dup_mmap: MADV_DONTFORK mappings are left out,
            // locks are not inherited, and anonymous memory identities are
            // the child's own.
            dst.vmas = src
                .vmas
                .iter()
                .filter(|(_, v)| v.vm & VM_DONTCOPY == 0)
                .map(|(&k, v)| {
                    let mut c = v.clone();
                    c.vm &= !(VM_LOCKED | VM_LOCKONFAULT);
                    // Each child mapping gets its own (Linux's anon_vma_fork).
                    if c.anon != 0 {
                        c.anon = new_anon_id() | FORKED;
                    }
                    (k, c)
                })
                .collect();
            // Pages not copied: MADV_DONTFORK (no mapping) and
            // MADV_WIPEONFORK (zero-filled on fault).
            let skip: Vec<(u64, u64)> = src
                .vmas
                .values()
                .filter(|v| v.vm & (VM_DONTCOPY | VM_WIPEONFORK) != 0)
                .map(|v| (v.start, v.end))
                .collect();
            dst.guards = src.guards.clone();
            for &(a, b) in &skip {
                dst.clear_guard(a, b);
            }
            dst.layout = src.layout;
            dst.brk_start = src.brk_start;
            dst.brk = src.brk;
            dst.exe = src.exe.clone();
            dst.arg_start = src.arg_start;
            dst.arg_end = src.arg_end;
            dst.env_start = src.env_start;
            dst.env_end = src.env_end;
            dst.auxv = src.auxv.clone();
            if let Some(t) = self.ldt.lock().clone() {
                child
                    .ldt_base
                    .store(t.as_ptr() as u64, core::sync::atomic::Ordering::SeqCst);
                *child.ldt.lock() = Some(t);
            }
            let droot = dst.root;
            let mut oom = false;
            paging::for_each_present(src.root, 0, USER_TOP, &mut |va, e| {
                if skip.iter().any(|&(a, b)| va >= a && va < b) {
                    return;
                }
                let pa = *e & paging::ADDR_MASK;
                if *e & SHARED == 0 && *e & (W | COW | SDWP) != 0 {
                    *e = (*e & !(W | SDWP)) | COW;
                }
                frame::incref(pa);
                if !paging::map(droot, va, pa, *e & !paging::ADDR_MASK) {
                    oom = true;
                }
            });
            paging::flush_all();
            src.stale = true;
            if oom {
                return Err(ENOMEM);
            }
        }
        Ok(child)
    }
}

impl MmInner {
    /// Move the start of the VMA beginning at `old` (no pages below `new`
    /// may be mapped when shrinking).
    pub fn set_start(&mut self, old: u64, new: u64) {
        if let Some(mut v) = self.vmas.remove(&old) {
            if v.file.is_some() {
                v.offset = (v.offset as i64 + (new as i64 - old as i64)) as u64;
            }
            v.start = new;
            self.vmas.insert(new, v);
        }
    }

    /// A fault at `addr` below a MAP_GROWSDOWN mapping extends it down to
    /// the page, as Linux: within RLIMIT_STACK, and keeping the stack guard
    /// gap (256 pages) above the next mapping below.
    fn grow_stack(&mut self, addr: u64) -> bool {
        const GUARD_GAP: u64 = 256 * 4096;
        let page = page_down(addr);
        let Some((&start, v)) = self.vmas.range(addr..).next() else {
            return false;
        };
        if v.flags & MAP_GROWSDOWN == 0 {
            return false;
        }
        let limit = crate::task::current().process.rlimits.lock()[3].0;
        if v.end - page > limit || page < MMAP_MIN_ADDR.load(Ordering::Relaxed) {
            return false;
        }
        if let Some((_, below)) = self.vmas.range(..page).next_back()
            && below.end.saturating_add(GUARD_GAP) > page
            && below.flags & MAP_GROWSDOWN == 0
        {
            return false;
        }
        self.set_start(start, page);
        true
    }

    pub fn find(&self, addr: u64) -> Option<&Vma> {
        self.vmas
            .range(..=addr)
            .next_back()
            .map(|(_, v)| v)
            .filter(|v| addr < v.end)
    }

    /// Whether `a` and `b` (adjacent, `a` below) could be one mapping:
    /// same protection, flags, file (at contiguous offsets), name, policy,
    /// seal, and anonymous memory identity (unless `any_anon`).
    /// Mappings of `node` follow `l`'s path.
    pub fn set_live_node(&mut self, node: &Arc<dyn Node>, l: &Arc<crate::fs::live::LivePath>) {
        for v in self.vmas.values_mut() {
            if v.file.as_ref().is_some_and(|f| Arc::ptr_eq(f, node)) {
                v.live = Some(l.clone());
            }
        }
    }

    /// File mappings in [start, end) follow `l`'s path.
    pub fn set_live(&mut self, start: u64, end: u64, l: &Arc<crate::fs::live::LivePath>) {
        for v in self.vmas.values_mut() {
            if v.file.is_some() && v.start < end && v.end > start {
                v.live = Some(l.clone());
            }
        }
    }

    fn mergeable(a: &Vma, b: &Vma, any_anon: bool) -> bool {
        const KEEP: u32 = 0xf | MAP_GROWSDOWN | MAP_NORESERVE;
        let file_ok = match (&a.file, &b.file) {
            (None, None) => true,
            (Some(x), Some(y)) => Arc::ptr_eq(x, y) && a.offset + (a.end - a.start) == b.offset,
            _ => false,
        };
        a.end == b.start
            && file_ok
            && a.prot == b.prot
            && a.flags & KEEP == b.flags & KEEP
            && (a.vm ^ b.vm) & !(VM_SOFTDIRTY | VM_GUARD) == 0
            && a.vm & VM_SPECIAL == 0
            && a.fmode == b.fmode
            && a.name == b.name
            // Attached segments don't (their mappings have a close).
            && !(a.shared() && a.name.starts_with("/SYSV"))
            && a.anon_name == b.anon_name
            && a.policy == b.policy
            && a.sealed == b.sealed
            && a.moved == b.moved
            && (a.anon == b.anon
                || (a.anon | b.anon) & FORKED == 0
                    && (any_anon || a.anon == 0 || b.anon == 0))
    }

    /// Merge compatible neighbouring mappings around [start, end), as
    /// Linux's vma_merge after mmap, mprotect, madvise, mlock.
    pub fn merge(&mut self, start: u64, end: u64) {
        let first = self
            .vmas
            .range(..start)
            .next_back()
            .map_or(start, |(&k, _)| k);
        let keys: Vec<u64> = self.vmas.range(first..=end).map(|(&k, _)| k).collect();
        let mut cur = match keys.first() {
            Some(&k) => k,
            None => return,
        };
        for &k in &keys[1..] {
            let (a, b) = (&self.vmas[&cur], &self.vmas[&k]);
            if Self::mergeable(a, b, false) {
                let b = self.vmas.remove(&k).unwrap();
                let a = self.vmas.get_mut(&cur).unwrap();
                a.end = b.end;
                a.anon = a.anon.max(b.anon);
                a.vm |= b.vm & (VM_SOFTDIRTY | VM_GUARD);
            } else {
                cur = k;
            }
        }
    }

    /// Give the mapping at `start` an anonymous memory identity if it has
    /// none: a compatible neighbour's (Linux's find_mergeable_anon_vma),
    /// else a new one.
    fn anon_prepare(&mut self, start: u64) {
        let Some(v) = self.vmas.get(&start) else {
            return;
        };
        if v.anon != 0 || v.shared() {
            return;
        }
        let prev = self.vmas.range(..start).next_back().map(|(_, p)| p);
        let next = self.vmas.range(v.end..).next().map(|(_, n)| n);
        let id = prev
            .filter(|p| p.anon != 0 && Self::mergeable(p, v, true))
            .or(next.filter(|n| n.anon != 0 && Self::mergeable(v, n, true)))
            .map_or_else(new_anon_id, |x| x.anon);
        self.vmas.get_mut(&start).unwrap().anon = id;
    }

    /// Set `set` and clear `clear` VM_ flags on [start, end) (which must be
    /// mapped), splitting and merging mappings as needed.
    pub fn set_vm(&mut self, start: u64, end: u64, set: u32, clear: u32) -> KResult<()> {
        self.split_for(start, end, |v| v.vm = (v.vm | set) & !clear)?;
        for (_, v) in self.vmas.range_mut(start..end) {
            v.vm = (v.vm | set) & !clear;
        }
        self.merge(start, end);
        Ok(())
    }

    /// prctl(PR_SET_VMA_ANON_NAME) over [start, end): EBADF at a file
    /// mapping (stopping there), ENOMEM if part is unmapped (after naming
    /// the rest), as Linux's madvise_walk_vmas.
    pub fn set_anon_name(&mut self, start: u64, end: u64, name: Option<String>) -> KResult<()> {
        let mut a = start;
        let mut hole = false;
        while a < end {
            let Some(v) = self.find(a) else {
                hole = true;
                a = self
                    .vmas
                    .range(a..)
                    .next()
                    .map_or(end, |(&k, _)| k.min(end));
                continue;
            };
            let vend = v.end.min(end);
            // Files other than shared anonymous memory can't be named.
            if v.file.is_some() && !(v.shared() && v.name.is_empty()) {
                return Err(EBADF);
            }
            if v.anon_name != name {
                // As Linux's madvise_vma_behavior.
                self.split_for(a, vend, |v| v.anon_name = name.clone())
                    .map_err(|_| EAGAIN)?;
                for (_, v) in self.vmas.range_mut(a..vend) {
                    v.anon_name = name.clone();
                }
                self.merge(a, vend);
            }
            a = vend;
        }
        if hole { Err(ENOMEM) } else { Ok(()) }
    }

    /// Fault in [start, end) as Linux's populate: written for private
    /// writable mappings, read otherwise; inaccessible ones skipped.
    pub fn populate(&mut self, start: u64, end: u64) {
        let mut a = start;
        while a < end {
            let Some(v) = self.find(a) else {
                a += PAGE;
                continue;
            };
            let (vend, prot, private) = (v.end.min(end), v.prot, !v.shared());
            // Read-only private anonymous memory gets the zero page.
            if prot & (PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
                let write = private && prot & PROT_WRITE != 0;
                while a < vend {
                    if self.fault(a, write).is_err() {
                        break;
                    }
                    a += PAGE;
                }
            }
            a = vend;
        }
    }

    /// Locked memory in bytes (VmLck).
    pub fn locked_bytes(&self) -> u64 {
        self.vmas
            .values()
            .filter(|v| v.vm & VM_LOCKED != 0)
            .map(|v| v.end - v.start)
            .sum()
    }

    /// Whether `n` more mappings are within vm.max_map_count.
    pub fn room(&self, n: u64) -> KResult<()> {
        match self.vmas.len() as u64 + n <= MAX_MAP_COUNT.load(Ordering::Relaxed) {
            true => Ok(()),
            false => Err(ENOMEM),
        }
    }

    /// Whether [start, end) may be unmapped: what cuts a mapping in two needs
    /// room for one more.
    pub fn unmap_room(&self, start: u64, end: u64) -> KResult<()> {
        self.guard_room(start, end, 1)?;
        match self.find(start) {
            Some(v) if v.start < start && v.end > end => self.room(1),
            _ => Ok(()),
        }
    }

    /// Split the mappings that `change` changes at `start` and `end`, while
    /// there is room for more. A piece that will merge with its neighbour
    /// needs none.
    fn split_for(&mut self, start: u64, end: u64, change: impl Fn(&mut Vma)) -> KResult<()> {
        for at in [start, end] {
            let Some(v) = self.find(at).filter(|v| v.start < at) else {
                continue;
            };
            let mut new = v.clone();
            change(&mut new);
            if new.same_kind(v) {
                continue;
            }
            // What changes, and the neighbour it touches as it will be.
            let merges = if at == start {
                new.offset += at - v.start;
                new.start = at;
                self.vmas.get(&v.end).is_some_and(|n| {
                    let mut n = n.clone();
                    if n.start < end {
                        change(&mut n);
                    }
                    v.end <= end && Self::mergeable(&new, &n, false)
                })
            } else {
                new.end = at;
                let p = self.vmas.range(..v.start).next_back();
                p.is_some_and(|(_, p)| {
                    let mut p = p.clone();
                    if p.start >= start {
                        change(&mut p);
                    }
                    v.start >= start && Self::mergeable(&p, &new, false)
                })
            };
            if !merges {
                self.room(1)?;
            }
            self.split_at(at);
        }
        Ok(())
    }

    /// Split VMAs so that `addr` is a boundary.
    fn split_at(&mut self, addr: u64) {
        let Some((&s, v)) = self.vmas.range(..addr).next_back() else {
            return;
        };
        if v.end <= addr {
            return;
        }
        let mut hi = v.clone();
        let lo = self.vmas.get_mut(&s).unwrap();
        lo.end = addr;
        if hi.file.is_some() {
            hi.offset += addr - hi.start;
        }
        hi.start = addr;
        self.vmas.insert(addr, hi);
    }

    /// Remove mappings in [start, end).
    pub fn unmap(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        self.split_at(start);
        self.split_at(end);
        let keys: Vec<u64> = self.vmas.range(start..end).map(|(&k, _)| k).collect();
        for k in keys {
            self.vmas.remove(&k);
        }
        self.clear_guard(start, end);
        let mut freed = Vec::new();
        paging::for_each_present(self.root, start, end, &mut |va, e| {
            freed.push(*e & paging::ADDR_MASK);
            *e = 0;
            paging::invlpg(va);
        });
        self.release(freed);
    }

    /// Whether the page at `addr` is a guard.
    pub fn guarded(&self, addr: u64) -> bool {
        let before = self.guards.range(..=addr).next_back();
        before.is_some_and(|(_, &e)| addr < e)
    }

    /// The guarded parts of [start, end).
    pub fn guards_in(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        let first = self.guards.range(..=start).next_back();
        let first = first.map_or(start, |(&a, _)| a);
        let all = self.guards.range(first..end.max(first));
        all.map(|(&a, &b)| (a.max(start), b.min(end)))
            .filter(|(a, b)| a < b)
            .collect()
    }

    /// ENOMEM if taking [start, end) out of a guarded range would leave two
    /// and there is no room for `n` more.
    pub fn guard_room(&self, start: u64, end: u64, n: usize) -> KResult<()> {
        let before = self.guards.range(..start).next_back();
        if before.is_some_and(|(_, &e)| e > end) && self.guards.len() + n > MAX_GUARDS {
            return Err(ENOMEM);
        }
        Ok(())
    }

    /// The same for mremap, moving [start, end) over [dst, dst_end).
    pub fn guard_move_room(&self, start: u64, end: u64, dst: u64, dst_end: u64) -> KResult<()> {
        self.guard_room(dst, dst_end, 3)?;
        if self.guards.len() + 3 > MAX_GUARDS && !self.guards_in(start, end).is_empty() {
            return Err(ENOMEM);
        }
        Ok(())
    }

    /// Guard [start, end); if `limit`, ENOMEM before anything changes when
    /// there are too many ranges.
    fn add_guard(&mut self, start: u64, end: u64, limit: bool) -> KResult<()> {
        let (mut s, mut e) = (start, end);
        let before = self.guards.range(..=s).next_back();
        let before = before.map(|(&a, &b)| (a, b)).filter(|&(_, b)| b >= s);
        let joins = before.is_some() || self.guards.range(s..=e).next().is_some();
        if limit && !joins && self.guards.len() >= MAX_GUARDS {
            return Err(ENOMEM);
        }
        if let Some((a, b)) = before {
            (s, e) = (a, e.max(b));
        }
        while let Some((&a, &b)) = self.guards.range(s..=e).next() {
            e = e.max(b);
            self.guards.remove(&a);
        }
        self.guards.insert(s, e);
        Ok(())
    }

    /// Take the guards in [start, end) away.
    pub fn clear_guard(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        if let Some((&a, &b)) = self.guards.range(..start).next_back()
            && b > start
        {
            self.guards.insert(a, start);
            if b > end {
                self.guards.insert(end, b);
            }
        }
        while let Some((&a, &b)) = self.guards.range(start..end).next() {
            self.guards.remove(&a);
            if b > end {
                self.guards.insert(end, b);
            }
        }
    }

    /// Guard the mapped pages of [start, end); what they held goes.
    pub fn install_guard(&mut self, start: u64, end: u64) -> KResult<()> {
        let mut a = start;
        while a < end {
            let Some(v) = self.find(a) else {
                let next = self.vmas.range(a..).next();
                a = next.map_or(end, |(&k, _)| k.min(end));
                continue;
            };
            let (first, vend) = (v.start, v.end.min(end));
            if v.file.is_none() && !v.shared() && v.anon == 0 {
                self.anon_prepare(first);
            }
            self.add_guard(a, vend, true)?;
            if let Some(v) = self.vmas.get_mut(&first) {
                v.vm |= VM_GUARD;
            }
            let mut freed = Vec::new();
            paging::for_each_present(self.root, a, vend, &mut |va, e| {
                freed.push(*e & paging::ADDR_MASK);
                *e = 0;
                paging::invlpg(va);
            });
            self.release(freed);
            a = vend;
        }
        Ok(())
    }

    /// MADV_GUARD_REMOVE.
    pub fn remove_guard(&mut self, start: u64, end: u64) -> KResult<()> {
        self.guard_room(start, end, 1)?;
        self.clear_guard(start, end);
        Ok(())
    }

    /// Guards of a mapping that moves by mremap.
    pub fn move_guards(&mut self, moved: &[(u64, u64)], old: u64, dst: u64, new_len: u64) {
        for &(a, b) in moved {
            let (a, b) = (a - old, (b - old).min(new_len));
            if a < b {
                // mremap made sure of room.
                let _ = self.add_guard(dst + a, dst + b, false);
            }
        }
    }

    /// Frames just unmapped: freed once other CPUs' TLBs are flushed.
    pub fn release(&mut self, frames: Vec<u64>) {
        if !frames.is_empty() {
            self.stale = true;
            self.deferred.extend(frames);
        }
    }

    /// Drop the private pages in [addr, end): anonymous ones read back as
    /// zeros (MADV_DONTNEED).
    pub fn drop_private(&mut self, addr: u64, end: u64) {
        let mut a = addr;
        while a < end {
            let Some(v) = self.find(a) else {
                a = self
                    .vmas
                    .range(a..)
                    .next()
                    .map_or(end, |(&k, _)| k.min(end));
                continue;
            };
            let vend = v.end.min(end);
            if v.file.is_none() || v.flags & MAP_PRIVATE != 0 {
                let mut freed = alloc::vec::Vec::new();
                super::paging::for_each_present(self.root, a, vend, &mut |va, e| {
                    freed.push(*e & super::paging::ADDR_MASK);
                    *e = 0;
                    super::paging::invlpg(va);
                });
                self.release(freed);
            }
            a = vend;
        }
        self.mark_stale();
    }

    /// PTEs were downgraded: flush other CPUs' TLBs on unlock.
    pub fn mark_stale(&mut self) {
        self.stale = true;
    }

    pub fn range_free(&self, start: u64, end: u64) -> bool {
        if let Some(v) = self.vmas.range(..end).next_back().map(|(_, v)| v) {
            if v.end > start {
                return false;
            }
        }
        true
    }

    /// Top of the mmap area.
    pub fn mmap_top(&self) -> u64 {
        match self.layout.mmap_base {
            0 => mmap_base(STACK_SIZE, false, 0),
            b => b,
        }
    }

    /// Find a free gap of `len` bytes, top-down below the mmap base.
    pub fn find_gap(&self, len: u64) -> Option<u64> {
        let top0 = self.mmap_top();
        let mut top = top0;
        for (_, v) in self.vmas.range(..top0).rev() {
            if v.end <= top && top - v.end >= len {
                return Some(top - len);
            }
            top = top.min(v.start);
        }
        if top >= MMAP_BOTTOM + len {
            Some(top - len)
        } else {
            None
        }
    }

    /// First fit in [lo, hi), bottom-up (MAP_32BIT).
    fn find_gap_low(&self, len: u64, lo: u64, hi: u64) -> Option<u64> {
        let mut at = lo;
        for (_, v) in self.vmas.range(..hi) {
            if v.end <= at {
                continue;
            }
            if v.start >= at + len {
                break;
            }
            at = v.end;
        }
        (at + len <= hi).then_some(at)
    }

    pub fn insert(&mut self, v: Vma) {
        self.vmas.insert(v.start, v);
    }

    /// clear_refs: 4 cleans soft-dirty state (every mapping and page;
    /// writable pages are write-protected to notice the next write);
    /// 1-3 clear accessed bits (all, anonymous, file-backed mappings).
    pub fn clear_refs(&mut self, what: u32) {
        let root = self.root;
        for v in self.vmas.values_mut() {
            let anon = v.file.is_none();
            let pick = match what {
                4 => {
                    v.vm &= !VM_SOFTDIRTY;
                    true
                }
                1 => true,
                2 => anon,
                3 => !anon,
                _ => false,
            };
            if !pick {
                continue;
            }
            paging::for_each_present(root, v.start, v.end, &mut |va, e| {
                if what == 4 {
                    if *e & W != 0 {
                        *e = (*e & !W) | SDWP;
                    }
                    *e &= !SD;
                } else {
                    *e &= !paging::A;
                }
                paging::invlpg(va);
            });
        }
        self.stale = true;
    }

    /// A new mapping (mmap, brk): soft-dirty as a whole.
    fn insert_new(&mut self, mut v: Vma) {
        v.vm |= VM_SOFTDIRTY;
        self.insert(v);
    }

    /// Create a mapping. Returns the address.
    pub fn mmap(
        &mut self,
        addr: u64,
        len: u64,
        prot: u32,
        flags: u32,
        file: Option<Arc<dyn Node>>,
        offset: u64,
        name: String,
    ) -> KResult<u64> {
        if len == 0 {
            return Err(EINVAL);
        }
        let len = page_up(len); // may wrap to 0
        if len == 0 || len > STACK_TOP {
            return Err(ENOMEM);
        }
        self.room(0)?;
        // A hint below the lowest address is taken as that.
        let hint = page_down(addr).max(page_up(MMAP_MIN_ADDR.load(Ordering::Relaxed)));
        let fits = |at: u64, top| at.checked_add(len).is_some_and(|e| e <= top);
        let fixed = flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0;
        let start = if fixed {
            if !fits(addr, STACK_TOP) {
                return Err(ENOMEM);
            }
            if addr & (PAGE - 1) != 0 {
                return Err(EINVAL);
            }
            may_map_at(addr)?;
            if flags & MAP_FIXED_NOREPLACE != 0 && !self.range_free(addr, addr + len) {
                return Err(EEXIST);
            }
            if self.sealed(addr, addr + len) {
                return Err(EPERM);
            }
            self.unmap_room(addr, addr + len)?;
            self.unmap(addr, addr + len);
            addr
        } else if flags & MAP_32BIT != 0 {
            // Bottom-up in the low 2 GiB window; a hint must fit below it.
            if page_down(addr) != 0 && fits(hint, LOW_END) && self.range_free(hint, hint + len) {
                hint
            } else {
                self.find_gap_low(len, LOW_BEGIN, LOW_END).ok_or(ENOMEM)?
            }
        } else if page_down(addr) != 0 && fits(hint, STACK_TOP) && self.range_free(hint, hint + len)
        {
            hint
        } else {
            self.find_gap(len).ok_or(ENOMEM)?
        };
        // Shared anonymous memory is backed by an unnamed tmpfs file.
        let (file, offset) = match (file, flags & MAP_SHARED != 0) {
            (None, true) => {
                let n: Arc<dyn Node> = crate::fs::tmpfs::TmpNode::new_anon_file();
                n.truncate(len)?;
                (Some(n), 0)
            }
            (f, _) => (f, offset),
        };
        let mut vm = self.def_vm;
        if flags & MAP_LOCKED != 0 {
            vm |= VM_LOCKED;
        }
        // Linux maps MAP_STACK to VM_NOHUGEPAGE.
        if flags & MAP_STACK != 0 {
            vm |= VM_NOHUGEPAGE;
        }
        if flags & MAP_NOMAYWRITE != 0 {
            vm |= VM_NOMAYWRITE;
        }
        if flags & MAP_NOMAYEXEC != 0 {
            vm |= VM_NOMAYEXEC;
        }
        if accountable(prot, flags) {
            vm |= VM_ACCOUNT;
        }
        if name == "[vdso]" || name == "[vvar]" || name == "[vvar_vclock]" {
            vm = VM_SPECIAL;
        }
        let fmode = (flags & MAP_FREAD != 0) as u8 | ((flags & MAP_FWRITE != 0) as u8) << 1;
        let flags = flags & !(MAP_NOMAYWRITE | MAP_NOMAYEXEC | MAP_FREAD | MAP_FWRITE);
        self.insert_new(Vma {
            fmode,
            start,
            end: start + len,
            prot,
            flags,
            file,
            offset,
            name,
            sealed: false,
            policy: MemPolicy::default(),
            vm,
            anon: 0,
            moved: 0,
            anon_name: None,
            live: None,
        });
        self.merge(start, start + len);
        // MAP_POPULATE, and locked memory (not just on fault), is faulted
        // in: written for private writable mappings, as Linux's populate.
        if flags & MAP_POPULATE != 0 || vm & (VM_LOCKED | VM_LOCKONFAULT) == VM_LOCKED {
            self.populate(start, start + len);
        }
        Ok(start)
    }

    /// Whether a sealed mapping overlaps [start, end).
    pub fn sealed(&self, start: u64, end: u64) -> bool {
        if start >= end {
            return false;
        }
        let first = self.find(start).map_or(start, |v| v.start);
        self.vmas.range(first..end).any(|(_, v)| v.sealed)
    }

    /// mseal(2): seal [start, end), which must be mapped (ENOMEM).
    pub fn seal(&mut self, start: u64, end: u64) -> KResult<()> {
        let mut a = start;
        while a < end {
            a = self.find(a).ok_or(ENOMEM)?.end;
        }
        self.split_for(start, end, |v| v.sealed = true)?;
        for (_, v) in self.vmas.range_mut(start..end) {
            v.sealed = true;
        }
        self.merge(start, end);
        Ok(())
    }

    /// The end of the run of mappings from `start` (at most `end`) that
    /// mprotect may change, and the error that stops it short: ENOMEM at a
    /// hole, EPERM at a sealed mapping (Linux changes mappings in order).
    pub fn mprotect_extent(&self, start: u64, end: u64) -> (u64, KResult<()>) {
        let mut a = start;
        while a < end {
            match self.find(a) {
                None => return (a, Err(ENOMEM)),
                Some(v) if v.sealed => return (a, Err(EPERM)),
                Some(v) => a = v.end,
            }
        }
        (end, Ok(()))
    }

    /// Whether [start, end) is mapped without holes.
    pub fn covered(&self, start: u64, end: u64) -> bool {
        let mut a = start;
        while a < end {
            match self.find(a) {
                Some(v) => a = v.end,
                None => return false,
            }
        }
        true
    }

    /// mbind(2): give [start, end) (fully mapped) the policy `p`.
    pub fn set_policy(&mut self, start: u64, end: u64, p: MemPolicy) -> KResult<()> {
        self.split_for(start, end, |v| v.policy = p)?;
        for (_, v) in self.vmas.range_mut(start..end) {
            v.policy = p;
        }
        self.merge(start, end);
        Ok(())
    }

    /// The VMAs overlapping [start, end) (set_mempolicy_home_node).
    pub fn policies(&self, start: u64, end: u64) -> Vec<MemPolicy> {
        let first = self.find(start).map_or(start, |v| v.start);
        self.vmas.range(first..end).map(|(_, v)| v.policy).collect()
    }

    pub fn mprotect(&mut self, start: u64, end: u64, prot: u32) -> KResult<()> {
        if start >= end {
            return Ok(());
        }
        // Every page in the range must be mapped.
        let mut a = start;
        while a < end {
            let v = self.find(a).ok_or(ENOMEM)?;
            a = v.end;
        }
        self.split_for(start, end, |v| v.set_prot(prot))?;
        for (_, v) in self.vmas.range_mut(start..end) {
            v.set_prot(prot);
        }
        self.merge(start, end);
        let vmas = &self.vmas;
        paging::for_each_present(self.root, start, end, &mut |va, e| {
            let v = vmas.range(..=va).next_back().unwrap().1;
            let old = *e;
            let want_w = prot & PROT_WRITE != 0;
            // Pages clear_refs write-protected stay so (soft-dirty).
            let sdwp = want_w && old & SDWP != 0;
            let (w, cow) = if sdwp {
                (false, false)
            } else if v.shared() {
                (want_w, false)
            } else if want_w && old & W != 0 {
                (true, false)
            } else {
                (false, old & (W | COW) != 0 || want_w)
            };
            let mut ne = (old & paging::ADDR_MASK) | v.pte_flags(w) | (old & SD);
            if cow {
                ne |= COW;
            }
            if sdwp {
                ne |= SDWP;
            }
            if prot == 0 {
                ne &= !U;
            }
            *e = ne;
            paging::invlpg(va);
        });
        self.stale = true;
        Ok(())
    }

    /// Give the page at `addr` a frame of its own holding `data` (the
    /// vDSO image), whatever the mapping's protection.
    /// Map frame `f` (a page the kernel keeps, e.g. the vvar data page)
    /// read-only at `addr`, inside a mapping.
    pub fn map_frame(&mut self, addr: u64, f: u64) -> KResult<()> {
        let v = self.find(addr).ok_or(EFAULT)?.clone();
        frame::incref(f);
        if !paging::map(self.root, page_down(addr), f, v.pte_flags(false)) {
            frame::decref(f);
            return Err(ENOMEM);
        }
        paging::invlpg(page_down(addr));
        Ok(())
    }

    pub fn install_page(&mut self, addr: u64, data: &[u8]) -> KResult<()> {
        let v = self.find(addr).ok_or(EFAULT)?.clone();
        if v.anon == 0 {
            self.anon_prepare(v.start);
        }
        let n = frame::alloc_user().ok_or(ENOMEM)?;
        crate::oom::charged();
        let len = data.len().min(PAGE as usize);
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), crate::phys_to_virt(n), len) };
        if !paging::map(self.root, page_down(addr), n, v.pte_flags(false) | SD) {
            frame::decref(n);
            return Err(ENOMEM);
        }
        paging::invlpg(page_down(addr));
        Ok(())
    }

    /// munmap would split a huge page mapping off a huge page boundary.
    pub fn hugetlb_split_bad(&self, start: u64, end: u64) -> bool {
        let first = self.find(start).map_or(start, |v| v.start);
        self.vmas.range(first..end).any(|(_, v)| {
            let hs: u64 = if v.vm & VM_HUGE_1G != 0 {
                1 << 30
            } else {
                2 << 20
            };
            v.vm & VM_HUGETLB != 0
                && ((start > v.start && start & (hs - 1) != 0)
                    || (end < v.end && end & (hs - 1) != 0))
        })
    }

    pub fn fault(&mut self, addr: u64, write: bool) -> KResult<()> {
        self.fault_as(addr, write, false).map_err(|e| match e {
            NO_PAGE => EFAULT,
            e => e,
        })
    }

    /// The program's own fault: NO_PAGE is SIGBUS, EFAULT SIGSEGV.
    pub fn user_fault(&mut self, addr: u64, write: bool) -> KResult<()> {
        self.fault_as(addr, write, false)
    }

    /// A fault; with `force`, a read one even on PROT_NONE (the page then
    /// stays inaccessible to the process, as mprotect leaves such pages).
    fn fault_as(&mut self, addr: u64, write: bool, force: bool) -> KResult<()> {
        let page = page_down(addr);
        if self.find(addr).is_none() && !self.grow_stack(addr) {
            return Err(EFAULT);
        }
        let v = self.find(addr).ok_or(EFAULT)?.clone();
        if (v.prot == 0 && !force) || (write && v.prot & PROT_WRITE == 0) {
            return Err(EFAULT);
        }
        if self.guarded(page) {
            return Err(EFAULT);
        }
        // No huge page to give, and no page of a regular file past its end.
        if v.vm & VM_HUGETLB != 0 || v.file.as_ref().is_some_and(|f| past_eof(&v, f, page)) {
            return Err(NO_PAGE);
        }
        let root = self.root;
        // A private page of its own: the mapping gets an anonymous identity.
        let private_page = !v.shared()
            && (v.file.is_none()
                || (write && paging::get_pte(root, page).is_none_or(|e| e & COW != 0)));
        if private_page && v.anon == 0 {
            self.anon_prepare(v.start);
        }
        if let Some(e) = paging::get_pte(root, page) {
            if write && e & W == 0 && e & COW == 0 {
                if e & SDWP == 0 {
                    return Err(EFAULT);
                }
                // Write-protected by clear_refs only to notice this write.
                paging::map(
                    root,
                    page,
                    e & paging::ADDR_MASK,
                    (e & !(paging::ADDR_MASK | SDWP)) | W | SD,
                );
            } else if write && e & W == 0 {
                let old = e & paging::ADDR_MASK;
                let fl = (e & !(paging::ADDR_MASK | COW | SDWP)) | W | SD;
                if frame::refcount(old) == 1 {
                    paging::map(root, page, old, fl);
                } else {
                    let n = frame::alloc_user().ok_or(ENOMEM)?;
                    crate::oom::charged();
                    copy_page(n, old);
                    paging::map(root, page, n, fl);
                    // Other CPUs may still read the old copy.
                    paging::invlpg(page);
                    self.release(alloc::vec![old]);
                }
            }
            paging::invlpg(page);
            return Ok(());
        }
        let writable = v.prot & PROT_WRITE != 0;
        // A write fault dirties the new PTE (pte_mkdirty sets soft-dirty).
        let sd = if write { SD } else { 0 };
        match &v.file {
            Some(f) => {
                // get_page may allocate (shmem, shared anonymous memory,
                // the page cache): keep the reserve for the OOM killer.
                if !frame::user_reserve_ok() {
                    return Err(ENOMEM);
                }
                let idx = (v.offset + (page - v.start)) / PAGE;
                let fp = f.get_page(idx).map_err(|e| match e {
                    ENOMEM => e,
                    _ => NO_PAGE,
                })?;
                if v.shared() {
                    // Charged when the page was allocated (shmem); this
                    // only feeds the memory.max check.
                    crate::oom::charged();
                    Self::map_page(root, page, fp, v.pte_flags(writable) | sd)?;
                } else if write {
                    let n = frame::alloc_user().ok_or(ENOMEM)?;
                    crate::oom::charged();
                    copy_page(n, fp.addr());
                    Self::map_page(root, page, frame::Page::new(n), v.pte_flags(true) | sd)?;
                } else {
                    crate::oom::charged();
                    let cow = if writable { COW } else { 0 };
                    Self::map_page(root, page, fp, v.pte_flags(false) | cow)?;
                }
            }
            None if !write => {
                // Reads see the shared zero page until written.
                let z = frame::zero_page().ok_or(ENOMEM)?;
                let cow = if writable { COW } else { 0 };
                if !paging::map(root, page, z, v.pte_flags(false) | cow) {
                    return Err(ENOMEM);
                }
            }
            None => {
                let n = frame::alloc_user().ok_or(ENOMEM)?;
                crate::oom::charged();
                if !paging::map(root, page, n, v.pte_flags(writable) | sd) {
                    frame::decref(n);
                    return Err(ENOMEM);
                }
            }
        }
        if v.prot == 0 {
            if let Some(e) = paging::walk(root, page, false) {
                unsafe { *e &= !U };
            }
        }
        paging::invlpg(page);
        Ok(())
    }

    fn map_page(root: u64, at: u64, p: frame::Page, flags: u64) -> KResult<()> {
        if !paging::map(root, at, p.addr(), flags) {
            return Err(ENOMEM);
        }
        let _ = p.into_raw();
        Ok(())
    }

    /// Make [addr, addr+len) accessible from the kernel (faulting pages in).
    pub fn prefault(&mut self, addr: u64, len: u64, write: bool) -> KResult<()> {
        if len == 0 {
            return Ok(());
        }
        let end = addr.checked_add(len).ok_or(EFAULT)?;
        if end > USER_TOP {
            return Err(EFAULT);
        }
        let mut p = page_down(addr);
        while p < end {
            match paging::get_pte(self.root, p) {
                Some(e) if !write || e & W != 0 => {
                    if e & U == 0 {
                        return Err(EFAULT);
                    }
                }
                _ => self.fault(p, write)?,
            }
            p += PAGE;
        }
        Ok(())
    }

    /// Forced (debugger) access to the page at `addr`, whatever its
    /// protection (ptrace, /proc/<pid>/mem): its frame. For a write, a
    /// private mapping's page is made the process's own first (copy on
    /// write); a shared mapping must be writable.
    pub fn force_page(&mut self, addr: u64, write: bool) -> KResult<u64> {
        let v = self.find(addr).ok_or(EFAULT)?.clone();
        if write && v.shared() && v.prot & PROT_WRITE == 0 {
            return Err(EFAULT);
        }
        let page = page_down(addr);
        if write && v.prot & PROT_WRITE != 0 {
            // An ordinary write fault does it (CoW included).
            self.prefault_as(page, write, true).map_err(|_| EFAULT)?;
        } else if paging::get_pte(self.root, page).is_none() {
            self.fault_as(page, false, true).map_err(|_| EFAULT)?;
        }
        let e = paging::get_pte(self.root, page).ok_or(EFAULT)?;
        let old = e & paging::ADDR_MASK;
        if write && !v.shared() && frame::refcount(old) > 1 {
            // Still shared (file page, fork): copy, keeping the protection.
            let n = frame::alloc().ok_or(ENOMEM)?;
            copy_page(n, old);
            paging::map(self.root, page, n, e & !(paging::ADDR_MASK | COW));
            paging::invlpg(page);
            self.release(alloc::vec![old]);
            return Ok(n);
        }
        Ok(old)
    }

    /// prefault of one page; `force` also on PROT_NONE.
    fn prefault_as(&mut self, page: u64, write: bool, force: bool) -> KResult<()> {
        match paging::get_pte(self.root, page) {
            Some(e) if !write || e & W != 0 => Ok(()),
            _ => self.fault_as(page, write, force),
        }
    }

    pub fn set_brk(&mut self, new: u64, prot: u32) -> u64 {
        // Below the heap's start or past the top of user space (where
        // page_up would wrap to 0 and free the heap): fail, returning the
        // current break, as Linux.
        if new < self.brk_start || new > crate::mm::paging::USER_TOP - PAGE {
            return self.brk;
        }
        let old_end = page_up(self.brk);
        let new_end = page_up(new);
        if new_end < old_end && self.sealed(new_end, old_end) {
            return self.brk;
        }
        if new_end > old_end {
            if !self.range_free(old_end, new_end)
                || self.room(0).is_err()
                || may_map_at(old_end).is_err()
            {
                return self.brk;
            }
            // Merges with the heap there is, if it can.
            let vm = self.def_vm | VM_ACCOUNT;
            self.insert_new(Vma {
                fmode: 0,
                start: old_end,
                end: new_end,
                prot,
                flags: MAP_PRIVATE | MAP_ANONYMOUS,
                file: None,
                offset: 0,
                name: "[heap]".into(),
                sealed: false,
                policy: MemPolicy::default(),
                vm,
                anon: 0,
                moved: 0,
                anon_name: None,
                live: None,
            });
            self.merge(old_end, new_end);
        } else if new_end < old_end {
            self.unmap(new_end, old_end);
        }
        self.brk = new;
        new
    }
}

fn copy_page(dst: u64, src: u64) {
    unsafe { core::ptr::copy_nonoverlapping(phys_to_virt(src), phys_to_virt(dst), PAGE_SIZE) };
}

/// Linux's filemap_fault and shmem_fault: a page of a regular file wholly
/// past its end (SIGBUS for the process). Only a true S_IFREG file:
/// anonymous-inode rings (perf, io_uring, BPF maps) have no size.
fn past_eof(v: &Vma, f: &Arc<dyn Node>, page: u64) -> bool {
    let st = f.stat();
    st.mode & 0o170000 == 0o100000 && v.offset + (page - v.start) >= page_up(st.size)
}
