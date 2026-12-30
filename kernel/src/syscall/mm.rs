//! Memory-management syscalls.
use crate::errno::*;
use crate::fs::Kind;
use crate::fs::attr;
use crate::mm::vm::*;
use crate::task::current;
use alloc::string::String;

const MAP_NORESERVE: u32 = 0x4000;
const MAP_HUGETLB: u32 = 0x40000;

/// Linux's hstate_sizelog and hugetlb_file_setup for MAP_HUGETLB and
/// SHM_HUGETLB: a size log of 0 (the default 2 MiB), 21 or 30; with no
/// huge pages reserved (vm.nr_hugepages 0), only an unreserved mapping
/// is made (ENOMEM otherwise). Returns the huge page size.
pub fn hugetlb_setup(sizelog: u32, noreserve: bool) -> KResult<u64> {
    let size = match sizelog & 0x3f {
        0 | 21 => HUGE_2M,
        30 => 1 << 30,
        _ => return Err(EINVAL),
    };
    if !noreserve {
        return Err(ENOMEM);
    }
    Ok(size)
}

const HUGE_2M: u64 = 2 << 20;

/// Where a mapping of `len` bytes (a multiple of `align`) goes: `addr` when
/// fixed (which must then be aligned), else a free range aligned to `align`.
pub fn huge_place(
    m: &crate::mm::vm::MmInner,
    addr: u64,
    len: u64,
    fixed: bool,
    align: u64,
) -> KResult<u64> {
    if fixed {
        return if addr & (align - 1) != 0 {
            Err(EINVAL)
        } else {
            Ok(addr)
        };
    }
    let gap = m
        .find_gap(len.checked_add(align).ok_or(ENOMEM)?)
        .ok_or(ENOMEM)?;
    Ok((gap + align - 1) & !(align - 1))
}

/// Mark [start, start+len) as unbacked huge pages: every touch is SIGBUS
/// (no huge pages are free), and it is cut only at huge page boundaries.
pub fn mark_hugetlb(m: &mut crate::mm::vm::MmInner, start: u64, len: u64, size: u64) {
    use crate::mm::vm::{VM_HUGE_1G, VM_HUGETLB};
    let set = VM_HUGETLB | if size > HUGE_2M { VM_HUGE_1G } else { 0 };
    // Whole: nothing is split.
    let _ = m.set_vm(start, start + len, set, 0);
}

/// `prot`, with PROT_EXEC if it has PROT_READ and the process has
/// READ_IMPLIES_EXEC.
pub fn implied(prot: u32) -> u32 {
    let p = &current().process.personality;
    let set = p.load(core::sync::atomic::Ordering::Relaxed) & crate::exec::READ_IMPLIES_EXEC != 0;
    prot | if set && prot & PROT_READ != 0 {
        PROT_EXEC
    } else {
        0
    }
}

pub fn sys_mmap(addr: u64, len: u64, mut prot: u32, flags: u32, fd: i32, off: u64) -> KResult<u64> {
    // The top bits are MAP_HUGE_* sizes from the caller; inside they mark
    // the descriptor's access, so they are cleared here.
    let sizelog = flags >> 26;
    let mut flags =
        flags & !(MAP_NOMAYWRITE | crate::mm::vm::MAP_NOMAYEXEC | MAP_FREAD | MAP_FWRITE);
    // Linux's order: the offset (x86 sys_mmap), the fd of a file mapping
    // (ksys_mmap_pgoff, EBADF), then the length and type (do_mmap).
    if off & (PAGE - 1) != 0 {
        return Err(EINVAL);
    }
    let backing = if flags & MAP_ANONYMOUS != 0 {
        None
    } else {
        Some(super::fs::file(fd)?)
    };
    let noexec = backing
        .as_ref()
        .is_some_and(|f| crate::fs::perm::noexec(&*f.node, f.mnt().get()));
    if !noexec {
        prot = implied(prot);
    }
    // ksys_mmap_pgoff: the huge page size must be one the machine has
    // (EINVAL); none are reserved, so only MAP_NORESERVE goes on.
    let huge = if flags & MAP_ANONYMOUS != 0 && flags & MAP_HUGETLB != 0 {
        // A length of 0, or one that wraps when rounded up, before that.
        if let Ok(hs) = hugetlb_setup(sizelog, true)
            && len.wrapping_add(hs - 1) & !(hs - 1) == 0
        {
            return Err(EINVAL);
        }
        Some(hugetlb_setup(sizelog, flags & MAP_NORESERVE != 0)?)
    } else {
        None
    };
    if len == 0 {
        return Err(EINVAL);
    }
    if huge.is_none() && !(1..=STACK_TOP).contains(&page_up_wrap(len)) {
        return Err(ENOMEM);
    }
    let ty = flags & 0xf;
    if ty != MAP_SHARED && ty != MAP_PRIVATE && ty != 3 {
        return Err(EINVAL);
    }
    // PR_SET_MDWE: no writable and executable mapping.
    if super::prctl::mdwe_denies(prot, prot) {
        return Err(EACCES);
    }
    let mut live = None;
    let (file, name) = if let Some(f) = backing {
        let k = f.node.kind();
        let ring = k == Kind::Socket && f.node.as_any().is::<crate::net::packet::PacketSocket>();
        if k != Kind::File && k != Kind::CharDev && !ring {
            return Err(ENODEV);
        }
        if !f.readable() || (ty == MAP_SHARED && prot & PROT_WRITE != 0 && !f.writable()) {
            return Err(EACCES);
        }
        if k == Kind::CharDev {
            // /dev/zero: anonymous memory.
            (None, String::new())
        } else {
            if f.node.as_any().downcast_ref::<SecretMemNode>().is_some() && ty != MAP_SHARED {
                return Err(EINVAL);
            }
            if let Some(m) = f.node.as_any().downcast_ref::<crate::bpf::map::MapNode>() {
                m.mmap_prep(ty == MAP_SHARED, prot & PROT_WRITE != 0)?;
            }
            if ty == MAP_SHARED && f.writable() && crate::fs::attr::append_only(&*f.node) {
                return Err(EACCES);
            }
            if k == Kind::File && noexec {
                if prot & PROT_EXEC != 0 {
                    return Err(EPERM);
                }
                flags |= crate::mm::vm::MAP_NOMAYEXEC;
            }
            // file_mmap_ok
            if k == Kind::File && off > (i64::MAX as u64 - len) & !(PAGE - 1) {
                return Err(EOVERFLOW);
            }
            f.node.mmap_check(off, len)?;
            let node = f
                .node
                .mmap_node(off, len, prot, ty == MAP_SHARED)?
                .unwrap_or_else(|| f.node.clone());
            // memfd write seals: no writable shared mapping (EPERM), and
            // read-only ones can never become writable.
            let write_sealed = f.node.seals().is_some_and(|s| {
                s.load(core::sync::atomic::Ordering::Relaxed)
                    & (crate::fs::F_SEAL_WRITE | crate::fs::F_SEAL_FUTURE_WRITE)
                    != 0
            });
            if ty == MAP_SHARED && write_sealed && prot & PROT_WRITE != 0 {
                return Err(EPERM);
            }
            if ty == MAP_SHARED && f.writable() && !write_sealed {
                f.node.map_shared_writable();
            }
            if ty == MAP_SHARED && (!f.writable() || write_sealed) {
                flags |= MAP_NOMAYWRITE;
            }
            if f.readable() {
                flags |= crate::mm::vm::MAP_FREAD;
            }
            if f.writable() {
                flags |= crate::mm::vm::MAP_FWRITE;
            }
            live = f.live.clone();
            if k == Kind::File {
                f.accessed();
            }
            (Some(node), f.path.clone())
        }
    } else {
        (None, String::new())
    };
    let flags = if file.is_none() {
        flags | MAP_ANONYMOUS
    } else {
        flags
    };
    let vm = file.as_ref().map_or(0, |f| f.mmap_vm_flags());
    let mm = current().mm();
    let res = {
        let mut m = mm.inner.lock();
        if let Some(hs) = huge {
            // A hugetlbfs file of its own: the length rounds up to whole
            // huge pages, placed at a huge page boundary.
            let len = len.checked_add(hs - 1).ok_or(EINVAL)? & !(hs - 1);
            let fixed = flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0;
            let at = huge_place(&m, addr, len, fixed, hs)?;
            // The size bits (MAP_HUGE_SHIFT) are not mapping flags.
            let fl = flags & !(0x3f << 26);
            let fl = if fixed { fl } else { fl | MAP_FIXED };
            let res = m.mmap(
                at,
                len,
                prot,
                fl,
                None,
                0,
                "/anon_hugepage (deleted)".into(),
            )?;
            mark_hugetlb(&mut m, res, len, hs);
            return Ok(res);
        }
        let res = m.mmap(addr, len, prot, flags, file, off, name)?;
        if let Some(l) = live {
            m.set_live(res, res.saturating_add(page_up(len)), &l);
        }
        if vm != 0
            && let Some(v) = m.vmas.get_mut(&res)
        {
            v.vm |= vm;
        }
        res
    };
    if flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) == MAP_FIXED {
        crate::userfaultfd::notify_unmap(&mm, res, res.saturating_add(page_up(len)));
    }
    Ok(res)
}

pub fn sys_munmap(addr: u64, len: u64) -> KResult<u64> {
    if addr & (PAGE - 1) != 0 || len == 0 {
        return Err(EINVAL);
    }
    let mm = current().mm();
    let end = addr.saturating_add(page_up_wrap(len));
    if len > STACK_TOP || !(addr + 1..=STACK_TOP).contains(&end) {
        return Err(EINVAL);
    }
    {
        let mut m = mm.inner.lock();
        if m.sealed(addr, end) {
            return Err(EPERM);
        }
        // A huge page mapping splits only at a huge page boundary.
        if m.hugetlb_split_bad(addr, end) {
            return Err(EINVAL);
        }
        m.unmap_room(addr, end)?;
        m.unmap(addr, end);
    }
    crate::userfaultfd::notify_unmap(&mm, addr, end);
    Ok(0)
}

pub fn sys_mprotect(addr: u64, len: u64, prot: u32) -> KResult<u64> {
    sys_pkey_mprotect(addr, len, prot, -1)
}

const PROT_SEM: u32 = 8;
const PROT_GROWSDOWN: u32 = 0x0100_0000;
const PROT_GROWSUP: u32 = 0x0200_0000;

/// mprotect(2) with a protection key (Linux do_mprotect_pkey). There are
/// no keys (no PKU): only -1 is accepted.
pub fn sys_pkey_mprotect(addr: u64, len: u64, prot: u32, pkey: i32) -> KResult<u64> {
    let grows = prot & (PROT_GROWSDOWN | PROT_GROWSUP);
    let prot = prot & !grows;
    if grows == PROT_GROWSDOWN | PROT_GROWSUP || addr & (PAGE - 1) != 0 {
        return Err(EINVAL);
    }
    if len == 0 {
        return Ok(0);
    }
    let end = len
        .checked_add(PAGE - 1)
        .map(|l| l & !(PAGE - 1))
        .and_then(|l| addr.checked_add(l))
        .filter(|&e| e > addr)
        .ok_or(ENOMEM)?;
    if prot & !(PROT_READ | PROT_WRITE | PROT_EXEC | PROT_SEM) != 0 || pkey != -1 {
        return Err(EINVAL);
    }
    let mm = current().mm();
    let mut m = mm.inner.lock();
    let mut start = addr;
    if grows != 0 {
        let v = m.find(addr).ok_or(ENOMEM)?;
        if grows == PROT_GROWSUP || v.flags & MAP_GROWSDOWN == 0 {
            return Err(EINVAL);
        }
        start = v.start;
    }
    let (mut stop, mut res) = m.mprotect_extent(start, end);
    // PR_SET_MDWE: stop at the first mapping that would gain execute (or
    // become writable and executable); those before it change.
    let mut a = start;
    // Where READ_IMPLIES_EXEC adds PROT_EXEC.
    let mut runs = alloc::vec::Vec::new();
    while a < stop {
        let Some(v) = m.find(a) else { break };
        let mut prot = prot;
        if v.vm & VM_NOMAYEXEC == 0 && implied(prot) != prot {
            prot = implied(prot);
            runs.push((a, v.end.min(stop)));
        }
        if super::prctl::mdwe_denies(v.prot, prot & 7)
            || v.vm & VM_NOMAYWRITE != 0 && prot & PROT_WRITE != 0
            || v.vm & VM_NOMAYEXEC != 0 && prot & PROT_EXEC != 0
        {
            (stop, res) = (a, Err(EACCES));
            break;
        }
        a = v.end;
    }
    if stop > start {
        m.mprotect(start, stop, prot & 7)?;
    }
    for (a, b) in runs {
        let b = b.min(stop);
        if a < b {
            m.mprotect(a, b, implied(prot) & 7)?;
        }
    }
    res.map(|_| 0)
}

/// pkey_alloc(2) without PKU: no keys to give.
pub fn sys_pkey_alloc(flags: u64, rights: u64) -> KResult<u64> {
    if flags != 0 || rights & !3 != 0 {
        return Err(EINVAL);
    }
    Err(ENOSPC)
}

pub fn sys_pkey_free(_pkey: i32) -> KResult<u64> {
    Err(EINVAL)
}

/// mseal(2): seal the mappings in [addr, addr + len).
pub fn sys_mseal(addr: u64, len: u64, flags: u64) -> KResult<u64> {
    if flags != 0 || addr & (PAGE - 1) != 0 {
        return Err(EINVAL);
    }
    let end = len
        .checked_add(PAGE - 1)
        .map(|l| l & !(PAGE - 1))
        .and_then(|l| addr.checked_add(l))
        .ok_or(EINVAL)?;
    if end == addr {
        return Ok(0);
    }
    let mm = current().mm();
    mm.inner.lock().seal(addr, end)?;
    Ok(0)
}

/// msync(2): Linux's checks and results. MS_SYNC writes back each shared
/// file mapping in the range; a gap in the range gives ENOMEM (at once for
/// a bare MS_ASYNC), and MS_INVALIDATE on a locked mapping EBUSY.
pub fn sys_msync(start: u64, len: u64, flags: i32) -> KResult<u64> {
    const MS_ASYNC: i32 = 1;
    const MS_INVALIDATE: i32 = 2;
    const MS_SYNC: i32 = 4;
    if flags & !(MS_ASYNC | MS_INVALIDATE | MS_SYNC) != 0
        || start & (PAGE - 1) != 0
        || flags & MS_ASYNC != 0 && flags & MS_SYNC != 0
    {
        return Err(EINVAL);
    }
    // Linux rounds the length up with wrapping (SIZE_MAX becomes 0).
    let len = len.wrapping_add(PAGE - 1) & !(PAGE - 1);
    let end = start.checked_add(len).ok_or(ENOMEM)?;
    if end == start {
        return Ok(0);
    }
    let mut files = alloc::vec::Vec::new();
    let mut gap = false;
    {
        let mm = current().mm();
        let m = mm.inner.lock();
        let mut at = start;
        loop {
            let Some((_, v)) = m.vmas.range(..end).find(|(_, v)| v.end > at) else {
                return Err(ENOMEM);
            };
            if at < v.start {
                if flags == MS_ASYNC || v.start >= end {
                    return Err(ENOMEM);
                }
                gap = true;
            }
            if flags & MS_INVALIDATE != 0 && v.vm & crate::mm::vm::VM_LOCKED != 0 {
                return Err(EBUSY);
            }
            if flags & MS_SYNC != 0 && v.flags & crate::mm::vm::MAP_SHARED != 0 {
                if let Some(f) = &v.file {
                    files.push(f.clone());
                }
            }
            at = v.end;
            if at >= end {
                break;
            }
        }
    }
    for f in files {
        f.fsync()?;
    }
    if gap { Err(ENOMEM) } else { Ok(0) }
}

pub fn sys_brk(addr: u64) -> KResult<u64> {
    let mm = current().mm();
    let mut m = mm.inner.lock();
    if addr == 0 {
        return Ok(m.brk);
    }
    Ok(m.set_brk(addr, implied(PROT_READ | PROT_WRITE)))
}

/// PAGE_ALIGN as Linux computes it: wraps past the top of the range.
fn page_up_wrap(len: u64) -> u64 {
    len.wrapping_add(PAGE - 1) & !(PAGE - 1)
}

pub fn sys_mremap(old: u64, old_len: u64, new_len: u64, flags: u32, new_addr: u64) -> KResult<u64> {
    const MREMAP_MAYMOVE: u32 = 1;
    const MREMAP_FIXED: u32 = 2;
    const MREMAP_DONTUNMAP: u32 = 4;
    const TASK_SIZE: u64 = STACK_TOP;
    // Linux's do_mremap: both lengths are page-aligned (a huge one wraps
    // to 0), then check_mremap_params.
    let (old_len, new_len) = (page_up_wrap(old_len), page_up_wrap(new_len));
    if flags & !(MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP) != 0
        || old & (PAGE - 1) != 0
        || new_len == 0
        || new_len > TASK_SIZE
    {
        return Err(EINVAL);
    }
    // The rest apply wherever a new address is implied: MREMAP_FIXED or
    // MREMAP_DONTUNMAP.
    if flags & (MREMAP_FIXED | MREMAP_DONTUNMAP) != 0 {
        let overlaps = new_addr < old.wrapping_add(old_len) && old < new_addr.wrapping_add(new_len);
        if new_addr > TASK_SIZE - new_len
            || new_addr & (PAGE - 1) != 0
            || flags & MREMAP_MAYMOVE == 0
            || flags & MREMAP_DONTUNMAP != 0 && old_len != new_len
            || overlaps
        {
            return Err(EINVAL);
        }
    }
    let mm = current().mm();
    let mut m = mm.inner.lock();
    // Room for all that moving one may split, before anything is done.
    let needs = if flags & MREMAP_DONTUNMAP != 0 { 5 } else { 4 };
    if flags & (MREMAP_FIXED | MREMAP_DONTUNMAP) != 0 {
        m.room(needs)?;
    }
    // With a place given and the size kept, each mapping there is moved.
    let each = flags & MREMAP_FIXED != 0 && old_len == new_len;
    if !each && m.sealed(old, old.saturating_add(old_len))
        || flags & MREMAP_FIXED != 0 && m.sealed(new_addr, new_addr.saturating_add(new_len))
    {
        return Err(EPERM);
    }
    let v = m.find(old).ok_or(EFAULT)?.clone();
    if new_len > old_len && v.vm & crate::mm::vm::VM_DONTEXPAND != 0 {
        return Err(EFAULT);
    }
    // MREMAP_DONTUNMAP always moves, and leaves the old mapping in place
    // with its pages gone (not for special or never-expanded mappings).
    let dontunmap = flags & MREMAP_DONTUNMAP != 0;
    if dontunmap && v.vm & (crate::mm::vm::VM_DONTEXPAND | crate::mm::vm::VM_SPECIAL) != 0 {
        return Err(EINVAL);
    }
    // Its tail is unmapped first; nothing is there past the end of memory.
    if old_len == 0 && !v.shared() || old.checked_add(old_len).is_none_or(|e| e > TASK_SIZE) {
        return Err(EINVAL);
    }
    if new_len <= old_len && flags & (MREMAP_FIXED | MREMAP_DONTUNMAP) == 0 {
        m.unmap_room(old + new_len, old + old_len)?;
        m.unmap(old + new_len, old + old_len);
        return Ok(old);
    }
    // Only a tail that is cut off may be of other mappings.
    if !each && old_len.min(new_len) > v.end - old {
        return Err(EFAULT);
    }
    // Grow in place if the following range is free and within the same VMA.
    if flags & (MREMAP_FIXED | MREMAP_DONTUNMAP) == 0 && v.end == old + old_len {
        let next_free = m
            .vmas
            .range(v.end..)
            .next()
            .is_none_or(|(&s, _)| s >= old + new_len);
        if next_free && old + new_len <= TASK_SIZE {
            m.vmas.get_mut(&v.start).unwrap().end = old + new_len;
            m.merge(old, old + new_len);
            return Ok(old);
        }
    }
    if flags & MREMAP_MAYMOVE == 0 {
        return Err(ENOMEM);
    }
    let over = if flags & MREMAP_FIXED != 0 {
        new_len
    } else {
        0
    };
    m.guard_move_room(old, old + old_len, new_addr, new_addr + over)?;
    let dst = if flags & MREMAP_FIXED != 0 {
        crate::mm::vm::may_map_at(new_addr)?;
        m.unmap(new_addr, new_addr + new_len);
        new_addr
    } else {
        m.room(2)?;
        // MREMAP_DONTUNMAP: the new address is a hint (checked above).
        let hint = if dontunmap { new_addr } else { 0 };
        if hint != 0 && m.range_free(hint, hint + new_len) {
            crate::mm::vm::may_map_at(hint)?;
            hint
        } else {
            m.find_gap(new_len).ok_or(ENOMEM)?
        }
    };
    if !each {
        move_mapping(&mut m, old, old_len, dst, new_len, dontunmap);
        return Ok(dst);
    }
    let mut at = old;
    while at < old + old_len {
        let next = m.vmas.range(at..old + old_len).next().map(|(&k, _)| k);
        let Some(v) = m.find(at).or_else(|| next.and_then(|k| m.find(k))) else {
            break;
        };
        // One that is sealed stops it there.
        if v.sealed {
            return Err(EPERM);
        }
        let (start, end) = (v.start.max(at), v.end.min(old + old_len));
        let len = end - start;
        // Checked above for the first.
        if at != old {
            m.room(needs)?;
        }
        move_mapping(&mut m, start, len, dst + (start - old), len, dontunmap);
        at = end;
    }
    Ok(dst)
}

/// Move [old, old + old_len), of one mapping, to `dst`, where nothing is; it
/// becomes `new_len` long. With `keep` the old mapping stays, without its pages.
fn move_mapping(m: &mut MmInner, old: u64, old_len: u64, dst: u64, new_len: u64, keep: bool) {
    let Some(v) = m.find(old).cloned() else {
        return;
    };
    let mut nv = v.clone();
    nv.offset = v.offset + (old - v.start);
    nv.start = dst;
    nv.end = dst + new_len;
    if v.file.is_none() && v.anon != 0 {
        nv.moved = v.moved.wrapping_add(old).wrapping_sub(dst);
    }
    let root = m.root;
    let guards = m.guards_in(old, old + old_len);
    m.clear_guard(old, old + old_len);
    let mut moves = alloc::vec::Vec::new();
    crate::mm::paging::for_each_present(root, old, old + old_len, &mut |va, e| {
        moves.push((va - old, *e));
        *e = 0;
        crate::mm::paging::invlpg(va);
    });
    if keep {
        // Its pages are no longer there to be locked.
        let locked = VM_LOCKED | VM_LOCKONFAULT;
        // There was room for it.
        let _ = m.set_vm(old, old + old_len, 0, locked);
    } else {
        m.unmap(old, old + old_len);
    }
    m.insert(nv);
    m.move_guards(&guards, old, dst, new_len);
    for (off, e) in moves {
        if off < new_len {
            // Moved PTEs are soft-dirty (move_soft_dirty_pte).
            crate::mm::paging::map(
                root,
                dst + off,
                e & crate::mm::paging::ADDR_MASK,
                (e & !crate::mm::paging::ADDR_MASK) | SD,
            );
        } else {
            m.release(alloc::vec![e & crate::mm::paging::ADDR_MASK]);
        }
    }
    m.merge(dst, dst + new_len);
    m.mark_stale();
}

pub fn sys_madvise(addr: u64, len: u64, advice: u32) -> KResult<u64> {
    // Unknown advice is EINVAL before anything else (madvise_behavior_valid).
    if !madvise_valid(advice) {
        return Err(EINVAL);
    }
    let mm = current().mm();
    madvise_mm(&mm, addr, len, advice, false)?;
    Ok(0)
}

/// The VM_ flags (set, clear) of advice that marks mappings.
fn advice_flags(advice: u32) -> Option<(u32, u32)> {
    Some(match advice {
        0 => (0, VM_SEQ_READ | VM_RAND_READ), // NORMAL
        1 => (VM_RAND_READ, VM_SEQ_READ),     // RANDOM
        2 => (VM_SEQ_READ, VM_RAND_READ),     // SEQUENTIAL
        10 => (VM_DONTCOPY, 0),               // DONTFORK
        11 => (0, VM_DONTCOPY),               // DOFORK
        12 => (VM_MERGEABLE, 0),              // MERGEABLE
        13 => (0, VM_MERGEABLE),              // UNMERGEABLE
        14 => (VM_HUGEPAGE, VM_NOHUGEPAGE),   // HUGEPAGE
        15 => (VM_NOHUGEPAGE, VM_HUGEPAGE),   // NOHUGEPAGE
        16 => (VM_DONTDUMP, 0),               // DONTDUMP
        17 => (0, VM_DONTDUMP),               // DODUMP
        18 => (VM_WIPEONFORK, 0),             // WIPEONFORK
        19 => (0, VM_WIPEONFORK),             // KEEPONFORK
        _ => return None,
    })
}

fn madvise_valid(advice: u32) -> bool {
    matches!(advice, 0..=4 | 8..=25 | 100..=103)
}

fn madvise_mm(
    mm: &alloc::sync::Arc<Mm>,
    addr: u64,
    len: u64,
    advice: u32,
    check_mapped: bool,
) -> KResult<()> {
    const MADV_DONTNEED: u32 = 4;
    const MADV_FREE: u32 = 8;
    const MADV_REMOVE: u32 = 9;
    const MADV_POPULATE_READ: u32 = 22;
    const MADV_POPULATE_WRITE: u32 = 23;
    const MADV_HWPOISON: u32 = 100;
    const MADV_SOFT_OFFLINE: u32 = 101;
    const MADV_COLD: u32 = 20;
    const MADV_PAGEOUT: u32 = 21;
    const MADV_COLLAPSE: u32 = 25;
    const MADV_DONTNEED_LOCKED: u32 = 24;
    const MADV_GUARD_INSTALL: u32 = 102;
    const MADV_GUARD_REMOVE: u32 = 103;
    if check_mapped && !madvise_valid(advice) {
        return Err(EINVAL);
    }
    if addr & (PAGE - 1) != 0 {
        return Err(EINVAL);
    }
    let end = len
        .checked_add(PAGE - 1)
        .map(|l| l & !(PAGE - 1))
        .and_then(|l| addr.checked_add(l))
        .ok_or(EINVAL)?;
    if end == addr {
        return Ok(());
    }
    if (advice == MADV_HWPOISON || advice == MADV_SOFT_OFFLINE)
        && !crate::task::cred::capable(crate::ns::CAP_SYS_ADMIN)
    {
        return Err(EPERM);
    }
    let mut m = mm.inner.lock();
    // Advice that discards data may not touch sealed read-only private
    // anonymous memory.
    if [4, 8, 9, 10, 18, 24, 102].contains(&advice) {
        let first = m.find(addr).map_or(addr, |v| v.start);
        let ro_anon = |v: &Vma| v.file.is_none() && !v.shared() && v.prot & PROT_WRITE == 0;
        if m.vmas
            .range(first..end)
            .any(|(_, v)| v.sealed && ro_anon(v))
        {
            return Err(EPERM);
        }
    }
    if check_mapped && !m.covered(addr, end) {
        return Err(ENOMEM);
    }
    if advice == MADV_COLLAPSE {
        // Linux's madvise_collapse, per mapping: only a private anonymous
        // mapping that can hold an aligned huge page qualifies; each huge
        // page in the range must already have a page present (there are no
        // huge pages here, so the collapse itself does nothing), and a
        // range that rounds to a negative count of them is EINVAL.
        const HP: u64 = 2 << 20;
        let mut a = addr;
        let mut hole = false;
        while a < end {
            let Some(v) = m.find(a) else {
                hole = true;
                a = m.vmas.range(a..).next().map_or(end, |(&k, _)| k.min(end));
                continue;
            };
            let vend = v.end.min(end);
            let first = (v.start + HP - 1) & !(HP - 1);
            if v.file.is_some() || v.shared() || first.saturating_add(HP) > v.end {
                return Err(EINVAL);
            }
            let (hs, he) = ((a + HP - 1) & !(HP - 1), vend & !(HP - 1));
            if hs > he {
                return Err(EINVAL);
            }
            let mut b = hs;
            while b < he {
                let mut any = false;
                crate::mm::paging::for_each_present(m.root, b, b + HP, &mut |_, _| any = true);
                if !any {
                    return Err(EINVAL);
                }
                b += HP;
            }
            a = vend;
        }
        return if hole { Err(ENOMEM) } else { Ok(()) };
    }
    if let Some((set, clear)) = advice_flags(advice) {
        // Per mapping, in order: a refused one stops there; holes are
        // ENOMEM after the mapped parts are done.
        let mut a = addr;
        let mut hole = false;
        while a < end {
            let Some(v) = m.find(a) else {
                hole = true;
                a = m.vmas.range(a..).next().map_or(end, |(&k, _)| k.min(end));
                continue;
            };
            let vend = v.end.min(end);
            let anon_private = v.file.is_none() && !v.shared();
            let (mut set, clear) = (set, clear);
            match advice {
                18 if !anon_private => return Err(EINVAL), // WIPEONFORK
                17 if v.vm & VM_SPECIAL != 0 => return Err(EINVAL), // DODUMP
                12 if v.shared() || v.vm & VM_SPECIAL != 0 => set = 0, // MERGEABLE: ignored
                _ => {}
            }
            m.set_vm(a, vend, set, clear).map_err(|_| EAGAIN)?;
            a = vend;
        }
        return if hole { Err(ENOMEM) } else { Ok(()) };
    }
    if advice == MADV_REMOVE {
        // Each mapping's part of its file is punched out, in order, up to
        // the first refused.
        let mut parts = alloc::vec::Vec::new();
        let mut end_with = Ok(());
        let mut a = addr;
        while a < end {
            let Some(v) = m.find(a) else {
                end_with = Err(ENOMEM);
                a = m.vmas.range(a..).next().map_or(end, |(&k, _)| k.min(end));
                continue;
            };
            let vend = v.end.min(end);
            match &v.file {
                Some(_) if v.vm & VM_LOCKED != 0 => end_with = Err(EINVAL),
                Some(_) if !v.shared() || v.vm & VM_NOMAYWRITE != 0 => end_with = Err(EACCES),
                Some(f) => {
                    parts.push((f.clone(), v.offset + (a - v.start), vend - a));
                    a = vend;
                    continue;
                }
                None => end_with = Err(EINVAL),
            }
            break;
        }
        // It unmaps the pages everywhere, here too.
        drop(m);
        const PUNCH: u32 = 2;
        const KEEP: u32 = 1;
        for (f, off, len) in parts {
            attr::deny_change(&*f)?;
            f.fallocate(PUNCH | KEEP, off, len)?;
        }
        return end_with;
    }
    let drops = matches!(advice, MADV_DONTNEED | MADV_DONTNEED_LOCKED | MADV_FREE);
    // Mappings it isn't for.
    let never = match advice {
        MADV_DONTNEED => VM_LOCKED,
        MADV_FREE | MADV_COLD | MADV_PAGEOUT | MADV_GUARD_INSTALL => {
            VM_LOCKED | VM_SPECIAL | VM_HUGETLB
        }
        MADV_GUARD_REMOVE => VM_SPECIAL | VM_HUGETLB,
        _ => 0,
    };
    if never != 0 {
        // Refused at the first mapping it can't be for; those before it
        // are done.
        let first = m.find(addr).map_or(addr, |v| v.start);
        let bad =
            m.vmas.range(first..end).map(|(_, v)| v).find(|v| {
                v.vm & never != 0 || advice == MADV_FREE && (v.file.is_some() || v.shared())
            });
        if let Some(at) = bad.map(|v| v.start) {
            if drops && at > addr {
                m.drop_private(addr, at);
            }
            match advice {
                MADV_GUARD_INSTALL => m.install_guard(addr, at)?,
                MADV_GUARD_REMOVE => m.remove_guard(addr, at)?,
                _ => {}
            }
            return Err(EINVAL);
        }
    }
    if drops {
        m.drop_private(addr, end);
    } else if advice == MADV_GUARD_INSTALL {
        m.install_guard(addr, end)?;
    } else if advice == MADV_GUARD_REMOVE {
        m.remove_guard(addr, end)?;
    } else if advice == MADV_POPULATE_READ || advice == MADV_POPULATE_WRITE {
        let write = advice == MADV_POPULATE_WRITE;
        let mut a = addr;
        while a < end {
            if m.find(a).is_none() {
                return Err(ENOMEM);
            }
            m.fault(a, write)?;
            a += PAGE;
        }
        m.mark_stale();
    }
    // Holes are told after the mapped parts are done.
    if m.covered(addr, end) {
        Ok(())
    } else {
        Err(ENOMEM)
    }
}

/// process_madvise(2): apply madvise behavior to ranges of a process named by pidfd.
pub fn sys_process_madvise(
    pidfd: i32,
    iov: u64,
    vlen: u64,
    advice: u32,
    flags: u32,
) -> KResult<u64> {
    if flags != 0 {
        return Err(EINVAL);
    }
    let vecs = super::fs::iovecs(iov, vlen)?;
    // PIDFD_SELF_THREAD, PIDFD_SELF_THREAD_GROUP
    let p = match pidfd {
        -10000 | -10001 => current().process.clone(),
        _ => crate::pidfd::with(pidfd, |p| p.live())?.ok_or(ESRCH)?,
    };
    use crate::task::cred;
    let mm = || p.main_thread().map(|t| t.mm());
    let mm = cred::access_to(&p, cred::may_access, mm)?.ok_or(EPERM)?;
    let mm = mm.ok_or(ESRCH)?;
    // On another's memory: only what doesn't change what is there.
    if !alloc::sync::Arc::ptr_eq(&mm, &current().mm()) {
        if !matches!(advice, 3 | 20 | 21 | 25) {
            return Err(EINVAL); // not WILLNEED, COLD, PAGEOUT or COLLAPSE
        }
        if !cred::capable(cred::CAP_SYS_NICE) {
            return Err(EPERM);
        }
    }
    if !madvise_valid(advice) {
        return Err(EINVAL);
    }
    let mut total = 0u64;
    for (base, len) in vecs {
        if len == 0 {
            continue;
        }
        if let Err(e) = madvise_mm(&mm, base, len, advice, true) {
            return if total > 0 { Ok(total) } else { Err(e) };
        }
        total = total.saturating_add(len);
    }
    Ok(total)
}

/// remap_file_pages(2): emulated as a MAP_FIXED|MAP_SHARED remap of the same file.
pub fn sys_remap_file_pages(
    addr: u64,
    size: u64,
    prot: u32,
    pgoff: u64,
    _flags: u32,
) -> KResult<u64> {
    if prot != 0 || addr & (PAGE - 1) != 0 {
        return Err(EINVAL);
    }
    let off = pgoff.checked_mul(PAGE).ok_or(EINVAL)?;
    let mm = current().mm();
    let mut m = mm.inner.lock();
    let v = m.find(addr).ok_or(EINVAL)?.clone();
    // Nor for one of a file that wasn't opened to write.
    if !v.shared() || v.file.is_none() || v.vm & VM_NOMAYWRITE != 0 && v.fmode & 2 == 0 {
        return Err(EINVAL);
    }
    let len = if size == 0 {
        v.end - addr
    } else {
        size.checked_add(PAGE - 1).ok_or(EINVAL)? & !(PAGE - 1)
    };
    let end = addr.checked_add(len).ok_or(EINVAL)?;
    if end > v.end {
        return Err(EINVAL);
    }
    if m.sealed(addr, end) {
        return Err(EPERM);
    }
    // What may never be done with it stays so.
    let mut flags = (v.flags & !MAP_FIXED_NOREPLACE) | MAP_FIXED;
    for (is, flag) in [
        (v.vm & VM_NOMAYWRITE != 0, MAP_NOMAYWRITE),
        (v.vm & VM_NOMAYEXEC != 0, MAP_NOMAYEXEC),
        (v.vm & VM_LOCKED != 0, MAP_LOCKED),
        (v.fmode & 1 != 0, MAP_FREAD),
        (v.fmode & 2 != 0, MAP_FWRITE),
    ] {
        flags |= if is { flag } else { 0 };
    }
    m.mmap(addr, len, v.prot, flags, v.file, off, v.name)?;
    if let Some(l) = v.live {
        m.set_live(addr, end, &l);
    }
    // Nor does what madvise or its maker said of it change.
    let _ = m.set_vm(addr, end, v.vm & !VM_SOFTDIRTY, 0);
    Ok(0)
}

/// Backing node for memfd_secret(2): only MAP_SHARED mmap and a single
/// ftruncate from size 0 are allowed; read/write fail with EINVAL and frames
/// are zeroed on drop.
struct SecretMemState {
    size: u64,
    pages: alloc::collections::BTreeMap<u64, u64>,
}

struct SecretMemNode {
    ino: u64,
    state: crate::sync::SpinLock<SecretMemState>,
}

impl Drop for SecretMemNode {
    fn drop(&mut self) {
        let st = self.state.get_mut();
        for &p in st.pages.values() {
            // SAFETY: HHDM maps every managed physical frame; zero secrets before freeing.
            unsafe {
                core::ptr::write_bytes((p + crate::HHDM) as *mut u8, 0, PAGE as usize);
            }
            crate::mm::frame::decref(p);
        }
    }
}

impl crate::fs::Node for SecretMemNode {
    fn kind(&self) -> Kind {
        Kind::File
    }
    fn stat(&self) -> crate::fs::Stat {
        let size = self.state.lock().size;
        crate::fs::Stat {
            dev: 11,
            ino: self.ino,
            mode: 0o600,
            nlink: 1,
            size,
            blocks: size.div_ceil(512),
            ..Default::default()
        }
    }
    fn statfs(&self) -> Option<crate::fs::StatFs> {
        Some(crate::fs::StatFs {
            magic: 0x5345_434d, // SECRETMEM_MAGIC
            bsize: PAGE,
            blocks: 0,
            bfree: 0,
            bavail: 0,
            files: 0,
            ffree: 0,
            namelen: 255,
            flags: 0,
        })
    }
    fn open(
        self: alloc::sync::Arc<Self>,
        _flags: u32,
    ) -> KResult<alloc::sync::Arc<dyn crate::fs::Node>> {
        Ok(self)
    }
    fn read_at(&self, _off: u64, _buf: &mut [u8], _nb: bool) -> KResult<usize> {
        Err(EINVAL)
    }
    fn write_at(&self, _off: u64, _buf: &[u8], _nb: bool) -> KResult<usize> {
        Err(EINVAL)
    }
    fn truncate(&self, size: u64) -> KResult<()> {
        let mut st = self.state.lock();
        if st.size != 0 {
            return Err(EINVAL);
        }
        st.size = size;
        Ok(())
    }
    fn get_page(&self, idx: u64) -> KResult<crate::mm::frame::Page> {
        let mut st = self.state.lock();
        let npages = st.size.div_ceil(PAGE);
        if idx >= npages {
            return Err(EFAULT);
        }
        let p = match st.pages.get(&idx) {
            Some(&p) => p,
            None => {
                let p = crate::mm::frame::alloc_user().ok_or(ENOMEM)?;
                st.pages.insert(idx, p);
                p
            }
        };
        Ok(crate::mm::frame::Page::of(p))
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// memfd_secret(2): create an anonymous secret memory file descriptor.
pub fn sys_memfd_secret(flags: u32) -> KResult<u64> {
    if flags & !crate::fd::O_CLOEXEC != 0 {
        return Err(EINVAL);
    }
    let node: alloc::sync::Arc<dyn crate::fs::Node> = alloc::sync::Arc::new(SecretMemNode {
        ino: crate::fs::procfs_ino(),
        state: crate::sync::SpinLock::new(SecretMemState {
            size: 0,
            pages: Default::default(),
        }),
    });
    let file = crate::fd::File::new(node, crate::fd::O_RDWR, "anon_inode:secretmem".into());
    super::fs::install_fd(file, flags & crate::fd::O_CLOEXEC != 0)
}

pub fn sys_mincore(addr: u64, len: u64, vec: u64) -> KResult<u64> {
    if addr & (PAGE - 1) != 0 {
        return Err(EINVAL);
    }
    if !crate::uaccess::access_ok(addr, len) {
        return Err(ENOMEM);
    }
    let pages = page_up(len) / PAGE;
    if !crate::uaccess::access_ok(vec, pages) {
        return Err(EFAULT);
    }
    let mm = current().mm();
    // Told in parts, up to the first hole.
    let mut done = 0;
    while done < pages {
        let at = addr + done * PAGE;
        let part: alloc::vec::Vec<u8> = {
            let m = mm.inner.lock();
            let v = m.find(at).ok_or(ENOMEM)?;
            let n = ((v.end - at) / PAGE).min(pages - done).min(PAGE);
            // In memory, though perhaps not in these page tables.
            let cached = |i| {
                let idx = (v.offset + (at - v.start)) / PAGE + i;
                v.file
                    .as_ref()
                    .is_some_and(|f| f.cached_pages(idx, idx) != 0)
            };
            let there = |i| {
                (crate::mm::paging::get_pte(m.root, at + i * PAGE).is_some() || cached(i)) as u8
            };
            (0..n).map(there).collect()
        };
        crate::uaccess::write_bytes(vec + done, &part)?;
        done += part.len() as u64;
    }
    Ok(0)
}

/// mlock/munlock/mlock2: every page of the range must be mapped (ENOMEM).
/// Memory is never swapped, so locking only populates the range (unless
/// MLOCK_ONFAULT).
const CAP_IPC_LOCK: u32 = 14;

/// Locking is allowed at all: RLIMIT_MEMLOCK non-zero or CAP_IPC_LOCK.
fn can_mlock() -> KResult<u64> {
    let limit = current().process.rlimits.lock()[8].0;
    if limit == 0 && !crate::task::cred::capable(CAP_IPC_LOCK) {
        return Err(EPERM);
    }
    Ok(limit)
}

/// mlock(2), mlock2(2) (MLOCK_ONFAULT) and munlock(2): VM_LOCKED on the
/// range (split and merged), populated unless on fault. Within
/// RLIMIT_MEMLOCK (counting what is already locked once) unless
/// CAP_IPC_LOCK.
pub fn sys_mlock(addr: u64, len: u64, flags: u32, lock: bool) -> KResult<u64> {
    const MLOCK_ONFAULT: u32 = 1;
    if flags & !MLOCK_ONFAULT != 0 {
        return Err(EINVAL);
    }
    // Linux's arithmetic: the length is page-aligned with wrapping, and a
    // range that wraps past the top gives EINVAL (after the permission
    // check).
    let limit = if lock { can_mlock()? } else { 0 };
    let start = addr & !(PAGE - 1);
    let len = len.wrapping_add(addr & (PAGE - 1)).wrapping_add(PAGE - 1) & !(PAGE - 1);
    let end = start.wrapping_add(len);
    if end < start {
        return Err(EINVAL);
    }
    if start == end {
        return Ok(0);
    }
    if end > crate::mm::paging::USER_TOP {
        return Err(ENOMEM);
    }
    let mm = current().mm();
    let mut m = mm.inner.lock();
    if !m.covered(start, end) {
        return Err(ENOMEM);
    }
    if !lock {
        m.set_vm(start, end, 0, VM_LOCKED | VM_LOCKONFAULT)?;
        return Ok(0);
    }
    if !crate::task::cred::capable(CAP_IPC_LOCK) {
        let already: u64 = m
            .vmas
            .values()
            .filter(|v| v.vm & VM_LOCKED != 0)
            .map(|v| v.end.min(end).saturating_sub(v.start.max(start)))
            .sum();
        if m.locked_bytes() + (end - start) - already > limit {
            return Err(ENOMEM);
        }
    }
    let onfault = if flags & MLOCK_ONFAULT != 0 {
        VM_LOCKONFAULT
    } else {
        0
    };
    // Special mappings ([vdso], [vvar]) are never locked.
    let mut a = start;
    while a < end {
        let v = m.find(a).ok_or(ENOMEM)?;
        let (vend, special) = (v.end.min(end), v.vm & VM_SPECIAL != 0);
        if !special {
            m.set_vm(a, vend, VM_LOCKED | onfault, VM_LOCKONFAULT & !onfault)?;
        }
        a = vend;
    }
    if onfault == 0 {
        // As Linux, pages that cannot be populated (past EOF) are skipped.
        // But a guard page is an error.
        if let Some(&(guard, _)) = m.guards_in(start, end).first() {
            m.populate(start, guard);
            return Err(ENOMEM);
        }
        m.populate(start, end);
    }
    Ok(0)
}

/// mlockall(2): MCL_CURRENT locks (and populates) every mapping, MCL_FUTURE
/// every new one, MCL_ONFAULT without populating.
pub fn sys_mlockall(flags: u32) -> KResult<u64> {
    const MCL_CURRENT: u32 = 1;
    const MCL_FUTURE: u32 = 2;
    const MCL_ONFAULT: u32 = 4;
    if flags == 0 || flags & !(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT) != 0 || flags == MCL_ONFAULT
    {
        return Err(EINVAL);
    }
    let limit = can_mlock()?;
    let mm = current().mm();
    let mut m = mm.inner.lock();
    let total: u64 = m.vmas.values().map(|v| v.end - v.start).sum();
    if flags & MCL_CURRENT != 0 && total > limit && !crate::task::cred::capable(CAP_IPC_LOCK) {
        return Err(ENOMEM);
    }
    let onfault = if flags & MCL_ONFAULT != 0 {
        VM_LOCKONFAULT
    } else {
        0
    };
    m.def_vm &= !(VM_LOCKED | VM_LOCKONFAULT);
    if flags & MCL_FUTURE != 0 {
        m.def_vm |= VM_LOCKED | onfault;
    }
    if flags & MCL_CURRENT != 0 {
        let ranges: alloc::vec::Vec<(u64, u64)> = m
            .vmas
            .values()
            .filter(|v| v.vm & VM_SPECIAL == 0)
            .map(|v| (v.start, v.end))
            .collect();
        for &(a, e) in &ranges {
            m.set_vm(a, e, VM_LOCKED | onfault, VM_LOCKONFAULT & !onfault)?;
        }
        if onfault == 0 {
            for (a, e) in ranges {
                m.populate(a, e);
            }
        }
    }
    Ok(0)
}

/// munlockall(2)
pub fn sys_munlockall() -> KResult<u64> {
    let mm = current().mm();
    let mut m = mm.inner.lock();
    m.def_vm &= !(VM_LOCKED | VM_LOCKONFAULT);
    let ranges: alloc::vec::Vec<(u64, u64)> = m.vmas.values().map(|v| (v.start, v.end)).collect();
    for (a, e) in ranges {
        m.set_vm(a, e, 0, VM_LOCKED | VM_LOCKONFAULT)?;
    }
    Ok(0)
}
