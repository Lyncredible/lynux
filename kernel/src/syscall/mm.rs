//! Memory-management syscalls.
use crate::errno::*;
use crate::fs::Kind;
use crate::mm::vm::*;
use crate::task::current;
use alloc::string::String;

pub fn sys_mmap(addr: u64, len: u64, prot: u32, flags: u32, fd: i32, off: u64) -> KResult<u64> {
    if off & (PAGE - 1) != 0 || len == 0 {
        return Err(EINVAL);
    }
    let ty = flags & 0xf;
    if ty != MAP_SHARED && ty != MAP_PRIVATE && ty != 3 {
        return Err(EINVAL);
    }
    let (file, name) = if flags & MAP_ANONYMOUS != 0 {
        (None, String::new())
    } else {
        let f = super::fs::file(fd)?;
        let k = f.node.kind();
        if k != Kind::File && k != Kind::CharDev {
            return Err(ENODEV);
        }
        if !f.readable() || (ty == MAP_SHARED && prot & PROT_WRITE != 0 && !f.writable()) {
            return Err(EACCES);
        }
        if k == Kind::CharDev {
            // /dev/zero: anonymous memory.
            (None, String::new())
        } else {
            if ty == MAP_SHARED && f.writable() {
                f.node.map_shared_writable();
            }
            (Some(f.node.clone()), f.path.clone())
        }
    };
    let flags = if file.is_none() {
        flags | MAP_ANONYMOUS
    } else {
        flags
    };
    let mm = current().mm();
    let mut m = mm.inner.lock();
    m.mmap(addr, len, prot, flags, file, off, name)
}

pub fn sys_munmap(addr: u64, len: u64) -> KResult<u64> {
    if addr & (PAGE - 1) != 0 || len == 0 {
        return Err(EINVAL);
    }
    let mm = current().mm();
    let mut m = mm.inner.lock();
    let end = addr.saturating_add(page_up(len));
    if m.sealed(addr, end) {
        return Err(EPERM);
    }
    m.unmap(addr, end);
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
    let (stop, res) = m.mprotect_extent(start, end);
    if stop > start {
        m.mprotect(start, stop, prot & 7)?;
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

pub fn sys_brk(addr: u64) -> KResult<u64> {
    let mm = current().mm();
    let mut m = mm.inner.lock();
    if addr == 0 {
        return Ok(m.brk);
    }
    Ok(m.set_brk(addr))
}

pub fn sys_mremap(old: u64, old_len: u64, new_len: u64, flags: u32, new_addr: u64) -> KResult<u64> {
    const MREMAP_MAYMOVE: u32 = 1;
    const MREMAP_FIXED: u32 = 2;
    if old & (PAGE - 1) != 0 || new_len == 0 {
        return Err(EINVAL);
    }
    let (old_len, new_len) = (page_up(old_len), page_up(new_len));
    let mm = current().mm();
    let mut m = mm.inner.lock();
    if m.sealed(old, old.saturating_add(old_len))
        || flags & MREMAP_FIXED != 0 && m.sealed(new_addr, new_addr.saturating_add(new_len))
    {
        return Err(EPERM);
    }
    let v = m.find(old).ok_or(EFAULT)?.clone();
    if new_len <= old_len && flags & MREMAP_FIXED == 0 {
        m.unmap(old + new_len, old + old_len);
        return Ok(old);
    }
    // Grow in place if the following range is free and within the same VMA.
    if flags & MREMAP_FIXED == 0 && v.end == old + old_len {
        let next_free = m
            .vmas
            .range(v.end..)
            .next()
            .is_none_or(|(&s, _)| s >= old + new_len);
        if next_free {
            m.vmas.get_mut(&v.start).unwrap().end = old + new_len;
            return Ok(old);
        }
    }
    if flags & MREMAP_MAYMOVE == 0 {
        return Err(ENOMEM);
    }
    // Move: create new mapping, move page table entries.
    let dst = if flags & MREMAP_FIXED != 0 {
        m.unmap(new_addr, new_addr + new_len);
        new_addr
    } else {
        m.find_gap(new_len).ok_or(ENOMEM)?
    };
    let mut nv = v.clone();
    nv.offset = v.offset + (old - v.start);
    nv.start = dst;
    nv.end = dst + new_len;
    let root = m.root;
    let mut moves = alloc::vec::Vec::new();
    crate::mm::paging::for_each_present(root, old, old + old_len, &mut |va, e| {
        moves.push((va - old, *e));
        *e = 0;
        crate::mm::paging::invlpg(va);
    });
    m.unmap(old, old + old_len);
    m.insert(nv);
    for (off, e) in moves {
        if off < new_len {
            crate::mm::paging::map(
                root,
                dst + off,
                e & crate::mm::paging::ADDR_MASK,
                e & !crate::mm::paging::ADDR_MASK,
            );
        } else {
            m.release(alloc::vec![e & crate::mm::paging::ADDR_MASK]);
        }
    }
    m.mark_stale();
    Ok(dst)
}

pub fn sys_madvise(addr: u64, len: u64, advice: u32) -> KResult<u64> {
    const MADV_DONTNEED: u32 = 4;
    const MADV_FREE: u32 = 8;
    // Advice that discards data may not touch sealed read-only private
    // anonymous memory.
    if [4, 8, 9, 10, 18, 24, 102].contains(&advice) {
        let mm = current().mm();
        let m = mm.inner.lock();
        let end = addr.saturating_add(page_up(len));
        let first = m.find(addr).map_or(addr, |v| v.start);
        let ro_anon = |v: &Vma| v.file.is_none() && !v.shared() && v.prot & PROT_WRITE == 0;
        if m.vmas
            .range(first..end)
            .any(|(_, v)| v.sealed && ro_anon(v))
        {
            return Err(EPERM);
        }
    }
    if advice == MADV_DONTNEED || advice == MADV_FREE {
        let mm = current().mm();
        let mut m = mm.inner.lock();
        // Drop private anonymous pages so they read back as zero.
        let mut a = addr;
        let end = addr + page_up(len);
        while a < end {
            let Some(v) = m.find(a) else {
                a += PAGE;
                continue;
            };
            let vend = v.end.min(end);
            if v.file.is_none() || v.flags & MAP_PRIVATE != 0 {
                let mut freed = alloc::vec::Vec::new();
                crate::mm::paging::for_each_present(m.root, a, vend, &mut |va, e| {
                    freed.push(*e & crate::mm::paging::ADDR_MASK);
                    *e = 0;
                    crate::mm::paging::invlpg(va);
                });
                m.release(freed);
            }
            a = vend;
        }
    }
    Ok(0)
}

pub fn sys_mincore(addr: u64, len: u64, vec: u64) -> KResult<u64> {
    if addr & (PAGE - 1) != 0 {
        return Err(EINVAL);
    }
    let pages = page_up(len) / PAGE;
    let mm = current().mm();
    {
        let m = mm.inner.lock();
        let mut a = addr;
        while a < addr + pages * PAGE {
            let v = m.find(a).ok_or(ENOMEM)?;
            a = v.end;
        }
    }
    let root = mm.root();
    for i in 0..pages {
        let present = crate::mm::paging::get_pte(root, addr + i * PAGE).is_some() as u8;
        crate::uaccess::write(vec + i, present)?;
    }
    Ok(0)
}

/// mlock/munlock/mlock2: every page of the range must be mapped (ENOMEM).
/// Memory is never swapped, so locking only populates the range (unless
/// MLOCK_ONFAULT).
pub fn sys_mlock(addr: u64, len: u64, flags: u32, lock: bool) -> KResult<u64> {
    const MLOCK_ONFAULT: u32 = 1;
    if flags & !MLOCK_ONFAULT != 0 {
        return Err(EINVAL);
    }
    let start = addr & !(PAGE - 1);
    let end = addr.checked_add(len).ok_or(ENOMEM)?;
    let end = end.checked_add(PAGE - 1).ok_or(ENOMEM)? & !(PAGE - 1);
    if end > crate::mm::paging::USER_TOP {
        return Err(ENOMEM);
    }
    let mm = current().mm();
    let mut m = mm.inner.lock();
    let mut ranges = alloc::vec::Vec::new();
    let mut a = start;
    while a < end {
        let v = m.find(a).ok_or(ENOMEM)?;
        let vend = v.end.min(end);
        if v.prot & PROT_READ != 0 {
            ranges.push((a, vend));
        }
        a = vend;
    }
    if lock && flags & MLOCK_ONFAULT == 0 {
        for (a, e) in ranges {
            // As Linux, pages that cannot be populated (past EOF) are skipped.
            let _ = m.prefault(a, e - a, false);
        }
    }
    Ok(0)
}

pub fn sys_mlockall(flags: u32) -> KResult<u64> {
    const MCL_CURRENT: u32 = 1;
    const MCL_FUTURE: u32 = 2;
    const MCL_ONFAULT: u32 = 4;
    if flags == 0 || flags & !(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT) != 0 || flags == MCL_ONFAULT
    {
        return Err(EINVAL);
    }
    Ok(0)
}
