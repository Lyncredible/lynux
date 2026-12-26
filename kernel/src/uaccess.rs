//! Access to the current process's user memory. Pages are faulted in (and
//! validated) before the kernel touches them.
use crate::errno::*;
use crate::task::current;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

fn prepare(addr: u64, len: usize, write: bool) -> KResult<()> {
    if len == 0 {
        return Ok(());
    }
    let mm = current().mm();
    mm.inner.lock().prefault(addr, len as u64, write)
}

/// Copies of user memory, by address: an io_uring request's arguments as
/// they were when it was submitted. While `KeptSlot::set`, reads that lie
/// in one of them get the copy.
#[derive(Clone, Default)]
pub struct Kept(Vec<(u64, Vec<u8>)>);

impl Kept {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// Copy [addr, addr+len).
    pub fn keep(&mut self, addr: u64, len: usize) -> KResult<()> {
        if len > 0 {
            let v = read_vec(addr, len)?;
            self.0.push((addr, v));
        }
        Ok(())
    }
    /// Run `f` with its reads getting these copies, not what the memory has
    /// by now.
    pub fn read<T>(&mut self, f: impl FnOnce() -> T) -> T {
        let slot = &current().kept;
        let old = slot.set(Some(Arc::new(core::mem::take(self))));
        let r = f();
        if let Some(k) = slot.set(old) {
            *self = Arc::try_unwrap(k).unwrap_or_else(|k| (*k).clone());
        }
        r
    }
    /// Copy a string of at most `max` bytes with its NUL.
    pub fn keep_str(&mut self, addr: u64, max: usize) -> KResult<()> {
        let mut v = read_cbytes(addr, max)?;
        v.push(0);
        self.0.push((addr, v));
        Ok(())
    }
    /// The copy from `addr` on, if it has `len` bytes.
    pub fn at(&self, addr: u64, len: usize) -> Option<&[u8]> {
        let (i, off) = self.find(addr, len)?;
        Some(&self.0[i].1[off..])
    }
    pub fn at_mut(&mut self, addr: u64, len: usize) -> Option<&mut [u8]> {
        let (i, off) = self.find(addr, len)?;
        Some(&mut self.0[i].1[off..])
    }
    fn find(&self, addr: u64, len: usize) -> Option<(usize, usize)> {
        self.0.iter().enumerate().find_map(|(i, (a, v))| {
            let off = usize::try_from(addr.checked_sub(*a)?).ok()?;
            (len > 0 && off < v.len() && v.len() - off >= len).then_some((i, off))
        })
    }
}

#[derive(Default)]
pub struct KeptSlot {
    on: core::sync::atomic::AtomicBool,
    kept: crate::sync::SpinLock<Option<Arc<Kept>>>,
}

impl KeptSlot {
    /// Use `k` from now on; the one before.
    pub fn set(&self, k: Option<Arc<Kept>>) -> Option<Arc<Kept>> {
        let on = k.is_some();
        let old = core::mem::replace(&mut *self.kept.lock(), k);
        self.on.store(on, core::sync::atomic::Ordering::Relaxed);
        old
    }
    fn with<T>(&self, f: impl FnOnce(&Kept) -> Option<T>) -> Option<T> {
        if !self.on.load(core::sync::atomic::Ordering::Relaxed) {
            return None;
        }
        let k = self.kept.lock().clone()?;
        f(&k)
    }
}

pub fn read_bytes(addr: u64, buf: &mut [u8]) -> KResult<()> {
    let n = buf.len();
    let kept = |k: &Kept| k.at(addr, n).map(|v| buf.copy_from_slice(&v[..n]));
    if current().kept.with(kept).is_some() {
        return Ok(());
    }
    prepare(addr, buf.len(), false)?;
    unsafe { core::ptr::copy_nonoverlapping(addr as *const u8, buf.as_mut_ptr(), buf.len()) };
    Ok(())
}

pub fn write_bytes(addr: u64, buf: &[u8]) -> KResult<()> {
    prepare(addr, buf.len(), true)?;
    unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), addr as *mut u8, buf.len()) };
    Ok(())
}

/// How much of [addr, addr+len) can be read or written, from its start.
pub fn accessible(addr: u64, len: usize, write: bool) -> usize {
    if prepare(addr, len, write).is_ok() {
        return len;
    }
    let mut n = 0;
    while n < len {
        let to_page = 4096 - ((addr.wrapping_add(n as u64)) & 4095) as usize;
        let part = to_page.min(len - n);
        if prepare(addr.saturating_add(n as u64), part, write).is_err() {
            break;
        }
        n += part;
    }
    n
}

/// Linux's access_ok: whether [addr, addr+len) lies within user space.
/// Only the range is checked, not whether it is mapped.
pub fn access_ok(addr: u64, len: u64) -> bool {
    addr.checked_add(len)
        .is_some_and(|end| end <= crate::mm::paging::USER_TOP - 4096)
}

/// Linux's MAX_RW_COUNT: the most one read or write moves.
pub const MAX_RW_COUNT: u64 = 0x7fff_f000;

/// A buffer of a size the caller chose: failing is not the kernel's end.
pub fn zeroed(len: usize) -> KResult<Vec<u8>> {
    let mut v = Vec::new();
    v.try_reserve_exact(len).map_err(|_| ENOMEM)?;
    v.resize(len, 0);
    Ok(v)
}

pub fn read_vec(addr: u64, len: usize) -> KResult<Vec<u8>> {
    // Refuse a range outside user space before allocating for it.
    if !access_ok(addr, len as u64) {
        return Err(EFAULT);
    }
    let mut v = zeroed(len)?;
    read_bytes(addr, &mut v)?;
    Ok(v)
}

pub fn read<T: Copy>(addr: u64) -> KResult<T> {
    let n = core::mem::size_of::<T>();
    let kept = |k: &Kept| {
        let v = k.at(addr, n)?;
        Some(unsafe { core::ptr::read_unaligned(v.as_ptr() as *const T) })
    };
    if let Some(v) = current().kept.with(kept) {
        return Ok(v);
    }
    prepare(addr, n, false)?;
    Ok(unsafe { core::ptr::read_unaligned(addr as *const T) })
}

pub fn write<T: Copy>(addr: u64, v: T) -> KResult<()> {
    prepare(addr, core::mem::size_of::<T>(), true)?;
    unsafe { core::ptr::write_unaligned(addr as *mut T, v) };
    Ok(())
}

/// Read UTF-8 text, including the trailing NUL in the length limit.
pub fn read_cstr(addr: u64, max: usize) -> KResult<String> {
    String::from_utf8(read_cbytes(addr, max)?).map_err(|_| EINVAL)
}

/// A Linux C string need not contain UTF-8. Omit the terminating NUL.
pub fn read_cbytes(addr: u64, max: usize) -> KResult<Vec<u8>> {
    if addr == 0 {
        return Err(EFAULT);
    }
    let kept = |k: &Kept| {
        let v = k.at(addr, 1)?;
        Some(v[..v.iter().position(|&b| b == 0)?].to_vec())
    };
    if let Some(v) = current().kept.with(kept) {
        return if v.len() < max {
            Ok(v)
        } else {
            Err(ENAMETOOLONG)
        };
    }
    let mut out = Vec::new();
    let mut a = addr;
    loop {
        // Validate one page at a time.
        let page_end = (a | 0xfff).checked_add(1).ok_or(EFAULT)?;
        prepare(a, (page_end - a) as usize, false)?;
        while a < page_end {
            let b = unsafe { *(a as *const u8) };
            if b == 0 {
                return Ok(out);
            }
            out.push(b);
            if out.len() >= max {
                return Err(ENAMETOOLONG);
            }
            a += 1;
        }
    }
}

/// Read argv or envp, charging strings and pointer slots to the same
/// budget as we go. Repeated pointers count once per occurrence.
pub fn read_str_array(addr: u64, budget: &mut usize) -> KResult<Vec<Vec<u8>>> {
    let mut v = Vec::new();
    if addr == 0 {
        return Ok(v);
    }
    loop {
        let p: u64 = read(addr.checked_add(v.len() as u64 * 8).ok_or(EFAULT)?)?;
        if p == 0 {
            return Ok(v);
        }
        let s =
            read_cbytes(p, 128 * 1024).map_err(|e| if e == ENAMETOOLONG { E2BIG } else { e })?;
        *budget = budget.checked_sub(8 + s.len() + 1).ok_or(E2BIG)?;
        v.push(s);
    }
}
