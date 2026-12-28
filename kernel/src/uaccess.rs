//! Access to the current process's user memory. Pages are faulted in (and
//! validated) before the kernel touches them.
use crate::errno::*;
use crate::task::current;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

// lynux_ucopy(to, from, len): what is left when a page is gone (0: all copied).
// 4 and 8 bytes are moved at once.
core::arch::global_asm!(
    ".global lynux_ucopy",
    "lynux_ucopy:",
    "    cmp rdx, 8",
    "    je 1f",
    "    cmp rdx, 4",
    "    je 2f",
    "    mov rcx, rdx",
    ".global lynux_ucopy_rep",
    "lynux_ucopy_rep:",
    "    rep movsb",
    ".global lynux_ucopy_rep_out",
    "lynux_ucopy_rep_out:",
    "    mov rax, rcx",
    "    ret",
    ".global lynux_ucopy_one",
    "lynux_ucopy_one:",
    "1:",
    "    mov rax, [rsi]",
    "    mov [rdi], rax",
    "    xor eax, eax",
    "    ret",
    "2:",
    "    mov eax, [rsi]",
    "    mov [rdi], eax",
    "    xor eax, eax",
    "    ret",
    ".global lynux_ucopy_one_out",
    "lynux_ucopy_one_out:",
    "    mov rax, rdx",
    "    ret",
);

unsafe extern "sysv64" {
    fn lynux_ucopy(to: *mut u8, from: *const u8, len: usize) -> usize;
    fn lynux_ucopy_rep();
    fn lynux_ucopy_rep_out();
    fn lynux_ucopy_one();
    fn lynux_ucopy_one_out();
}

/// Where a copy goes on after a fault at `rip` that can't be resolved, if it
/// is one of lynux_ucopy's.
pub fn fixup(rip: u64) -> Option<u64> {
    let at = |f: unsafe extern "sysv64" fn()| f as *const () as u64;
    if rip == at(lynux_ucopy_rep) {
        return Some(at(lynux_ucopy_rep_out));
    }
    let one = at(lynux_ucopy_one)..at(lynux_ucopy_one_out);
    one.contains(&rip).then_some(one.end)
}

/// Copy between user and kernel memory. The user's pages were there, but
/// another thread may have unmapped them since (EFAULT).
///
/// # Safety
/// The kernel's side must be valid for `len` bytes, the user's checked by
/// `prepare`.
unsafe fn copy(to: *mut u8, from: *const u8, len: usize) -> KResult<()> {
    match unsafe { lynux_ucopy(to, from, len) } {
        0 => Ok(()),
        _ => Err(EFAULT),
    }
}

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
    unsafe { copy(buf.as_mut_ptr(), addr as *const u8, buf.len()) }
}

pub fn write_bytes(addr: u64, buf: &[u8]) -> KResult<()> {
    prepare(addr, buf.len(), true)?;
    unsafe { copy(addr as *mut u8, buf.as_ptr(), buf.len()) }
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
    let mut v = core::mem::MaybeUninit::<T>::uninit();
    unsafe {
        copy(v.as_mut_ptr() as *mut u8, addr as *const u8, n)?;
        Ok(v.assume_init())
    }
}

pub fn write<T: Copy>(addr: u64, v: T) -> KResult<()> {
    prepare(addr, core::mem::size_of::<T>(), true)?;
    let from = &raw const v as *const u8;
    unsafe { copy(addr as *mut u8, from, core::mem::size_of::<T>()) }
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
        let mut buf = [0u8; 256];
        let n = buf.len().min((page_end - a) as usize).min(max - out.len());
        let page = &mut buf[..n];
        prepare(a, n, false)?;
        unsafe { copy(page.as_mut_ptr(), a as *const u8, page.len())? };
        let end = page.iter().position(|&b| b == 0);
        let part = &page[..end.unwrap_or(page.len())];
        if out.len() + part.len() >= max {
            return Err(ENAMETOOLONG);
        }
        out.extend_from_slice(part);
        if end.is_some() {
            return Ok(out);
        }
        a += n as u64;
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
