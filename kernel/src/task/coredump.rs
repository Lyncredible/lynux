//! Core dumps: an ELF core file for a process killed by a signal whose
//! default action dumps core, as Linux's binfmt_elf (default
//! coredump_filter): register notes per thread, then the memory of
//! anonymous and written private mappings (and the first page of mapped
//! ELF files). Named by /proc/sys/kernel/core_pattern; limited by
//! RLIMIT_CORE (no dump below one page).
use super::ptrace::{Access, access_mm, regs_bytes};
use super::{Task, current};
use crate::errno::*;
use crate::mm::vm::{PROT_EXEC, PROT_READ, PROT_WRITE};
use crate::sync::SpinLock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

const PAGE: u64 = 4096;

pub static PATTERN: SpinLock<String> = SpinLock::new(String::new());
pub static USES_PID: AtomicBool = AtomicBool::new(false);

/// core_pattern as read from /proc ("core" until set).
pub fn pattern() -> String {
    let p = PATTERN.lock();
    if p.is_empty() {
        "core".into()
    } else {
        p.clone()
    }
}

pub fn set_pattern(b: &[u8]) -> KResult<usize> {
    let s = core::str::from_utf8(b).map_err(|_| EINVAL)?;
    let s = s.strip_suffix('\n').unwrap_or(s);
    if s.len() >= 128 {
        return Err(EINVAL);
    }
    *PATTERN.lock() = s.into();
    Ok(b.len())
}

/// The file name for this dump, or None for a pipe pattern (unsupported).
fn core_name(sig: u32) -> Option<String> {
    let pat = pattern();
    if pat.starts_with('|') {
        return None;
    }
    let t = current();
    let p = &t.process;
    let c = *p.cred.lock();
    let mut out = String::new();
    let mut has_pid = false;
    let mut it = pat.chars();
    while let Some(ch) = it.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        use core::fmt::Write;
        let _ = match it.next() {
            Some('%') => write!(out, "%"),
            Some('p') => {
                has_pid = true;
                write!(out, "{}", crate::pidns::vnr(p.pid))
            }
            Some('P') => {
                has_pid = true;
                write!(out, "{}", p.pid)
            }
            Some('i') => write!(out, "{}", crate::pidns::vnr(t.tid())),
            Some('I') => write!(out, "{}", t.tid()),
            Some('u') => write!(out, "{}", c.uid),
            Some('g') => write!(out, "{}", c.gid),
            Some('s') => write!(out, "{sig}"),
            Some('t') => write!(out, "{}", crate::arch::time::realtime_ns() / 1_000_000_000),
            Some('h') => {
                let h = crate::ns::current().uts.names.lock().0.clone();
                write!(out, "{}", String::from_utf8_lossy(&h))
            }
            Some('e') => write!(out, "{}", t.inner.lock().comm.replace('/', "!")),
            Some('E') => write!(out, "{}", p.exe.lock().replace('/', "!")),
            _ => Ok(()), // unknown specifiers are dropped
        };
    }
    if USES_PID.load(Ordering::Relaxed) && !has_pid {
        use core::fmt::Write;
        let _ = write!(out, ".{}", crate::pidns::vnr(p.pid));
    }
    Some(out)
}

fn note(out: &mut Vec<u8>, ty: u32, desc: &[u8]) {
    note_named(out, b"CORE\0\0\0\0", ty, desc);
}

/// A note; `name` is NUL-terminated and padded to 4 bytes.
fn note_named(out: &mut Vec<u8>, name: &[u8], ty: u32, desc: &[u8]) {
    let len = name.iter().position(|&c| c == 0).unwrap() + 1;
    out.extend_from_slice(&(len as u32).to_le_bytes());
    out.extend_from_slice(&(desc.len() as u32).to_le_bytes());
    out.extend_from_slice(&ty.to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(desc);
    out.resize((out.len() + 3) & !3, 0);
}

fn put(b: &mut [u8], off: usize, v: &[u8]) {
    b[off..off + v.len()].copy_from_slice(v);
}

/// struct elf_prstatus (x86_64).
fn prstatus(t: &Task, sig: u32) -> Vec<u8> {
    let mut b = vec![0u8; 336];
    put(&mut b, 0, &(sig as i32).to_le_bytes());
    put(&mut b, 12, &(sig as u16).to_le_bytes());
    let (pend, mask) = {
        let i = t.inner.lock();
        (i.plain, i.sigmask)
    };
    put(&mut b, 16, &pend.to_le_bytes());
    put(&mut b, 24, &mask.to_le_bytes());
    let p = &t.process;
    let vnr = crate::pidns::vnr;
    put(&mut b, 32, &vnr(t.tid()).to_le_bytes());
    let ppid = p.parent.lock().upgrade().map_or(0, |q| q.pid);
    put(&mut b, 36, &vnr(ppid).to_le_bytes());
    put(
        &mut b,
        40,
        &vnr(p.pgid.load(Ordering::Relaxed)).to_le_bytes(),
    );
    put(
        &mut b,
        44,
        &vnr(p.sid.load(Ordering::Relaxed)).to_le_bytes(),
    );
    put(&mut b, 112, &regs_bytes(&super::ptrace::get_regs(t)));
    put(&mut b, 328, &1i32.to_le_bytes()); // pr_fpvalid
    b
}

/// struct elf_prpsinfo (x86_64).
fn prpsinfo(t: &Task) -> Vec<u8> {
    let mut b = vec![0u8; 136];
    b[1] = b'R';
    let p = &t.process;
    let c = *p.cred.lock();
    put(&mut b, 3, &[t.nice.load(Ordering::Relaxed) as i8 as u8]);
    put(&mut b, 16, &c.uid.to_le_bytes());
    put(&mut b, 20, &c.gid.to_le_bytes());
    let vnr = crate::pidns::vnr;
    put(&mut b, 24, &vnr(p.pid).to_le_bytes());
    let ppid = p.parent.lock().upgrade().map_or(0, |q| q.pid);
    put(&mut b, 28, &vnr(ppid).to_le_bytes());
    put(
        &mut b,
        32,
        &vnr(p.pgid.load(Ordering::Relaxed)).to_le_bytes(),
    );
    put(
        &mut b,
        36,
        &vnr(p.sid.load(Ordering::Relaxed)).to_le_bytes(),
    );
    let comm = t.inner.lock().comm.clone();
    let n = comm.len().min(15);
    put(&mut b, 40, &comm.as_bytes()[..n]);
    let mm = t.mm();
    let (a, e) = {
        let m = mm.inner.lock();
        (m.arg_start, m.arg_end)
    };
    let mut args = vec![0u8; (e.saturating_sub(a) as usize).min(79)];
    if !args.is_empty() && access_mm(&mm, a, &mut args, Access::Read).is_ok() {
        for c in args.iter_mut() {
            if *c == 0 {
                *c = b' ';
            }
        }
        let s = args.len();
        put(&mut b, 56, &args[..s]);
        // Trailing separator from the last argument's NUL.
        if b[56 + s - 1] == b' ' {
            b[56 + s - 1] = 0;
        }
    }
    b
}

/// siginfo_t for the fatal signal.
fn siginfo(sig: u32, fault: Option<super::signal::Fault>) -> Vec<u8> {
    let mut b = vec![0u8; 128];
    put(&mut b, 0, &(sig as i32).to_le_bytes());
    if let Some(f) = fault.filter(|f| f.sig == sig) {
        put(&mut b, 8, &f.code.to_le_bytes());
        put(&mut b, 16, &f.addr.to_le_bytes());
    }
    b
}

/// What a mapping contributes to the dump.
#[derive(Clone, Copy, PartialEq)]
enum Fill {
    /// Pages present in memory; holes read as zeros.
    Present,
    /// Every page, faulting file pages in.
    All,
    /// Only the first page (an ELF header).
    Header,
    None,
}

struct Seg {
    start: u64,
    end: u64,
    prot: u32,
    fill: Fill,
}

impl Seg {
    fn filesz(&self) -> u64 {
        match self.fill {
            Fill::None => 0,
            Fill::Header => PAGE,
            _ => self.end - self.start,
        }
    }
}

/// Woken when a sibling has entered its exit path.
pub static PARKED: super::wait::WaitQueue = super::wait::WaitQueue::new();

/// Woken when a dump is done.
pub static DONE: super::wait::WaitQueue = super::wait::WaitQueue::new();

/// `Process::dumping` while this lives.
struct Dumping(Arc<super::Process>);

impl Drop for Dumping {
    fn drop(&mut self) {
        self.0.dumping.store(false, Ordering::SeqCst);
        DONE.wake_all();
    }
}

/// Write a core dump for the current process dying of `sig`; whether a
/// core file was made (as Linux, even one cut short by RLIMIT_CORE).
pub fn dump(sig: u32, fault: Option<super::signal::Fault>) -> bool {
    let t = current();
    let p = t.process.clone();
    let limit = p.rlimits.lock()[4].0;
    if limit < PAGE || !p.dumpable() {
        return false;
    }
    let Some(name) = core_name(sig) else {
        return false;
    };
    // Registers of every thread: the others are killed first (the process
    // dies of `sig` anyway) and their state read once they are off their CPU.
    let mut threads: Vec<Arc<Task>> = p.threads.lock().clone();
    let mut _dumping = None;
    if threads.len() > 1 {
        // One dumper: a thread that loses the election (another is already
        // dumping, or the group is exiting) just exits, as Linux's
        // zap_threads. Two dumpers would each wait for the other to die.
        if p.group_exiting.swap(true, Ordering::SeqCst) {
            // Exiting never returns: drop what this frame holds.
            drop(threads);
            drop(p);
            super::exit::do_exit_thread();
        }
        p.exit_code.store(sig as i32, Ordering::SeqCst);
        p.dumping.store(true, Ordering::SeqCst);
        _dumping = Some(Dumping(p.clone()));
        // Those that were ending before aren't part of it.
        threads.retain(|x| !x.parked.load(Ordering::SeqCst));
        super::exit::kill_others();
        for th in threads.iter().filter(|x| x.tid() != t.tid()) {
            // A FIFO dumper must sleep to let lower-priority siblings exit.
            let _ = super::wait::wait_event(&[&PARKED], None, false, || {
                th.parked.load(Ordering::SeqCst).then_some(())
            });
            th.wait_inactive();
        }
    }
    if let Some(i) = threads.iter().position(|x| x.tid() == t.tid()) {
        let me = threads.remove(i);
        threads.insert(0, me);
    }
    t.fpu_state().save();
    let mut notes = Vec::new();
    for (i, th) in threads.iter().enumerate() {
        note(&mut notes, 1, &prstatus(th, sig)); // NT_PRSTATUS
        if i == 0 {
            note(&mut notes, 3, &prpsinfo(th)); // NT_PRPSINFO
            note(&mut notes, 0x5349_4749, &siginfo(sig, fault)); // NT_SIGINFO
            let mm = th.mm();
            let auxv = mm.inner.lock().auxv.clone();
            note(&mut notes, 6, &auxv); // NT_AUXV
            note(&mut notes, 0x4649_4c45, &nt_file(&mm)); // NT_FILE
        }
        note(&mut notes, 2, th.fpu_state().legacy()); // NT_FPREGSET
        if super::switch::xcr0() != 0 {
            // NT_X86_XSTATE, as Linux: named "LINUX".
            note_named(
                &mut notes,
                b"LINUX\0\0\0",
                0x202,
                &super::ptrace::xstate(th),
            );
        }
    }
    // Linux emits one NT_X86_XSAVE_LAYOUT per core. The standard
    // XSAVE offsets vary by CPU even for identical XCR0 masks.
    let features = super::switch::xcr0();
    if features != 0 {
        let mut layout = Vec::new();
        for feature in 2..64u32 {
            if features & (1u64 << feature) == 0 {
                continue;
            }
            let (size, offset, _, _) = crate::arch::cpuid(0xd, feature);
            for field in [feature, size, offset, 0] {
                layout.extend_from_slice(&field.to_le_bytes());
            }
        }
        note_named(&mut notes, b"LINUX\0\0\0", 0x205, &layout);
    }
    super::exit::kill_others();

    let mm = t.mm();
    let filter = t
        .process
        .mem_attrs()
        .core_filter
        .load(core::sync::atomic::Ordering::Relaxed);
    let segs: Vec<Seg> = {
        let m = mm.inner.lock();
        m.vmas
            .values()
            .map(|v| Seg {
                start: v.start,
                end: v.end,
                prot: v.prot,
                fill: dump_fill(v, filter),
            })
            .collect()
    };
    let phnum = 1 + segs.len();
    let notes_off = 64 + 56 * phnum as u64;
    let mut off = (notes_off + notes.len() as u64 + PAGE - 1) & !(PAGE - 1);
    let mut head = Vec::with_capacity(notes_off as usize);
    // ELF header.
    head.extend_from_slice(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
    head.extend_from_slice(&4u16.to_le_bytes()); // ET_CORE
    head.extend_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    head.extend_from_slice(&1u32.to_le_bytes());
    head.extend_from_slice(&0u64.to_le_bytes()); // entry
    head.extend_from_slice(&64u64.to_le_bytes()); // phoff
    head.extend_from_slice(&0u64.to_le_bytes()); // shoff
    head.extend_from_slice(&0u32.to_le_bytes()); // flags
    for v in [64u16, 56, phnum as u16, 0, 0, 0] {
        head.extend_from_slice(&v.to_le_bytes());
    }
    let mut ph = |ty: u32, flags: u32, off: u64, va: u64, filesz: u64, memsz: u64, align: u64| {
        head.extend_from_slice(&ty.to_le_bytes());
        head.extend_from_slice(&flags.to_le_bytes());
        for v in [off, va, 0, filesz, memsz, align] {
            head.extend_from_slice(&v.to_le_bytes());
        }
    };
    ph(4, 0, notes_off, 0, notes.len() as u64, 0, 0); // PT_NOTE
    for s in &segs {
        let flags = ((s.prot & PROT_READ != 0) as u32 * 4)
            | ((s.prot & PROT_WRITE != 0) as u32 * 2)
            | (s.prot & PROT_EXEC != 0) as u32;
        ph(1, flags, off, s.start, s.filesz(), s.end - s.start, PAGE);
        off += s.filesz();
    }
    let total = off;

    let Some(f) = create(&name) else {
        return false;
    };
    let mut w = Writer {
        f,
        limit,
        written: 0,
        ok: true,
        cut: false,
    };
    w.at(0, &head);
    w.at(notes_off, &notes);
    let mut off = (notes_off + notes.len() as u64 + PAGE - 1) & !(PAGE - 1);
    let mut page = vec![0u8; PAGE as usize];
    for s in &segs {
        let n = s.filesz();
        if !w.ok || w.cut {
            break;
        }
        if s.fill == Fill::Present {
            // Only the pages present; holes are skipped (not charged).
            let mut pages = Vec::new();
            {
                let m = mm.inner.lock();
                crate::mm::paging::for_each_present(m.root, s.start, s.end, &mut |va, e| {
                    let p = *e & crate::mm::paging::ADDR_MASK;
                    pages.push((va, crate::mm::frame::Page::of(p)));
                });
            }
            for (va, pa) in pages {
                if !w.ok || w.cut {
                    break;
                }
                // A process that shares the memory may unmap it meanwhile.
                let src = crate::phys_to_virt(pa.addr());
                unsafe { core::ptr::copy_nonoverlapping(src, page.as_mut_ptr(), PAGE as usize) };
                w.at(off + (va - s.start), &page);
            }
        } else {
            let mut a = s.start;
            while a < s.start + n && w.ok && !w.cut {
                if access_mm(&mm, a, &mut page, Access::ForceRead).is_ok_and(|n| n == PAGE as usize)
                {
                    w.at(off + (a - s.start), &page);
                }
                a += PAGE;
            }
        }
        off += n;
    }
    // Holes at the end still count: size the file (unless cut short).
    if w.ok && !w.cut {
        let _ = w.f.node.truncate(total);
    }
    true
}

/// What a mapping contributes, as Linux's vma_dump_size with the
/// coredump_filter bits (MMF_DUMP_*): anonymous private, anonymous shared,
/// file private, file shared, ELF headers. A mapping with anonymous memory
/// of its own (written) counts as anonymous private.
fn dump_fill(v: &crate::mm::vm::Vma, filter: u32) -> Fill {
    use crate::mm::vm::{VM_DONTDUMP, VM_SPECIAL};
    let bit = |b: u32| filter & (1 << b) != 0;
    if v.vm & VM_SPECIAL != 0 {
        return if v.prot & PROT_READ != 0 {
            Fill::Present
        } else {
            Fill::None
        };
    }
    if v.vm & VM_DONTDUMP != 0 {
        return Fill::None;
    }
    if v.shared() {
        // Shared anonymous memory is an unlinked file (MAP_SHARED|
        // MAP_ANONYMOUS, memfd, SysV shm): read through it.
        let anon = v.file.as_ref().is_some_and(|f| f.stat().nlink == 0);
        return if bit(if anon { 1 } else { 3 }) {
            Fill::All
        } else {
            Fill::None
        };
    }
    if v.anon != 0 && bit(0) {
        return if v.file.is_none() {
            Fill::Present
        } else {
            Fill::All
        };
    }
    let Some(f) = &v.file else { return Fill::None };
    if bit(2) {
        return Fill::All;
    }
    // The first page of an ELF file, to tell what was mapped.
    if bit(4) && v.offset == 0 && v.prot & PROT_READ != 0 {
        let elf = f.get_page(0).is_ok_and(|p| {
            let p = crate::phys_to_virt(p.addr()) as *const [u8; 4];
            unsafe { *p == *b"\x7fELF" }
        });
        if elf {
            return Fill::Header;
        }
    }
    Fill::None
}

/// NT_FILE: the file-backed mappings.
fn nt_file(mm: &crate::mm::vm::Mm) -> Vec<u8> {
    let m = mm.inner.lock();
    let files: Vec<_> = m.vmas.values().filter(|v| v.file.is_some()).collect();
    let mut b = Vec::new();
    b.extend_from_slice(&(files.len() as u64).to_le_bytes());
    b.extend_from_slice(&PAGE.to_le_bytes());
    for v in &files {
        for x in [v.start, v.end, v.offset / PAGE] {
            b.extend_from_slice(&x.to_le_bytes());
        }
    }
    for v in &files {
        b.extend_from_slice(v.name.as_bytes());
        b.push(0);
    }
    b
}

/// As Linux: remove an old file of that name, then create it afresh
/// (O_EXCL, no symlinks), 0600; it must be a regular file we own.
fn create(name: &str) -> Option<Arc<crate::fd::File>> {
    use crate::fd::*;
    use crate::syscall::fs::{self as sfs, AT_FDCWD};
    if let Ok((dir, _, n)) = sfs::lookup_parent_at(AT_FDCWD, name) {
        if let Ok(c) = dir.lookup(&n) {
            if crate::fs::perm::may_delete(&*dir, &*c).is_ok() {
                let _ = dir.unlink(&n, false);
            }
        }
    }
    let f = sfs::open_node(
        AT_FDCWD,
        name,
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,
        0o600,
    )
    .ok()?;
    let st = f.node.stat();
    let fsuid = current().process.cred.lock().fsuid;
    (st.mode & 0o170000 == 0o100000 && st.nlink == 1 && st.uid == fsuid).then_some(f)
}

/// RLIMIT_CORE charges the bytes written, not file offsets (holes are
/// free), as Linux's dump_emit.
struct Writer {
    f: Arc<crate::fd::File>,
    limit: u64,
    written: u64,
    /// No write error.
    ok: bool,
    /// RLIMIT_CORE reached: the rest is left out.
    cut: bool,
}

impl Writer {
    fn at(&mut self, off: u64, b: &[u8]) {
        if !self.ok || self.cut {
            return;
        }
        // Whole or not at all: a chunk past the budget ends the dump.
        if self.written + b.len() as u64 > self.limit {
            self.cut = true;
            return;
        }
        let n = b.len();
        let mut done = 0;
        while done < n {
            match self.f.node.write_at(off + done as u64, &b[done..n], false) {
                Ok(0) | Err(_) => {
                    self.ok = false;
                    return;
                }
                Ok(k) => done += k,
            }
        }
        self.written += n as u64;
    }
}
