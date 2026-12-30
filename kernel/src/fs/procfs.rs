//! /proc: process and system information.
use super::*;
use crate::sync::SpinLock;

mod cpu_bugs;
pub use cpu_bugs::init as init_cpu_bugs;
pub use cpu_bugs::vulnerabilities as cpu_vulnerabilities;
mod net_sysctl;
pub use net_sysctl::neigh_conf;
mod net_table;
use crate::task::{self, Process};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::ToString;

pub const PROC_DEV: u64 = 3;

fn ino_for(pid: u32, kind: u32, extra: u32) -> u64 {
    0x1000_0000 + ((pid as u64) << 16) + ((kind as u64) << 10) + extra as u64
}

fn now() -> Timespec {
    Timespec::now()
}

fn stat_of(ino: u64, mode: u32, size: u64) -> Stat {
    let t = now();
    Stat {
        dev: PROC_DEV,
        ino,
        mode,
        nlink: 1,
        size,
        atime: t,
        mtime: t,
        ctime: t,
        ..Default::default()
    }
}

/// proc_reg_mmap without a handler returns EIO. The PID and sysctl
/// operations omit mmap (ENODEV). /proc/PID/net entries use proc_reg
/// despite sharing the PID inode range.
pub(super) fn mmap_error(file: &dyn core::any::Any, ino: u64) -> Errno {
    if let Some(s) = file.downcast_ref::<Snapshot>() {
        return if s.src.proc_reg { EIO } else { ENODEV };
    }
    if is_pid_ino(ino)
        || file.is::<Sysctl>()
        || file.is::<NameFile>()
        || file
            .downcast_ref::<CtlFile>()
            .is_some_and(|c| matches!(c.pos, CtlPos::SysNum | CtlPos::SysStr))
    {
        ENODEV
    } else {
        EIO
    }
}

/// A read-only file whose content is generated when opened.
struct GenFile {
    /// A regular proc entry, with Linux's proc_reg_mmap wrapper.
    proc_reg: bool,
    ino: u64,
    /// Permission bits; root's without an `owner`.
    mode: u32,
    owner: Option<Arc<Owner>>,
    polls: Polls,
    /// What an open file tells of.
    changes: Option<Arc<Changes>>,
    genf: Box<dyn Fn() -> Vec<u8> + Send + Sync>,
}

/// The poll operation a file has on Linux.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Polls {
    /// None, or that of all but /proc/PID's (proc_reg_poll).
    AsOthers,
    /// That one, though its number is of /proc/PID.
    Always,
    /// Its own, that says it can be read.
    Reads,
}

/// Whether this is the number of an entry of /proc/PID (pid_ino).
pub fn is_pid_ino(ino: u64) -> bool {
    (0x1000_0000..IRQ_INO).contains(&ino)
}

/// Owner of /proc/PID entries: the process's dump owner (root when not
/// dumpable); root for other files.
fn owned(st: Stat, owner: Option<u32>) -> Stat {
    match owner {
        Some(pid) => {
            let (uid, gid) = dump_owner(pid);
            Stat { uid, gid, ..st }
        }
        None => st,
    }
}

/// The owner of what shows `sel` (task_dump_owner): a 0555 directory is the
/// process's; the rest is root's if it isn't dumpable, or has no memory any
/// more.
fn pid_owned(st: Stat, sel: Sel) -> Stat {
    let (uid, gid) = match sel.process() {
        Some(p) if st.mode == S_IFDIR | 0o555 => {
            let c = *p.cred.lock();
            (c.euid, c.egid)
        }
        Some(_) if sel.thread().is_ok() => dump_owner(sel.pid),
        _ => (0, 0),
    };
    Stat { uid, gid, ..st }
}

/// Who owns an entry of /proc/PID: as when its path was last looked up, also
/// for a file open since before (Linux's pid_revalidate sets it in the inode
/// all share).
struct Owner {
    /// The start of the process, the entry's number, and its type, as those of
    /// high descriptors run into others' numbers.
    key: (u64, u64, u32),
    ids: crate::sync::SpinLock<(u32, u32)>,
}

type Owners = alloc::collections::BTreeMap<(u64, u64, u32), alloc::sync::Weak<Owner>>;
static OWNERS: crate::sync::SpinLock<Owners> = crate::sync::SpinLock::new(Owners::new());

impl Owner {
    /// That of entry `ino` with the type and permissions `mode`, looked up now.
    fn look(sel: Sel, ino: u64, mode: u32) -> Arc<Owner> {
        let st = pid_owned(stat_of(ino, mode, 0), sel);
        let ids = (st.uid, st.gid);
        let key = (sel.start, ino, mode & S_IFMT);
        let new = Arc::new(Owner {
            key,
            ids: crate::sync::SpinLock::new(ids),
        });
        let known = {
            let mut all = OWNERS.lock();
            let known = all.get(&key).and_then(|w| w.upgrade());
            if known.is_none() {
                all.insert(key, Arc::downgrade(&new));
            }
            known
        };
        match known {
            Some(o) => {
                *o.ids.lock() = ids;
                o
            }
            None => new,
        }
    }
    fn of(&self, st: Stat) -> Stat {
        let (uid, gid) = *self.ids.lock();
        Stat { uid, gid, ..st }
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        let mut all = OWNERS.lock();
        // Not the next one's.
        if all
            .get(&self.key)
            .is_some_and(|w| core::ptr::eq(w.as_ptr(), self))
        {
            all.remove(&self.key);
        }
    }
}

/// A generated file for one open: content is produced at open and again
/// on each read from offset 0 (seq_file semantics, for pread/lseek readers like top).
struct Snapshot {
    src: Arc<GenFile>,
    data: crate::sync::SpinLock<Vec<u8>>,
    /// The changes told of.
    seen: core::sync::atomic::AtomicU64,
}

fn copy_out(data: &[u8], off: u64, buf: &mut [u8]) -> usize {
    if off as usize >= data.len() {
        return 0;
    }
    let n = buf.len().min(data.len() - off as usize);
    buf[..n].copy_from_slice(&data[off as usize..off as usize + n]);
    n
}

impl Node for GenFile {
    fn stat(&self) -> Stat {
        let st = stat_of(self.ino, S_IFREG | self.mode, 0);
        match &self.owner {
            Some(o) => o.of(st),
            None => st,
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        let seen = self.changes.as_ref().map_or(0, |c| c.get());
        let data = (self.genf)();
        Ok(Arc::new(Snapshot {
            src: self,
            seen: seen.into(),
            data: crate::sync::SpinLock::new(data),
        }))
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        Ok(copy_out(&(self.genf)(), off, buf))
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

impl Node for Snapshot {
    fn stat(&self) -> Stat {
        self.src.stat()
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        if off == 0 {
            let d = (self.src.genf)();
            *self.data.lock() = d;
        }
        Ok(copy_out(&self.data.lock(), off, buf))
    }
    fn write_at(&self, _off: u64, buf: &[u8], _nb: bool) -> KResult<usize> {
        Ok(buf.len())
    }
    fn poll_heads(&self, f: &mut dyn FnMut(&crate::epoll::PollHead)) {
        if let Some(c) = &self.src.changes {
            f(c.head());
        }
    }
    fn poll(&self) -> u16 {
        if let Some(c) = &self.src.changes
            && c.since(&self.seen)
        {
            return POLL_READ | POLLERR | POLLPRI;
        }
        match self.src.polls {
            Polls::Reads => POLL_READ,
            _ => POLL_READ | POLL_WRITE,
        }
    }
    fn can_poll(&self) -> bool {
        self.src.polls != Polls::AsOthers
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

fn genf(ino: u64, f: impl Fn() -> Vec<u8> + Send + Sync + 'static) -> Arc<dyn Node> {
    gen_with(ino, Polls::AsOthers, f)
}

/// A generated read-only /proc/sys entry.
fn sys_readonly(ino: u64, f: impl Fn() -> Vec<u8> + Send + Sync + 'static) -> Arc<dyn Node> {
    plain_file(ino, 0o444, f)
}

/// `genf`, `polls` as in `GenFile`.
fn gen_with(
    ino: u64,
    polls: Polls,
    f: impl Fn() -> Vec<u8> + Send + Sync + 'static,
) -> Arc<dyn Node> {
    Arc::new(GenFile {
        proc_reg: true,
        ino,
        polls,
        mode: 0o444,
        changes: None,
        owner: None,
        genf: Box::new(f),
    })
}

/// A CtlFile getter that cannot fail.
fn ok(
    f: impl Fn() -> Vec<u8> + Send + Sync + 'static,
) -> impl Fn() -> KResult<Vec<u8>> + Send + Sync + 'static {
    move || Ok(f())
}

/// A generated /proc/PID file with permission bits `mode`.
fn pidf(ino: u64, mode: u32, f: impl Fn() -> Vec<u8> + Send + Sync + 'static) -> Arc<dyn Node> {
    plain_file(ino, mode, f)
}

/// A generated file without the proc_reg operations.
fn plain_file(
    ino: u64,
    mode: u32,
    f: impl Fn() -> Vec<u8> + Send + Sync + 'static,
) -> Arc<dyn Node> {
    Arc::new(GenFile {
        proc_reg: false,
        ino,
        polls: Polls::AsOthers,
        mode,
        changes: None,
        owner: None,
        genf: Box::new(f),
    })
}

/// A writable control file (/proc/<pid>/uid_map, ...): reads generate the
/// content, writes go to `put(offset, bytes)`. Owned by `owner()`.
/// A root-writable integer sysctl: `f(Some(v))` sets, `f(None)` reads.
fn perf_ctl(ino: u64, f: fn(Option<i64>) -> KResult<i64>) -> Arc<dyn Node> {
    Arc::new(CtlFile {
        ino,
        pos: CtlPos::SysNum,
        mode: 0o644,
        owner: Box::new(|| (0, 0)),
        get: Arc::new(move || Ok(format!("{}\n", f(None).unwrap_or(0)).into_bytes())),
        put: Box::new(move |_, b| {
            let s = core::str::from_utf8(b).map_err(|_| EINVAL)?;
            let v: i64 = s.trim().parse().map_err(|_| EINVAL)?;
            f(Some(v))?;
            Ok(b.len())
        }),
    })
}

/// perf_ctl for a closure (one that captures).
fn perf_ctl_dyn(
    ino: u64,
    f: impl Fn(Option<i64>) -> KResult<i64> + Send + Sync + 'static,
) -> Arc<dyn Node> {
    let f = alloc::sync::Arc::new(f);
    let g = f.clone();
    Arc::new(CtlFile {
        ino,
        pos: CtlPos::SysNum,
        mode: 0o644,
        owner: Box::new(|| (0, 0)),
        get: Arc::new(move || Ok(format!("{}\n", f(None).unwrap_or(0)).into_bytes())),
        put: Box::new(move |_, b| {
            let s = core::str::from_utf8(b).map_err(|_| EINVAL)?;
            let v: i64 = s.trim().parse().map_err(|_| EINVAL)?;
            g(Some(v))?;
            Ok(b.len())
        }),
    })
}

/// A root-writable entry that keeps what is written: up to `n` integers
/// (tab-separated when shown), `def` until then.
fn stored_ctl(ino: u64, key: &'static str, def: &'static str, n: usize) -> Arc<dyn Node> {
    Arc::new(CtlFile {
        ino,
        pos: CtlPos::SysNum,
        mode: 0o644,
        owner: Box::new(|| (0, 0)),
        get: Arc::new(move || {
            let v = STORED
                .lock()
                .get(key)
                .cloned()
                .unwrap_or_else(|| def.to_string());
            Ok(format!("{v}\n").into_bytes())
        }),
        put: Box::new(move |_, b| {
            let t = core::str::from_utf8(b).map_err(|_| EINVAL)?;
            let vals: Vec<&str> = t.split_whitespace().collect();
            if vals.is_empty() || vals.len() > n || vals.iter().any(|x| x.parse::<i64>().is_err()) {
                return Err(EINVAL);
            }
            // Fields not written keep their value (proc_dointvec).
            let cur = STORED
                .lock()
                .get(key)
                .cloned()
                .unwrap_or_else(|| def.to_string());
            let mut out: Vec<String> = cur.split_whitespace().map(String::from).collect();
            for (i, v) in vals.iter().enumerate() {
                out[i] = v.to_string();
            }
            STORED.lock().insert(key, out.join("\t"));
            Ok(b.len())
        }),
    })
}

static STORED: crate::sync::SpinLock<alloc::collections::BTreeMap<&'static str, String>> =
    crate::sync::SpinLock::new(alloc::collections::BTreeMap::new());

fn u64_ctl(a: &core::sync::atomic::AtomicU64, v: Option<i64>, lo: i64, hi: i64) -> KResult<i64> {
    if let Some(v) = v {
        if v < lo || v > hi {
            return Err(EINVAL);
        }
        a.store(v as u64, core::sync::atomic::Ordering::Relaxed);
    }
    Ok(a.load(core::sync::atomic::Ordering::Relaxed) as i64)
}

/// How a control file treats the file position on writes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CtlPos {
    /// pread works, pwrite is ESPIPE, as Linux's /proc/PID/uid_map,
    /// setgroups, timens_offsets and comm.
    Stream,
    /// pwrite allowed, the position ignored (/proc/PID/oom_score_adj).
    Ignore,
    /// A /proc/sys number entry (proc_dointvec ...): pwrite allowed, a
    /// write past 0 ignored (sysctl_pos).
    SysNum,
    /// A /proc/sys string entry (proc_dostring): pwrite allowed, a write
    /// from its position (sysctl_pos).
    SysStr,
}

struct CtlFile {
    ino: u64,
    pos: CtlPos,
    mode: u32,
    owner: Box<dyn Fn() -> (u32, u32) + Send + Sync>,
    get: Arc<dyn Fn() -> KResult<Vec<u8>> + Send + Sync>,
    put: Box<dyn Fn(u64, &[u8]) -> KResult<usize> + Send + Sync>,
}

impl Node for CtlFile {
    fn stat(&self) -> Stat {
        let (uid, gid) = (self.owner)();
        Stat {
            uid,
            gid,
            ..stat_of(self.ino, S_IFREG | self.mode, 0)
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        Ok(copy_out(&(self.get)()?, off, buf))
    }
    fn write_at(&self, off: u64, buf: &[u8], _nb: bool) -> KResult<usize> {
        if matches!(self.pos, CtlPos::SysNum | CtlPos::SysStr) {
            return match sysctl_pos(off, buf, self.pos == CtlPos::SysStr, &*self.get)? {
                Some(b) => (self.put)(0, &b).map(|_| buf.len()),
                None => Ok(buf.len()),
            };
        }
        (self.put)(off, buf)
    }
    /// O_TRUNC is ignored, as on Linux.
    fn truncate(&self, _len: u64) -> KResult<()> {
        Ok(())
    }
    fn no_pwrite(&self) -> bool {
        self.pos == CtlPos::Stream
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// The host's or domain's name, that tells when one changes (proc_sys_poll).
struct NameFile {
    file: Arc<CtlFile>,
    changes: &'static Changes,
    seen: core::sync::atomic::AtomicU64,
}

fn name_file(domain: bool, file: CtlFile) -> Arc<dyn Node> {
    Arc::new(NameFile {
        file: Arc::new(file),
        changes: &crate::ns::NAME_CHANGES[domain as usize],
        seen: 0.into(),
    })
}

impl Node for NameFile {
    fn stat(&self) -> Stat {
        self.file.stat()
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(Arc::new(NameFile {
            file: self.file.clone(),
            changes: self.changes,
            seen: self.changes.get().into(),
        }))
    }
    fn read_at(&self, off: u64, buf: &mut [u8], nb: bool) -> KResult<usize> {
        self.file.read_at(off, buf, nb)
    }
    fn write_at(&self, off: u64, buf: &[u8], nb: bool) -> KResult<usize> {
        self.file.write_at(off, buf, nb)
    }
    fn truncate(&self, len: u64) -> KResult<()> {
        self.file.truncate(len)
    }
    fn poll_heads(&self, f: &mut dyn FnMut(&crate::epoll::PollHead)) {
        f(self.changes.head())
    }
    fn poll(&self) -> u16 {
        match self.changes.since(&self.seen) {
            true => POLL_READ | POLLERR | POLLPRI,
            false => POLL_READ | POLL_WRITE,
        }
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

fn map_kind(name: &str) -> usize {
    match name {
        "gid_map" => crate::userns::GID,
        "projid_map" => crate::userns::PROJID,
        _ => crate::userns::UID,
    }
}

/// /proc/<pid>/{uid,gid,projid}_map and setgroups for `pid`'s user namespace.
fn userns_file(sel: Sel, ino: u64, name: &'static str) -> Arc<dyn Node> {
    Arc::new(UserNsFile {
        sel,
        ino,
        name,
        own: Owner::look(sel, ino, S_IFREG | 0o644),
    })
}

/// Opened, it stays with the user namespace the process had then.
struct UserNsFile {
    sel: Sel,
    ino: u64,
    own: Arc<Owner>,
    name: &'static str,
}

impl UserNsFile {
    fn pinned(&self) -> KResult<Arc<CtlFile>> {
        let (own, name) = (self.own.clone(), self.name);
        let ns = self
            .sel
            .process()
            .map(|p| p.ns.lock().user.clone())
            .ok_or(EINVAL)?;
        let shown = ns.clone();
        Ok(Arc::new(CtlFile {
            ino: self.ino,
            pos: CtlPos::Stream,
            mode: 0o644,
            owner: Box::new(move || *own.ids.lock()),
            get: Arc::new(ok(move || match name {
                "setgroups" => shown.show_setgroups().as_bytes().to_vec(),
                _ => shown
                    .show_map(map_kind(name), &crate::userns::current())
                    .into_bytes(),
            })),
            put: Box::new(move |off, buf| match name {
                "setgroups" => ns.write_setgroups(off, buf),
                _ => ns.write_map(map_kind(name), off, buf),
            }),
        }))
    }
}

impl Node for UserNsFile {
    fn stat(&self) -> Stat {
        self.own.of(stat_of(self.ino, S_IFREG | 0o644, 0))
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self.pinned()?)
    }
    fn read_at(&self, off: u64, buf: &mut [u8], nb: bool) -> KResult<usize> {
        self.pinned()?.read_at(off, buf, nb)
    }
    /// O_TRUNC is ignored, as on Linux.
    fn truncate(&self, _len: u64) -> KResult<()> {
        Ok(())
    }
    fn no_pwrite(&self) -> bool {
        true
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// Owner of a process's sensitive files: its effective ids, or while it is not
/// dumpable, root of the namespace its program was started in (Linux
/// task_dump_owner).
fn dump_owner(pid: u32) -> (u32, u32) {
    let Some(p) = task::find_process(pid) else {
        return (0, 0);
    };
    let l = p.mem_attrs();
    if l.dumpable.load(core::sync::atomic::Ordering::Acquire) {
        let c = *p.cred.lock();
        return (c.euid, c.egid);
    }
    let root = |gid| l.ns.down(0, gid).unwrap_or(0);
    (root(false), root(true))
}

/// /proc/<pid>/mem: the address space as a file; /proc/<pid>/auxv: its
/// auxiliary vector; /proc/<pid>/environ. They need ptrace read access,
/// checked at open; the address space is the one at open time, empty once
/// nobody runs in it (the auxiliary vector stays).
struct MemFile {
    ino: u64,
    own: Arc<Owner>,
    sel: Sel,
    what: MemPart,
    mm: Option<alloc::sync::Weak<crate::mm::vm::Mm>>,
    kept_auxv: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MemPart {
    All,
    Auxv,
    Environ,
}

impl Node for MemFile {
    fn stat(&self) -> Stat {
        let mode = match self.what {
            MemPart::All => 0o600,
            _ => 0o400,
        };
        self.own.of(stat_of(self.ino, S_IFREG | mode, 0))
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        let mm = self.sel.memory()?;
        let kept_auxv = match self.what {
            MemPart::Auxv => mm.inner.lock().auxv.clone(),
            _ => Vec::new(),
        };
        Ok(Arc::new(MemFile {
            ino: self.ino,
            own: self.own.clone(),
            sel: self.sel,
            what: self.what,
            mm: Some(Arc::downgrade(&mm)),
            kept_auxv,
        }))
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        let mm = self.mm.as_ref().ok_or(EIO)?.upgrade();
        if self.what == MemPart::Environ {
            let v = mm.map(|m| cmdline_of(&m, true)).unwrap_or_default();
            return Ok(copy_out(&v, off, buf));
        }
        if self.what == MemPart::Auxv {
            let mut v = match mm {
                Some(m) => m.inner.lock().auxv.clone(),
                None => self.kept_auxv.clone(),
            };
            // Up to and including AT_NULL.
            if let Some(i) = v.chunks(16).position(|e| e[..8] == [0; 8]) {
                v.truncate((i + 1) * 16);
            }
            let s = (off as usize).min(v.len());
            let n = buf.len().min(v.len() - s);
            buf[..n].copy_from_slice(&v[s..s + n]);
            return Ok(n);
        }
        self.access(off, buf, task::ptrace::Access::ForceRead)
    }
    fn write_at(&self, off: u64, buf: &[u8], _nb: bool) -> KResult<usize> {
        if self.what != MemPart::All {
            return Err(EINVAL);
        }
        let mut b = buf.to_vec();
        self.access(off, &mut b, task::ptrace::Access::Force)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

impl MemFile {
    fn access(&self, off: u64, buf: &mut [u8], how: task::ptrace::Access) -> KResult<usize> {
        let mm = self.mm.as_ref().ok_or(EIO)?.upgrade();
        let Some(mm) = mm.filter(|_| !buf.is_empty()) else {
            return Ok(0);
        };
        task::ptrace::access_mm(&mm, off, buf, how).map_err(|_| EIO)
    }
}

/// /proc/PID/pagemap: a 64-bit entry per virtual page (Linux's layout:
/// present 63, file or shared-anonymous 61, exclusively mapped 56,
/// soft-dirty 55, PFN 0-54 for CAP_SYS_ADMIN openers).
struct Pagemap {
    ino: u64,
    own: Arc<Owner>,
    sel: Sel,
    mm: Option<alloc::sync::Weak<crate::mm::vm::Mm>>,
    show_pfn: bool,
}

/// Linux's x86-64 TASK_SIZE: pagemap ends there.
const TASK_SIZE: u64 = 0x7fff_ffff_f000;

impl Node for Pagemap {
    fn stat(&self) -> Stat {
        self.own.of(stat_of(self.ino, S_IFREG | 0o400, 0))
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(Arc::new(Pagemap {
            ino: self.ino,
            own: self.own.clone(),
            sel: self.sel,
            mm: Some(Arc::downgrade(&self.sel.memory()?)),
            show_pfn: task::cred::capable(task::cred::CAP_SYS_ADMIN),
        }))
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        if !off.is_multiple_of(8) || !buf.len().is_multiple_of(8) {
            return Err(EINVAL);
        }
        let Some(mm) = self.mm.as_ref().ok_or(EIO)?.upgrade() else {
            return Ok(0);
        };
        let start = (off / 8).saturating_mul(4096).min(TASK_SIZE);
        let n = (buf.len() / 8).min(((TASK_SIZE - start) / 4096) as usize);
        let m = mm.inner.lock();
        for k in 0..n {
            let va = start + k as u64 * 4096;
            let e = pagemap_entry(&m, va, self.show_pfn);
            buf[k * 8..k * 8 + 8].copy_from_slice(&e.to_le_bytes());
        }
        Ok(n * 8)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

fn pagemap_entry(m: &crate::mm::vm::MmInner, va: u64, show_pfn: bool) -> u64 {
    use crate::mm::{frame, paging, vm};
    const PRESENT: u64 = 1 << 63;
    const FILE: u64 = 1 << 61;
    const EXCLUSIVE: u64 = 1 << 56;
    const SOFT_DIRTY: u64 = 1 << 55;
    let Some(v) = m.find(va) else {
        return 0;
    };
    // As a swap entry (31: a marker) with the guard marker's value.
    const GUARD: u64 = 1 << 62 | 1 << 58;
    let vma_sd = if v.vm & vm::VM_SOFTDIRTY != 0 {
        SOFT_DIRTY
    } else {
        0
    };
    if m.guarded(va) {
        return vma_sd | GUARD | if show_pfn { 4 << 5 | 31 } else { 0 };
    }
    let Some(e) = paging::get_pte(m.root, va) else {
        return vma_sd;
    };
    let fp = e & paging::ADDR_MASK;
    let mut r = PRESENT | vma_sd;
    if e & vm::SD != 0 {
        r |= SOFT_DIRTY;
    }
    if show_pfn {
        r |= fp >> 12;
    }
    // The zero page is no one's page (vm_normal_page is NULL).
    if frame::is_zero(fp) {
        return r;
    }
    // A page of the file (or shared anonymous memory), not a private copy;
    // the page cache's own reference isn't a mapping.
    let cached = v.file.as_ref().is_some_and(|f| {
        f.get_page((v.offset + (va - v.start)) / 4096)
            .is_ok_and(|p| p.addr() == fp)
    });
    if cached || (v.file.is_none() && v.shared()) {
        r |= FILE;
    }
    if (frame::refcount(fp) as u64).saturating_sub(cached as u64) == 1 {
        r |= EXCLUSIVE;
    }
    r
}

/// /proc/PID/clear_refs: 1-3 clear accessed bits, 4 soft-dirty state,
/// 5 resets VmHWM.
fn clear_refs_file(sel: Sel, ino: u64, mode: u32) -> Arc<dyn Node> {
    ctl(
        sel.pid,
        ino,
        mode,
        || Err(EINVAL),
        move |_off, buf| {
            let what = kstrtou32(buf, 10)?;
            if !(1..=5).contains(&what) {
                return Err(EINVAL);
            }
            let t = sel.thread().map_err(|_| ESRCH)?;
            let mm = t.mm();
            if what == 5 {
                let kb = task::acct::rss_pages(&mm) * 4;
                t.process
                    .hwm_kb
                    .store(kb, core::sync::atomic::Ordering::Relaxed);
            } else {
                mm.inner.lock().clear_refs(what);
            }
            Ok(buf.len())
        },
    )
}

/// map_files entry names: "start-end" in hex without leading zeros.
fn parse_range(name: &str) -> Option<(u64, u64)> {
    let (a, b) = name.split_once('-')?;
    let hex = |s: &str| {
        if s.is_empty() || (s.len() > 1 && s.starts_with('0')) {
            return None;
        }
        u64::from_str_radix(s, 16).ok()
    };
    Some((hex(a)?, hex(b)?))
}

/// /proc/PID/map_files: a link per file-backed mapping, named by its
/// range, to the mapped file.
fn map_files_dir(sel: Sel) -> Arc<dyn Node> {
    let memory = move || {
        sel.memory()
            .map_err(|e| if e == ESRCH { ENOENT } else { e })
    };
    Arc::new(Dir {
        order: DirOrder::List,
        ino: sel.ino(9, 0),
        mode: 0o500,
        owner: Some(sel.pid),

        count_subdirs: false,
        self_access: true,
        sized: false,
        parent: None,
        own: None,
        of: Some((sel, Held::Empty)),
        root: None,
        list: Arc::new(move || {
            let Ok(mm) = memory() else {
                return Vec::new();
            };
            let m = mm.inner.lock();
            m.vmas
                .values()
                .filter(|v| v.file.is_some())
                .map(|v| (format!("{:x}-{:x}", v.start, v.end), Kind::Symlink))
                .collect()
        }),
        get: Arc::new(move |name| {
            let mm = memory()?;
            let (start, end) = parse_range(name).ok_or(ENOENT)?;
            let own = Owner::look(sel, sel.ino(10, (start >> 12) as u32), S_IFLNK);
            let m = mm.inner.lock();
            let v = m
                .vmas
                .get(&start)
                .filter(|v| v.end == end && v.file.is_some())
                .ok_or(ENOENT)?;
            let node = v.file.clone().unwrap();
            let mut target = if v.name.is_empty() {
                String::from("/dev/zero")
            } else {
                v.live.as_ref().map_or_else(|| v.name.clone(), |l| l.get())
            };
            let gone = v.live.as_ref().is_some_and(|l| l.deleted());
            if (gone || node.stat().nlink == 0) && !target.ends_with(" (deleted)") {
                target += " (deleted)";
            }
            let mode = (if v.fmode & 1 != 0 { 0o400 } else { 0 })
                | if v.fmode & 2 != 0 { 0o200 } else { 0 };
            Ok(Arc::new(MapFileLink {
                ino: sel.ino(10, (start >> 12) as u32),
                own,
                mode,
                target,
                node,
                mnt: v
                    .live
                    .as_ref()
                    .map_or_else(super::path::MntFlags::internal, |l| l.mnt()),
            }) as Arc<dyn Node>)
        }),
    })
}

struct MapFileLink {
    ino: u64,
    own: Arc<Owner>,
    mode: u32,
    target: String,
    node: Arc<dyn Node>,
    mnt: Arc<super::path::MntFlags>,
}

impl Node for MapFileLink {
    fn stat(&self) -> Stat {
        self.own.of(stat_of(self.ino, S_IFLNK | self.mode, 0))
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn readlink(&self) -> KResult<String> {
        Ok(self.target.clone())
    }
    fn magic_link(&self) -> Option<super::MagicTarget> {
        Some((self.node.clone(), self.target.clone(), self.mnt.clone()))
    }
    /// Following the link (proc_map_files_get_link) needs CAP_SYS_ADMIN
    /// or CAP_CHECKPOINT_RESTORE.
    fn follow_error(&self) -> Option<Errno> {
        let ok = task::cred::capable(task::cred::CAP_SYS_ADMIN)
            || task::cred::capable(task::cred::CAP_CHECKPOINT_RESTORE);
        (!ok).then_some(EPERM)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// /proc/<pid>/timens_offsets: the process's time namespace for children.
fn timens_file(sel: Sel, ino: u64) -> Arc<dyn Node> {
    let pid = sel.pid;
    let ns_of = move || live_ns(sel).map(|n| n.time_children).ok_or(ESRCH);
    Arc::new(CtlFile {
        ino,
        pos: CtlPos::Stream,
        mode: 0o644,
        owner: Box::new(move || dump_owner(pid)),
        get: Arc::new(ok(move || {
            ns_of()
                .map(|n| n.show_offsets().into_bytes())
                .unwrap_or_default()
        })),
        put: Box::new(move |off, buf| ns_of()?.write_offsets(off, buf)),
    })
}

/// /proc/<pid>/oom_score_adj (and the legacy oom_adj, -17..15): lowering
/// it below the floor needs CAP_SYS_RESOURCE, which also lowers the floor.
fn oom_adj_file(pid: u32, ino: u64, legacy: bool) -> Arc<dyn Node> {
    use crate::oom::{OOM_SCORE_ADJ_MAX as MAX, OOM_SCORE_ADJ_MIN as MIN};
    use core::sync::atomic::Ordering::Relaxed;
    Arc::new(CtlFile {
        ino,
        pos: CtlPos::Ignore,
        mode: 0o644,
        owner: Box::new(move || dump_owner(pid)),
        get: Arc::new(ok(move || {
            let Some(p) = task::find_process(pid) else {
                return Vec::new();
            };
            let a = p.oom_score_adj.load(Relaxed);
            let v = match (legacy, a) {
                (false, _) => a,
                (true, MAX) => 15,
                (true, _) => a * 17 / 1000,
            };
            format!("{v}\n").into_bytes()
        })),
        put: Box::new(move |_off, buf| {
            let p = task::find_process(pid).ok_or(ESRCH)?;
            let s = core::str::from_utf8(buf).map_err(|_| EINVAL)?;
            let v: i32 = s.trim().parse().map_err(|_| EINVAL)?;
            let v = if legacy {
                match v {
                    -17 => MIN,
                    15 => MAX,
                    -16..=14 => v * 1000 / 17,
                    _ => return Err(EINVAL),
                }
            } else if (MIN..=MAX).contains(&v) {
                v
            } else {
                return Err(EINVAL);
            };
            let privileged = crate::task::cred::capable(24); // CAP_SYS_RESOURCE
            let _one = task::OOM_ADJ.lock();
            if v < p.oom_score_adj_min.load(Relaxed) && !privileged {
                return Err(EACCES);
            }
            let set = |p: &Process| {
                p.oom_score_adj.store(v, Relaxed);
                if privileged && !legacy {
                    p.oom_score_adj_min.store(v, Relaxed);
                }
            };
            set(&p);
            // And all that share its memory, but for a vfork child, which is
            // about to exec, and one that has ended.
            let shares = |p: &Process| {
                let threads = p.threads.lock();
                threads.first().is_some_and(|t| t.vfork_done.load(Relaxed))
            };
            if shares(&p) {
                let attrs = p.mem_attrs();
                for q in task::all_processes() {
                    if q.pid != 1 && Arc::ptr_eq(&attrs, &q.mem_attrs()) && shares(&q) {
                        set(&q);
                    }
                }
            }
            Ok(buf.len())
        }),
    })
}

/// Symlink with computed target; optionally a magic link to an object.
struct Link {
    ino: u64,
    /// Whose it is, in /proc/PID: reading or following it needs access to the
    /// process, whatever the owner of the directory it is in.
    of: Option<(Sel, Arc<Owner>)>,
    target: Box<dyn Fn() -> KResult<String> + Send + Sync>,
    magic: Option<Box<dyn Fn() -> Option<super::MagicTarget> + Send + Sync>>,
}

impl Node for Link {
    fn stat(&self) -> Stat {
        let st = stat_of(self.ino, S_IFLNK | 0o777, 0);
        match &self.of {
            Some((_, o)) => o.of(st),
            None => st,
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn follow_error(&self) -> Option<Errno> {
        let (sel, _) = self.of.as_ref()?;
        (!sel.may_look()).then_some(EACCES)
    }
    fn readlink(&self) -> KResult<String> {
        if let Some(e) = self.follow_error() {
            return Err(e);
        }
        (self.target)()
    }
    fn magic_link(&self) -> Option<super::MagicTarget> {
        self.magic.as_ref().and_then(|m| m())
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// Directory with a fixed set of child constructors.
#[derive(Clone)]
struct Dir {
    ino: u64,
    /// Permission bits (0o555 for most) and, for /proc/PID ones, the pid
    /// whose dump owner owns it.
    mode: u32,
    owner: Option<u32>,
    /// nlink is 2 + the subdirectories (/proc, /proc/PID, task, net), as
    /// Linux; else 2.
    count_subdirs: bool,
    /// The process itself may always enter it (fd, map_files; Linux
    /// proc_fd_permission), even when not dumpable.
    self_access: bool,
    /// stat(2) shows the number of entries as its size (/proc/PID/fd).
    sized: bool,
    /// The directory it was looked up in (`lookup` fills it in), so that ".."
    /// stays in the same mount, with its options.
    parent: Option<Arc<dyn Node>>,
    /// Its owner if that is only looked at with its path (fd, task, not
    /// /proc/PID; `lookup` fills it in).
    own: Option<Arc<Owner>>,
    /// What it shows, if that can end while the directory is open.
    of: Option<(Sel, Held)>,
    /// The root of a mount: itself, as INSTANCES knows it by its address.
    root: Option<alloc::sync::Weak<Dir>>,
    list: Arc<dyn Fn() -> Vec<(String, Kind)> + Send + Sync>,
    get: Arc<dyn Fn(&str) -> KResult<Arc<dyn Node>> + Send + Sync>,
    order: DirOrder,
}

/// The process an open /proc/PID (or /proc/TID, with that thread's number)
/// stands for in pidfd_send_signal: None if it isn't one, Some(None) once it
/// was waited for.
pub fn signalled(n: &dyn Node) -> Option<Option<(Arc<Process>, u32)>> {
    match n.as_any().downcast_ref::<Dir>()?.of {
        Some((sel, Held::Process)) => Some(
            sel.process()
                .filter(|_| sel.there())
                .map(|p| (p, sel.tid.unwrap_or(sel.pid))),
        ),
        _ => None,
    }
}

/// How an open directory is once the process or thread it shows has ended: it
/// lists nothing and has no entries (ENOENT).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Held {
    /// No more than that (attr, ns, map_files, /proc/PID/task/TID).
    Empty,
    /// Nor can it be entered (task).
    Closed,
    /// So too, and entering it needs access to the process (fdinfo).
    Infos,
    /// So too /proc/PID, which can be signalled through (pidfd_send_signal).
    Process,
    /// It has no stat (fd).
    Fds,
    /// Listing it is EINVAL, a zombie's too (net).
    Net,
}

/// How a procfs directory lists (getdents order).
#[derive(Clone, Copy, PartialEq, Eq)]
enum DirOrder {
    /// By name (sysctl tables).
    Name,
    /// As `list` gives them (PID tables, descriptors, tasks).
    List,
    /// By name length, then name (proc_dir_entry trees: /proc/net).
    LenName,
}

impl Dir {
    /// Linux's fd, fdinfo, map_files, task and net; the others' stat asks for
    /// the process's (pid_getattr).
    fn kept_owner(&self) -> Option<Arc<Owner>> {
        let (sel, held) = self.of?;
        let kept = matches!(held, Held::Fds | Held::Closed | Held::Infos | Held::Net)
            || self.mode == 0o500;
        kept.then(|| Owner::look(sel, self.ino, S_IFDIR | self.mode))
    }
    fn itself(&self) -> Arc<dyn Node> {
        match self.root.as_ref().and_then(|w| w.upgrade()) {
            Some(r) => r,
            None => Arc::new(self.clone()),
        }
    }
}

impl Node for Dir {
    fn held(&self, enter: bool) -> KResult<()> {
        match self.of {
            Some((_, Held::Empty | Held::Net)) | None => Ok(()),
            Some((sel, Held::Infos)) if enter && sel.there() && !sel.may_look() => Err(EACCES),
            Some((sel, _)) if sel.there() => Ok(()),
            Some((_, Held::Closed | Held::Infos | Held::Process)) if enter => Err(ESRCH),
            Some((_, Held::Fds)) if !enter => Err(ENOENT),
            _ => Ok(()),
        }
    }
    fn own_access(&self) -> bool {
        self.self_access && self.owner == Some(task::current().process.pid)
    }
    fn shown_size(&self) -> Option<u64> {
        self.sized.then(|| (self.list)().len() as u64)
    }
    fn stat(&self) -> Stat {
        let subdirs = if self.count_subdirs {
            (self.list)()
                .iter()
                .filter(|(_, k)| *k == Kind::Dir)
                .count()
        } else {
            0
        };
        let st = Stat {
            nlink: 2 + subdirs as u32,
            ..stat_of(self.ino, S_IFDIR | self.mode, 0)
        };
        match (&self.own, self.of) {
            (Some(o), _) => o.of(st),
            (None, Some((sel, _))) => pid_owned(st, sel),
            (None, None) => owned(st, self.owner),
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn lookup(&self, name: &str) -> KResult<Arc<dyn Node>> {
        match name {
            "." | "" => Err(ENOENT), // handled by path walk
            ".." => Ok(match &self.parent {
                Some(p) => p.clone(),
                None => self.itself(),
            }),
            _ => {
                if self.of.as_ref().is_some_and(|(sel, _)| !sel.there()) {
                    return Err(ENOENT);
                }
                let n = (self.get)(name)?;
                match n.as_any().downcast_ref::<Dir>() {
                    Some(d) => Ok(Arc::new(Dir {
                        parent: Some(self.itself()),
                        own: d.kept_owner(),
                        ..d.clone()
                    })),
                    _ => Ok(n),
                }
            }
        }
    }
    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        match self.of {
            Some((sel, Held::Net)) if !sel.there() || live_ns(sel).is_none() => {
                return Err(EINVAL);
            }
            Some((sel, _)) if !sel.there() => return Err(ENOENT),
            _ => {}
        }
        let mut l = (self.list)();
        match self.order {
            DirOrder::Name => l.sort_by(|a, b| a.0.cmp(&b.0)),
            DirOrder::LenName => l.sort_by(|a, b| (a.0.len(), &a.0).cmp(&(b.0.len(), &b.0))),
            DirOrder::List => {}
        }
        // Each name once, in its first place.
        let mut seen = alloc::collections::BTreeSet::new();
        l.retain(|e| seen.insert(e.0.clone()));
        Ok(l.into_iter()
            .enumerate()
            .map(|(i, (name, kind))| DirEntry {
                cookie: match self.order {
                    DirOrder::List => list_cookie(&name, i),
                    _ => i as u64 + 1,
                },
                name,
                ino: self.ino + 1 + i as u64,
                kind,
            })
            .collect())
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

fn file_desc(f: &crate::fd::File) -> String {
    if !f.path.is_empty() {
        let mut p = path::display_path(&f.cur_path());
        // An open file whose entry (or last name) is gone.
        let gone = f.unlinked() || (f.node.kind() == Kind::File && f.node.stat().nlink == 0);
        if gone && !p.ends_with(" (deleted)") {
            p += " (deleted)";
        }
        return p;
    }
    let st = f.node.stat();
    match f.node.kind() {
        Kind::Fifo => format!("pipe:[{}]", st.ino),
        Kind::Socket => format!("socket:[{}]", st.ino),
        _ => format!("anon_inode:[{}]", st.ino),
    }
}

/// What a per-process directory shows: /proc/PID (`tid` None: the process,
/// through its main thread) or /proc/PID/task/TID (that thread). `whole`:
/// /proc/TID of another thread than the first, the process seen by it.
#[derive(Clone, Copy)]
struct Sel {
    pid: u32,
    tid: Option<u32>,
    whole: bool,
    /// The start of the process, as its number may be another's later.
    start: u64,
}

impl Sel {
    /// Whether the caller may look into it (PTRACE_MODE_READ_FSCREDS). Of what
    /// is gone nothing is told: what asks must not hold on to what it shows.
    fn may_look(&self) -> bool {
        self.process()
            .is_none_or(|p| task::cred::may_look(&task::current().process, &p))
    }
    /// What `take` gets of it, if the caller may look into it, also in the
    /// middle of an exec (`cred::access_to`). None: it may not.
    fn access<T>(&self, mut take: impl FnMut() -> T) -> KResult<Option<T>> {
        match self.process() {
            Some(p) => task::cred::access_to(&p, task::cred::may_look, take),
            None => Ok(Some(take())),
        }
    }
    /// Its memory now, for a file that keeps it.
    fn memory(&self) -> KResult<Arc<crate::mm::vm::Mm>> {
        self.process().ok_or(ESRCH)?;
        let mm = self.access(|| self.thread().map(|t| t.mm()))?;
        mm.ok_or(EACCES)?.map_err(|_| ESRCH)
    }
    /// Under /proc/PID/task.
    fn in_task(&self) -> bool {
        self.tid.is_some() && !self.whole
    }
    fn process(&self) -> Option<Arc<Process>> {
        task::find_process(self.pid).filter(|p| p.start_ns == self.start)
    }
    /// It has not ended: for a process, not been waited for.
    fn there(&self) -> bool {
        match self.tid {
            Some(tid) if tid != self.pid => self.thread().is_ok(),
            _ => self.process().is_some(),
        }
    }
    /// The thread, or what is kept of an ended first one.
    fn facts(&self) -> KResult<task::Facts> {
        if let Ok(t) = self.thread() {
            return Ok(t.facts());
        }
        let kept = self
            .process()
            .filter(|_| self.tid.is_none_or(|t| t == self.pid))
            .and_then(|p| p.ended.lock().clone());
        match kept {
            Some(f) => Ok(f),
            // An exec by another thread took the first one's place meanwhile?
            None => self.thread().map(|t| t.facts()).map_err(|_| ESRCH),
        }
    }
    fn thread(&self) -> KResult<Arc<task::Task>> {
        match self.tid {
            None => self.process().and_then(|p| p.first_thread()).ok_or(ENOENT),
            Some(tid) => self
                .process()
                .and_then(|p| p.threads.lock().iter().find(|t| t.tid() == tid).cloned())
                .ok_or(ENOENT),
        }
    }
    /// Thread directories number their entries apart from the process's.
    fn ino(&self, kind: u32, extra: u32) -> u64 {
        match self.tid {
            None => ino_for(self.pid, kind, extra),
            Some(tid) if self.whole => ino_for(tid, kind, extra),
            Some(tid) => ino_for(tid, kind + 16, extra),
        }
    }
}

fn fd_dir(sel: Sel) -> Arc<dyn Node> {
    Arc::new(Dir {
        order: DirOrder::List,
        ino: sel.ino(1, 0),
        mode: 0o500,
        owner: Some(sel.pid),

        count_subdirs: false,
        self_access: true,
        sized: true,
        parent: None,
        own: None,
        of: Some((sel, Held::Fds)),
        root: None,
        list: Arc::new(move || {
            let Ok(t) = sel.thread() else {
                return Vec::new();
            };
            let files = t.files();
            let tbl = files.lock();
            tbl.fds
                .iter()
                .enumerate()
                .filter(|(_, e)| e.is_some())
                .map(|(i, _)| (i.to_string(), Kind::Symlink))
                .collect()
        }),
        get: Arc::new(move |name| {
            let fd: i32 = name.parse().map_err(|_| ENOENT)?;
            // Looked up at each use: the link holds no file, and is that of the
            // one the descriptor is of then.
            let at = move || {
                let files = sel.thread()?.files();
                let f = files.lock().get(fd);
                f.map_err(|_| ENOENT)
            };
            at()?;
            Ok(Arc::new(Link {
                of: Some((sel, Owner::look(sel, sel.ino(2, fd as u32), S_IFLNK))),
                ino: sel.ino(2, fd as u32),
                target: Box::new(move || Ok(file_desc(&*at()?))),
                magic: Some(Box::new(move || {
                    let f = at().ok()?;
                    Some((f.node.clone(), f.cur_path(), f.mnt()))
                })),
            }) as Arc<dyn Node>)
        }),
    })
}

/// /proc/PID/fdinfo: per descriptor, its position, open flags (with
/// O_CLOEXEC from the descriptor), mount, inode and type-specific lines.
fn fdinfo_dir(sel: Sel) -> Arc<dyn Node> {
    Arc::new(Dir {
        order: DirOrder::List,
        ino: sel.ino(1, 1),
        mode: 0o555,
        owner: Some(sel.pid),

        count_subdirs: false,
        self_access: false,
        sized: false,
        parent: None,
        own: None,
        of: Some((sel, Held::Infos)),
        root: None,
        list: Arc::new(move || {
            let Ok(t) = sel.thread() else {
                return Vec::new();
            };
            let files = t.files();
            let tbl = files.lock();
            tbl.fds
                .iter()
                .enumerate()
                .filter(|(_, e)| e.is_some())
                .map(|(i, _)| (i.to_string(), Kind::File))
                .collect()
        }),
        get: Arc::new(move |name| {
            let fd: usize = name.parse().map_err(|_| ENOENT)?;
            // Exists while the descriptor does (looked up again on read).
            let t = sel.thread()?;
            let present = t.files().lock().fds.get(fd).is_some_and(|e| e.is_some());
            if !present {
                return Err(ENOENT);
            }
            let text = move || {
                let files = sel.thread()?.files();
                let (entry, table) = {
                    let tbl = files.lock();
                    (tbl.fds.get(fd).cloned().flatten(), tbl.owner())
                };
                let e = entry.ok_or(ENOENT)?;
                Ok(fdinfo_text(&e.file, e.cloexec, table).into_bytes())
            };
            let ino = sel.ino(7, fd as u32);
            let file = ctl(sel.pid, ino, 0o444, text, |_, _| Err(EINVAL));
            Ok(PidFile::with(
                sel,
                None,
                file,
                true,
                Guard::Open,
                false,
                true,
            ))
        }),
    })
}

/// `table`: the fd table holding it (whose POSIX locks it lists).
fn fdinfo_text(f: &crate::fd::File, cloexec: bool, table: usize) -> String {
    let flags = f.flags() | if cloexec { crate::fd::O_CLOEXEC } else { 0 };
    let m = crate::fs::path::file_mount(&f.path, &f.node);
    alloc::format!(
        "pos:\t{}\nflags:\t0{:o}\nmnt_id:\t{}\nino:\t{}\n{}{}",
        *f.pos.lock(),
        flags,
        m.id,
        f.node.stat().ino,
        crate::fs::locks::fdinfo(f, table),
        f.node.fdinfo()
    )
}

fn cmdline_of(mm: &crate::mm::vm::Mm, env: bool) -> Vec<u8> {
    // Held to the end: the pages may be unmapped otherwise.
    let m = mm.inner.lock();
    let (s, e, root) = if env {
        (m.env_start, m.env_end, m.root)
    } else {
        (m.arg_start, m.arg_end, m.root)
    };
    let byte = |a: u64| {
        crate::mm::paging::translate(root, a).map(|pa| unsafe { *crate::phys_to_virt(pa) })
    };
    if s >= e {
        return Vec::new();
    }
    // setproctitle(): a non-NUL last argument byte means the arguments
    // were rewritten, possibly past their end into the environment; read
    // up to the first NUL (Linux's get_mm_proctitle, one page at most).
    let mut proctitle = false;
    let mut e = e;
    if !env && byte(e - 1).is_some_and(|c| c != 0) {
        proctitle = true;
        if m.env_start == e && m.env_end >= m.env_start {
            e = m.env_end;
        }
        e = e.min(s + 4096);
    }
    let mut out = Vec::new();
    let mut a = s;
    while a < e && out.len() < 65536 {
        match byte(a) {
            Some(c) => {
                out.push(c);
                if proctitle && c == 0 {
                    break;
                }
            }
            None => break,
        }
        a += 1;
    }
    out
}

/// State letter of thread `t` of `p` (the main thread for the process).
fn thread_state(p: &Process, t: Option<&Arc<task::Task>>) -> char {
    if p.zombie.lock().is_some() {
        'Z'
    } else {
        match t {
            Some(t) if t.ptrace.st.lock().stopped => 't',
            Some(t) => match t.state() {
                task::State::Running | task::State::Runnable => 'R',
                task::State::Uninterruptible => 'D',
                task::State::Stopped => 'T',
                _ => 'S',
            },
            None => 'Z',
        }
    }
}

fn state_name(c: char) -> &'static str {
    match c {
        'R' => "R (running)",
        'S' => "S (sleeping)",
        'D' => "D (disk sleep)",
        'T' => "T (stopped)",
        't' => "t (tracing stop)",
        'X' => "X (dead)",
        _ => "Z (zombie)",
    }
}

/// Memory figures of an address space, as /proc/PID/{status,statm,stat}
/// report them (pages unless noted).
#[derive(Default)]
struct MemInfo {
    vsize: u64,
    rss_anon: u64,
    rss_file: u64,
    rss_shmem: u64,
    data: u64,
    stack: u64,
    exec: u64,
    pte_kb: u64,
    /// VM_LOCKED bytes (VmLck).
    locked: u64,
    layout: crate::mm::vm::Layout,
    /// start_brk, arg_start, arg_end, env_start, env_end
    l: [u64; 5],
}

impl MemInfo {
    fn rss(&self) -> u64 {
        self.rss_anon + self.rss_file + self.rss_shmem
    }
    /// VmExe pages: the code range, page-aligned outward.
    fn text(&self) -> u64 {
        let l = &self.layout;
        if l.end_code <= l.start_code {
            return 0;
        }
        ((l.end_code + 4095) & !4095).saturating_sub(l.start_code & !4095) / 4096
    }
}

/// Of the address space of its thread `t`, if that has one still.
fn mem_info(t: Option<&Arc<task::Task>>) -> MemInfo {
    t.map_or_else(MemInfo::default, |t| mem_of(&t.mm()))
}

fn mem_of(mm: &crate::mm::vm::Mm) -> MemInfo {
    let i = mm.inner.lock();
    let mut m = MemInfo {
        layout: i.layout,
        l: [i.brk_start, i.arg_start, i.arg_end, i.env_start, i.env_end],
        pte_kb: crate::mm::paging::count_user_tables(i.root) * 4,
        locked: i.locked_bytes(),
        ..Default::default()
    };
    for v in i.vmas.values() {
        let pages = (v.end - v.start) / 4096;
        m.vsize += v.end - v.start;
        let stack = v.flags & crate::mm::vm::MAP_GROWSDOWN != 0 || v.name == "[stack]";
        let write = v.prot & 2 != 0;
        if stack {
            m.stack += pages;
        } else if write && !v.shared() {
            m.data += pages;
        } else if v.prot & 4 != 0 && !write {
            m.exec += pages;
        }
        let st = vma_stats(i.root, v);
        // tmpfs and MAP_SHARED anonymous memory is shmem; private copies
        // of file pages are anonymous.
        let shmem = v.file.as_ref().map_or(v.shared(), |f| {
            f.as_any().downcast_ref::<super::tmpfs::TmpNode>().is_some()
        });
        let cow = if v.file.is_some() && !v.shared() {
            st.private_dirty_kb / 4
        } else {
            0
        };
        if v.file.is_none() && !v.shared() {
            m.rss_anon += st.pages;
        } else if shmem {
            m.rss_shmem += st.pages - cow;
            m.rss_anon += cow;
        } else {
            m.rss_file += st.pages - cow;
            m.rss_anon += cow;
        }
    }
    m
}

/// /proc/PID/stat, or with `thread` /proc/PID/task/TID/stat: that
/// thread's identity, state, counters and times. An ended first thread keeps
/// its identity.
fn pid_stat(p: &Arc<Process>, sel: Sel) -> String {
    use core::sync::atomic::Ordering::Relaxed;
    use task::acct::{clock_t, process_counters, process_times};
    let thread = sel.thread().ok();
    let t = thread.as_ref();
    let facts = sel.facts().ok();
    let comm = facts.as_ref().map_or("", |f| &f.comm);
    let ppid = vnr(p.parent().map(|x| x.pid).unwrap_or(0));
    let tty = crate::tty::ctty_nr(p.sid());
    let tpgid = crate::tty::ctty_pgrp(p.sid());
    let tpgid = if tpgid > 0 {
        vnr(tpgid as u32) as i32
    } else {
        tpgid
    };
    let ((u, st), ctr, (cu, cs), cctr) = match facts.as_ref().filter(|_| sel.in_task()) {
        Some(f) => (f.times, f.ctr, (0, 0), [0; task::acct::N]),
        None => (
            process_times(p),
            process_counters(p),
            p.child_times.get(),
            p.child_ctr.get(),
        ),
    };
    let nice = facts.as_ref().map_or(0, |f| f.nice);
    // Its addresses are for those who may look into it; others see that there
    // is code.
    let its = || sel.thread().ok().map(|t| t.mm());
    let (mm, may) = match sel.access(its) {
        Ok(Some(mm)) => (mm, true),
        _ => (its(), false),
    };
    let mut m = mm.map_or_else(MemInfo::default, |mm| mem_of(&mm));
    if !may {
        let code = (m.layout.end_code != 0) as u64;
        m.layout = Default::default();
        (m.layout.start_code, m.layout.end_code) = (code, code);
        m.l = Default::default();
    }
    let (mask, pend) = t
        .map(|t| {
            let i = t.inner.lock();
            (i.sigmask, i.pending)
        })
        .unwrap_or((0, 0));
    let (ign, caught) = sig_sets(p);
    let code = p.zombie.lock().unwrap_or(0);
    let state = thread_state(p, t);
    let id = sel.tid.unwrap_or(p.pid);
    let is_main = id == p.pid;
    let forked = facts.as_ref().is_some_and(|f| f.forked);
    let mut flags = 0x40_0000 | if forked { 0x40 } else { 0 };
    if t.is_none() {
        // PF_NOFREEZE, PF_POSTCOREDUMP, PF_EXITING; PF_SIGNALED
        flags |= 0x800c | if code & 0x7f != 0 { 0x400 } else { 0 };
    }
    // An ended first thread with others left waits for nothing.
    let ended = t.is_none() && p.zombie.lock().is_none();
    let blocked = (may && state != 'R' && !ended) as u8;
    let (policy, rtprio) = facts.as_ref().map_or((0, 0), |f| f.sched);
    let cpu = t.map_or(0, |t| t.cpu.load(Relaxed));
    // task_prio
    let prio = match policy & 0xff {
        1 | 2 => -1 - rtprio as i32,
        6 => -101,
        _ => 20 + nice,
    };
    // Obsolete signal fields show only the first 31 signals, as Linux.
    let low = |v: u64| v & 0x7fff_ffff;
    format!(
        "{} ({}) {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} 0 {} {} {} {} {} {} {} 0 0 {} {} {} {} {} 0 0 {} {} {} {} 0 0 0 {} {} {} {} {} {} {} {}\n",
        vnr(id),
        comm,
        state,
        ppid,
        vnr(p.pgid()),
        vnr(p.sid()),
        tty,
        tpgid,
        flags,
        ctr[task::acct::MINFLT],
        cctr[task::acct::MINFLT],
        ctr[task::acct::MAJFLT],
        cctr[task::acct::MAJFLT],
        clock_t(u),
        clock_t(st),
        clock_t(cu),
        clock_t(cs),
        prio,
        nice,
        p.nr_threads(),
        clock_t(crate::ns::clock_to_ns(7, p.start_ns)),
        m.vsize,
        m.rss(),
        p.rlimits.lock()[5].0,
        m.layout.start_code,
        m.layout.end_code,
        m.layout.start_stack,
        low(pend),
        low(mask),
        low(ign),
        low(caught),
        blocked,
        if is_main {
            p.exit_signal.load(Relaxed) as i32
        } else {
            -1
        },
        cpu,
        if policy & 3 != 0 { rtprio } else { 0 },
        policy & !0x4000_0000,
        m.layout.start_data,
        m.layout.end_data,
        m.l[0],
        m.l[1],
        m.l[2],
        m.l[3],
        m.l[4],
        if may { code } else { 0 }
    )
}

fn sig_sets(p: &Process) -> (u64, u64) {
    let s = p.sig.lock();
    let (mut ign, mut caught) = (0u64, 0u64);
    for i in 1..65 {
        match s.actions[i].handler {
            0 => {}
            1 => ign |= 1 << (i - 1),
            _ => caught |= 1 << (i - 1),
        }
    }
    (ign, caught)
}

fn pid_statm(sel: Sel) -> String {
    let m = mem_info(sel.thread().ok().as_ref());
    format!(
        "{} {} {} {} 0 {} 0\n",
        m.vsize / 4096,
        m.rss(),
        m.rss_file + m.rss_shmem,
        m.text(),
        m.data + m.stack
    )
}

/// A thread's allowed CPUs as a list ("0-3", "1,3").
fn cpus_allowed(t: Option<&Arc<task::Task>>) -> String {
    let m = t.map_or(u64::MAX, |t| {
        t.affinity.load(core::sync::atomic::Ordering::Relaxed)
    }) & crate::smp::online_mask();
    let mut out = String::new();
    let mut c = 0;
    while c < 64 {
        if m & (1 << c) == 0 {
            c += 1;
            continue;
        }
        let start = c;
        while c < 64 && m & (1 << c) != 0 {
            c += 1;
        }
        if !out.is_empty() {
            out.push(',');
        }
        if c - 1 == start {
            out += &format!("{start}");
        } else {
            out += &format!("{}-{}", start, c - 1);
        }
    }
    out
}

/// A CPU mask in Linux's `%*pb` form: hex, `bits` wide, 32-bit groups
/// separated by commas.
fn mask_hex(mask: u64, bits: u32) -> String {
    let digits = bits.div_ceil(4).max(1) as usize;
    let hex = format!("{mask:0digits$x}");
    let mut out = String::new();
    for (k, c) in hex.chars().enumerate() {
        if k > 0 && (digits - k).is_multiple_of(8) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// /proc/PID/status, or with `thread` /proc/PID/task/TID/status. Fields
/// and order as Linux 7.0.
fn pid_status(p: &Arc<Process>, sel: Sel) -> String {
    use core::fmt::Write;
    use core::sync::atomic::Ordering::Relaxed;
    let thread = sel.thread().ok();
    let t = thread.as_ref();
    let facts = sel.facts().ok();
    let spec = t.map_or(("thread vulnerable", "conditional enabled"), |t| {
        crate::syscall::prctl::spec_status(t)
    });
    let csw = facts.as_ref().map(|f| f.ctr).unwrap_or_default();
    let comm = facts.as_ref().map_or("", |f| &f.comm);
    let (mask, pend) = t
        .map(|t| {
            let i = t.inner.lock();
            (i.sigmask, i.pending)
        })
        .unwrap_or((0, 0));
    let (ign, caught) = sig_sets(p);
    // Not held across the rest: the lock order is task inner, then sig.
    let shd = p.sig.lock().shared_pending;
    let tracer = t
        .and_then(|t| t.ptrace.st.lock().tracer.upgrade())
        .map(|x| vnr(x.pid))
        .unwrap_or(0);
    // An ended thread has no umask, memory or files.
    let umask = t.map_or(String::new(), |t| {
        format!("Umask:\t{:04o}\n", t.fs().lock().umask)
    });
    let fdsize = t.map_or(0, |t| {
        let n = t.files().lock().fds.len();
        if n <= 64 {
            64
        } else {
            (n.div_ceil(128)).next_power_of_two() * 128
        }
    });
    let m = mem_info(t);
    let cr = *p.cred.lock();
    let sc = t
        .map(|t| t.inner.lock().seccomp.clone())
        .unwrap_or_default();
    // Ids as the reader's user namespace sees them.
    let ns = crate::userns::current();
    let (u, g) = (|v| ns.munge(v, false), |v| ns.munge(v, true));
    let groups: Vec<String> = p.groups.lock().iter().map(|&x| g(x).to_string()).collect();
    let rss_kb = m.rss() * 4;
    let peak = p.hwm_kb.load(Relaxed).max(rss_kb);
    let ncpu = crate::smp::ncpus() as u32;
    let aff = t.map_or(u64::MAX, |t| t.affinity.load(Relaxed)) & crate::smp::online_mask();
    let id = sel.tid.unwrap_or(p.pid);
    let state = thread_state(p, t);
    let queued = (pend | shd).count_ones();
    let mut o = String::new();
    let _ = write!(
        o,
        "Name:\t{comm}\n{umask}State:\t{}\nTgid:\t{}\nNgid:\t0\nPid:\t{}\nPPid:\t{}\nTracerPid:\t{tracer}\n",
        state_name(state),
        vnr(p.pid),
        vnr(id),
        vnr(p.parent().map(|x| x.pid).unwrap_or(0)),
    );
    let _ = write!(
        o,
        "Uid:\t{}\t{}\t{}\t{}\nGid:\t{}\t{}\t{}\t{}\nFDSize:\t{fdsize}\nGroups:\t{} \n",
        u(cr.uid),
        u(cr.euid),
        u(cr.suid),
        u(cr.fsuid),
        g(cr.gid),
        g(cr.egid),
        g(cr.sgid),
        g(cr.fsgid),
        groups.join(" "),
    );
    let _ = write!(
        o,
        "NStgid:\t{}\nNSpid:\t{}\nNSpgid:\t{}\nNSsid:\t{}\nKthread:\t0\n",
        ns_ids(p, p.pid),
        ns_ids(p, id),
        ns_ids(p, p.pgid()),
        ns_ids(p, p.sid()),
    );
    let kb = |pages: u64| pages * 4;
    let lib = m.exec.saturating_sub(m.text());
    let locked_kb = m.locked / 1024;
    let vm = [
        ("VmPeak", m.vsize / 1024),
        ("VmSize", m.vsize / 1024),
        ("VmLck", locked_kb),
        ("VmPin", 0),
        ("VmHWM", peak),
        ("VmRSS", rss_kb),
        ("RssAnon", kb(m.rss_anon)),
        ("RssFile", kb(m.rss_file)),
        ("RssShmem", kb(m.rss_shmem)),
        ("VmData", kb(m.data)),
        ("VmStk", kb(m.stack)),
        ("VmExe", kb(m.text())),
        ("VmLib", kb(lib)),
        ("VmPTE", m.pte_kb),
        ("VmSwap", 0),
        ("HugetlbPages", 0),
    ];
    for (name, v) in vm.iter().filter(|_| t.is_some()) {
        let _ = writeln!(o, "{name}:\t{v:8} kB");
    }
    let _ = write!(
        o,
        "{}Threads:\t{}\nSigQ:\t{queued}/{}\n",
        t.map_or(
            "",
            |_| "CoreDumping:\t0\nTHP_enabled:\t1\nuntag_mask:\t0xffffffffffffffff\n"
        ),
        p.nr_threads(),
        p.rlimits.lock()[11].0,
    );
    let _ = write!(
        o,
        "SigPnd:\t{pend:016x}\nShdPnd:\t{shd:016x}\nSigBlk:\t{mask:016x}\nSigIgn:\t{ign:016x}\nSigCgt:\t{caught:016x}\n"
    );
    let _ = write!(
        o,
        "CapInh:\t{:016x}\nCapPrm:\t{:016x}\nCapEff:\t{:016x}\nCapBnd:\t{:016x}\nCapAmb:\t{:016x}\n",
        cr.inh, cr.prm, cr.eff, cr.bset, cr.amb
    );
    let _ = write!(
        o,
        "NoNewPrivs:\t{}\nSeccomp:\t{}\nSeccomp_filters:\t{}\nSpeculation_Store_Bypass:\t{}\nSpeculationIndirectBranch:\t{}\n",
        cr.no_new_privs as u8,
        sc.mode,
        sc.count(),
        spec.0,
        spec.1,
    );
    let mems = format!("{}00000001", "00000000,".repeat(31));
    let _ = write!(
        o,
        "Cpus_allowed:\t{}\nCpus_allowed_list:\t{}\nMems_allowed:\t{mems}\nMems_allowed_list:\t0\n",
        mask_hex(aff, ncpu),
        cpus_allowed(t),
    );
    let _ = write!(
        o,
        "voluntary_ctxt_switches:\t{}\nnonvoluntary_ctxt_switches:\t{}\nx86_Thread_features:\t\nx86_Thread_features_locked:\t\n",
        csw[task::acct::NVCSW],
        csw[task::acct::NIVCSW]
    );
    o
}

/// Global id `g` as the caller sees it.
fn vnr(g: u32) -> u32 {
    crate::pidns::vnr(g)
}

/// The NSpid-style list: `g` numbered in the reader's PID namespace down
/// to `p`'s.
pub fn ns_ids(p: &Process, g: u32) -> String {
    let reader = crate::pidns::current();
    let mut v = Vec::new();
    let mut n = Some(p.ns.lock().pid.clone());
    while let Some(x) = n {
        v.push(x.nr(g).to_string());
        if Arc::ptr_eq(&x, &reader) {
            break;
        }
        n = x.parent.clone();
    }
    v.reverse();
    v.join("\t")
}

fn format_vma_line(v: &crate::mm::vm::Vma) -> String {
    let p = |b: u32, c: char| if v.prot & b != 0 { c } else { '-' };
    let st = v.file.as_ref().map(|f| f.stat());
    // st_dev to the kernel's major:minor.
    let dev = st.map_or(0, |s| s.dev);
    let (major, minor) = (
        (dev >> 8) & 0xfff | (dev >> 32) & !0xfff,
        dev & 0xff | (dev >> 12) & !0xff,
    );
    let line = format!(
        "{:08x}-{:08x} {}{}{}{} {:08x} {:02x}:{:02x} {} ",
        v.start,
        v.end,
        p(1, 'r'),
        p(2, 'w'),
        p(4, 'x'),
        if v.flags & crate::mm::vm::MAP_SHARED != 0 {
            's'
        } else {
            'p'
        },
        if v.file.is_some() { v.offset } else { 0 },
        major,
        minor,
        st.map_or(0, |s| s.ino),
    );
    let mut s = line.clone();
    // Shared anonymous memory is an unlinked /dev/zero file.
    let mut name = match (&v.file, v.name.is_empty(), &v.anon_name) {
        (Some(_), true, Some(n)) => format!("[anon_shmem:{n}]"),
        (Some(_), true, None) => "/dev/zero".into(),
        (None, true, Some(n)) => format!("[anon:{n}]"),
        _ => v
            .live
            .as_ref()
            .map_or_else(|| v.name.clone(), |l| l.get())
            .replace('\n', "\\012"),
    };
    let gone = v.live.as_ref().is_some_and(|l| l.deleted());
    if (gone || st.is_some_and(|s| s.nlink == 0))
        && !name.ends_with(" (deleted)")
        && v.anon_name.is_none()
    {
        name += " (deleted)";
    }
    if !name.is_empty() {
        // Names start at column 73 (Linux seq_pad).
        s.extend(core::iter::repeat_n(
            ' ',
            72usize.saturating_sub(line.len()) + 1,
        ));
        s += &name;
    }
    s.push('\n');
    s
}

fn pid_maps(mm: &crate::mm::vm::Mm) -> String {
    let m = mm.inner.lock();
    let mut s = String::new();
    for v in m.vmas.values() {
        s += &format_vma_line(v);
    }
    s += VSYSCALL_LINE;
    s
}

/// The [vsyscall] page every process lists last (vsyscall=xonly).
const VSYSCALL_LINE: &str =
    "ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0                  [vsyscall]\n";

#[derive(Default)]
struct VmaStats {
    rss_kb: u64,
    pss_kb: u64,
    pss_dirty_kb: u64,
    pss_anon_kb: u64,
    pss_file_kb: u64,
    pss_shmem_kb: u64,
    shared_clean_kb: u64,
    shared_dirty_kb: u64,
    private_clean_kb: u64,
    private_dirty_kb: u64,
    anon_kb: u64,
    pages: u64,
}

fn vma_stats(root: u64, v: &crate::mm::vm::Vma) -> VmaStats {
    let mut st = VmaStats::default();
    let is_anon = v.file.is_none();
    let is_shared = v.shared();
    let mut pss_bytes = 0u64;
    let mut pss_dirty_bytes = 0u64;
    crate::mm::paging::for_each_present(root, v.start, v.end, &mut |va, e| {
        let fp = *e & crate::mm::paging::ADDR_MASK;
        // The zero page is not part of anyone's RSS.
        if crate::mm::frame::is_zero(fp) {
            return;
        }
        // Mappings of the page (Linux's mapcount): the page cache's own
        // reference to a file page doesn't count.
        let cached = v.file.as_ref().is_some_and(|f| {
            f.get_page((v.offset + (va - v.start)) / 4096)
                .is_ok_and(|p| p.addr() == fp)
        });
        let rc = (crate::mm::frame::refcount(fp) as u64)
            .saturating_sub(cached as u64)
            .max(1);
        st.pages += 1;
        st.rss_kb += 4;
        let share = 4096 / rc;
        pss_bytes += share;
        if is_anon {
            st.anon_kb += 4;
            if rc > 1 {
                st.shared_dirty_kb += 4;
            } else {
                st.private_dirty_kb += 4;
            }
            pss_dirty_bytes += share;
        } else if is_shared {
            if rc > 1 {
                st.shared_clean_kb += 4;
            } else {
                st.private_clean_kb += 4;
            }
        } else if *e & (crate::mm::paging::W | crate::mm::vm::SDWP) != 0 {
            st.private_dirty_kb += 4;
            pss_dirty_bytes += share;
        } else if rc > 1 {
            st.shared_clean_kb += 4;
        } else {
            st.private_clean_kb += 4;
        }
    });
    st.pss_kb = pss_bytes / 1024;
    st.pss_dirty_kb = pss_dirty_bytes / 1024;
    if is_anon {
        st.pss_anon_kb = st.pss_kb;
    } else if is_shared && v.name.is_empty() {
        st.pss_shmem_kb = st.pss_kb;
    } else {
        st.pss_file_kb = st.pss_kb;
    }
    st
}

/// smaps VmFlags, in Linux's order.
fn vma_flags_str(v: &crate::mm::vm::Vma) -> String {
    use crate::mm::vm::*;
    let vm = v.vm;
    let shared = v.shared();
    let maywrite = vm & VM_NOMAYWRITE == 0;
    let special = vm & VM_SPECIAL != 0;
    let flags: [(bool, &str); 25] = [
        (v.prot & PROT_READ != 0, "rd"),
        (v.prot & PROT_WRITE != 0, "wr"),
        (v.prot & PROT_EXEC != 0, "ex"),
        // Of a file opened to write, though a seal may forbid it.
        (shared && (maywrite || v.fmode & 2 != 0), "sh"),
        (true, "mr"),
        (maywrite, "mw"),
        (vm & VM_NOMAYEXEC == 0, "me"),
        (shared, "ms"),
        (v.flags & MAP_GROWSDOWN != 0, "gd"),
        (vm & VM_GUARD != 0, "gu"),
        (vm & VM_LOCKED != 0, "lo"),
        (vm & VM_SEQ_READ != 0, "sr"),
        (vm & VM_RAND_READ != 0, "rr"),
        (vm & VM_DONTCOPY != 0, "dc"),
        (special, "de"),
        (vm & VM_LOCKONFAULT != 0, "lf"),
        (vm & VM_ACCOUNT != 0, "ac"),
        (v.flags & MAP_NORESERVE != 0, "nr"),
        (vm & VM_WIPEONFORK != 0, "wf"),
        (vm & VM_DONTDUMP != 0, "dd"),
        (vm & VM_SOFTDIRTY != 0, "sd"),
        (vm & VM_HUGEPAGE != 0, "hg"),
        (vm & VM_NOHUGEPAGE != 0, "nh"),
        (vm & VM_MERGEABLE != 0, "mg"),
        (v.sealed, "sl"),
    ];
    let mut f = String::new();
    for (on, s) in flags {
        if on {
            f.push_str(s);
            f.push(' ');
        }
    }
    f
}

fn pid_smaps(mm: &crate::mm::vm::Mm) -> String {
    let m = mm.inner.lock();
    let mut s = String::new();
    for v in m.vmas.values() {
        s += &format_vma_line(v);
        let size_kb = (v.end - v.start) / 1024;
        let st = vma_stats(m.root, v);
        let flags = vma_flags_str(v);
        s += &format!(
            "Size:           {:8} kB\n\
             KernelPageSize: {:8} kB\n\
             MMUPageSize:    {:8} kB\n\
             Rss:            {:8} kB\n\
             Pss:            {:8} kB\n\
             Pss_Dirty:      {:8} kB\n\
             Shared_Clean:   {:8} kB\n\
             Shared_Dirty:   {:8} kB\n\
             Private_Clean:  {:8} kB\n\
             Private_Dirty:  {:8} kB\n\
             Referenced:     {:8} kB\n\
             Anonymous:      {:8} kB\n\
             KSM:            {:8} kB\n\
             LazyFree:       {:8} kB\n\
             AnonHugePages:  {:8} kB\n\
             ShmemPmdMapped: {:8} kB\n\
             FilePmdMapped:  {:8} kB\n\
             Shared_Hugetlb: {:8} kB\n\
             Private_Hugetlb:{:8} kB\n\
             Swap:           {:8} kB\n\
             SwapPss:        {:8} kB\n\
             Locked:         {:8} kB\n\
             THPeligible:    {:8}\n\
             VmFlags: {}\n",
            size_kb,
            4,
            4,
            st.rss_kb,
            st.pss_kb,
            st.pss_dirty_kb,
            st.shared_clean_kb,
            st.shared_dirty_kb,
            st.private_clean_kb,
            st.private_dirty_kb,
            st.rss_kb,
            st.anon_kb,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            if v.vm & crate::mm::vm::VM_LOCKED != 0 {
                st.pss_kb
            } else {
                0
            },
            0,
            flags,
        );
    }
    s += VSYSCALL_LINE;
    s += "Size:                  4 kB\nKernelPageSize:        4 kB\nMMUPageSize:           4 kB\nRss:                   0 kB\nPss:                   0 kB\nPss_Dirty:             0 kB\nShared_Clean:          0 kB\nShared_Dirty:          0 kB\nPrivate_Clean:         0 kB\nPrivate_Dirty:         0 kB\nReferenced:            0 kB\nAnonymous:             0 kB\nKSM:                   0 kB\nLazyFree:              0 kB\nAnonHugePages:         0 kB\nShmemPmdMapped:        0 kB\nFilePmdMapped:         0 kB\nShared_Hugetlb:        0 kB\nPrivate_Hugetlb:       0 kB\nSwap:                  0 kB\nSwapPss:               0 kB\nLocked:                0 kB\nTHPeligible:           0\nVmFlags: ex \n";
    s
}

fn pid_smaps_rollup(mm: &crate::mm::vm::Mm) -> String {
    let m = mm.inner.lock();
    let Some(first) = m.vmas.values().next().map(|v| v.start) else {
        return String::new();
    };
    let last = m.vmas.values().next_back().map_or(first, |v| v.end);
    let mut tot = VmaStats::default();
    for v in m.vmas.values() {
        let st = vma_stats(m.root, v);
        tot.rss_kb += st.rss_kb;
        tot.pss_kb += st.pss_kb;
        tot.pss_dirty_kb += st.pss_dirty_kb;
        tot.pss_anon_kb += st.pss_anon_kb;
        tot.pss_file_kb += st.pss_file_kb;
        tot.pss_shmem_kb += st.pss_shmem_kb;
        tot.shared_clean_kb += st.shared_clean_kb;
        tot.shared_dirty_kb += st.shared_dirty_kb;
        tot.private_clean_kb += st.private_clean_kb;
        tot.private_dirty_kb += st.private_dirty_kb;
        tot.anon_kb += st.anon_kb;
    }
    let prefix = format!("{:08x}-{:08x} ---p 00000000 00:00 0 ", first, last);
    let mut header = prefix.clone();
    header.extend(core::iter::repeat_n(
        ' ',
        72usize.saturating_sub(prefix.len()) + 1,
    ));
    header.push_str("[rollup]\n");
    format!(
        "{header}\
         Rss:            {:8} kB\n\
         Pss:            {:8} kB\n\
         Pss_Dirty:      {:8} kB\n\
         Pss_Anon:       {:8} kB\n\
         Pss_File:       {:8} kB\n\
         Pss_Shmem:      {:8} kB\n\
         Shared_Clean:   {:8} kB\n\
         Shared_Dirty:   {:8} kB\n\
         Private_Clean:  {:8} kB\n\
         Private_Dirty:  {:8} kB\n\
         Referenced:     {:8} kB\n\
         Anonymous:      {:8} kB\n\
         KSM:            {:8} kB\n\
         LazyFree:       {:8} kB\n\
         AnonHugePages:  {:8} kB\n\
         ShmemPmdMapped: {:8} kB\n\
         FilePmdMapped:  {:8} kB\n\
         Shared_Hugetlb: {:8} kB\n\
         Private_Hugetlb:{:8} kB\n\
         Swap:           {:8} kB\n\
         SwapPss:        {:8} kB\n\
         Locked:         {:8} kB\n",
        tot.rss_kb,
        tot.pss_kb,
        tot.pss_dirty_kb,
        tot.pss_anon_kb,
        tot.pss_file_kb,
        tot.pss_shmem_kb,
        tot.shared_clean_kb,
        tot.shared_dirty_kb,
        tot.private_clean_kb,
        tot.private_dirty_kb,
        tot.rss_kb,
        tot.anon_kb,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    )
}

fn pid_numa_maps(mm: &crate::mm::vm::Mm) -> String {
    let m = mm.inner.lock();
    let mut s = String::new();
    for v in m.vmas.values() {
        let pol = match v.policy.mode {
            0 => "default",
            1 => "prefer:0",
            2 => "bind:0",
            3 => "interleave:0",
            4 => "local",
            5 => "prefer (many):0",
            6 => "weighted interleave:0",
            _ => "default",
        };
        s += &format!("{:08x} {}", v.start, pol);
        if v.file.is_some() {
            let path = if v.name.is_empty() {
                "/dev/zero"
            } else {
                &v.name
            };
            s += &format!(" file={}", path.replace('\n', "\\012"));
        } else if v.name == "[heap]" {
            s += " heap";
        } else if v.name == "[stack]" {
            s += " stack";
        }
        let st = vma_stats(m.root, v);
        if st.pages > 0 {
            if v.file.is_none() {
                s += &format!(" anon={} dirty={}", st.pages, st.pages);
            } else {
                s += &format!(" mapped={}", st.pages);
            }
            s += &format!(" N0={} kernelpagesize_kB=4", st.pages);
        }
        s.push('\n');
    }
    s
}

/// A generated file of /proc/PID or a thread's. What it shows may end while
/// it is open: reading it is ESRCH from then on.
struct PidFile {
    sel: Sel,
    own: Arc<Owner>,
    /// A GenFile or CtlFile.
    file: Arc<dyn Node>,
    /// Text made by a read from the start is there for the next ones
    /// (seq_file); else each read makes its own.
    seq: bool,
    /// The text of a file about the process's memory (maps), and once it is
    /// open, the memory it was opened for.
    show: Option<ShowMm>,
    mm: Option<alloc::sync::Weak<crate::mm::vm::Mm>>,
    /// What reading or opening it needs.
    guard: Guard,
    /// Opening it needs the text to be there (smaps_rollup).
    early: bool,
    /// Reading it doesn't look for the process.
    anyway: bool,
    text: crate::sync::SpinLock<Option<Vec<u8>>>,
}

type ShowMm = fn(&crate::mm::vm::Mm) -> String;

/// The access to its process (PTRACE_MODE_READ) that a file asks for.
#[derive(Clone, Copy)]
enum Guard {
    None,
    /// At each read, else EACCES (io).
    Read,
    /// At each read, else EPERM (syscall, personality).
    Lock,
    /// At each read, and CAP_SYS_ADMIN before (stack).
    Admin,
    /// When it is opened (fdinfo).
    Open,
    /// So too, while the process has memory, which it then shows.
    Maps(ShowMm),
}

impl PidFile {
    /// `n`, the entry `name`, as one of these if it is a generated file.
    fn of(sel: Sel, name: &str, n: Arc<dyn Node>) -> Arc<dyn Node> {
        let any = n.as_any();
        if !(any.is::<GenFile>() || any.is::<CtlFile>()) {
            return n;
        }
        PidFile::with(
            sel,
            None,
            n,
            !matches!(
                name,
                "cmdline"
                    | "sessionid"
                    | "loginuid"
                    | "oom_adj"
                    | "oom_score_adj"
                    | "coredump_filter"
            ),
            match name {
                "io" => Guard::Read,
                "syscall" | "personality" => Guard::Lock,
                "stack" => Guard::Admin,
                "maps" => Guard::Maps(pid_maps),
                "smaps" => Guard::Maps(pid_smaps),
                "smaps_rollup" => Guard::Maps(pid_smaps_rollup),
                "numa_maps" => Guard::Maps(pid_numa_maps),
                _ => Guard::None,
            },
            name == "smaps_rollup",
            matches!(name, "clear_refs" | "children"),
        )
    }
    fn with(
        sel: Sel,
        own: Option<Arc<Owner>>,
        file: Arc<dyn Node>,
        seq: bool,
        guard: Guard,
        early: bool,
        anyway: bool,
    ) -> Arc<dyn Node> {
        let show: Option<ShowMm> = match guard {
            Guard::Maps(show) => Some(show),
            _ => None,
        };
        let own = own.unwrap_or_else(|| Owner::look(sel, file.stat().ino, S_IFREG));
        Arc::new(PidFile {
            sel,
            own,
            file,
            seq,
            guard,
            early,
            anyway,
            show,
            mm: None,
            text: crate::sync::SpinLock::new(None),
        })
    }
    fn text(&self) -> KResult<Vec<u8>> {
        // Reading clear_refs is EINVAL and children empty whatever has ended.
        if !self.anyway && !self.sel.there() {
            return Err(ESRCH);
        }
        if let Some(show) = self.show {
            return match self.mm.as_ref().and_then(|m| m.upgrade()) {
                Some(mm) => Ok(show(&mm).into_bytes()),
                // smaps_rollup
                None if self.early => Err(ESRCH),
                None => Ok(Vec::new()),
            };
        }
        let any = self.file.as_any();
        let text = || match any.downcast_ref::<GenFile>() {
            Some(f) => Ok((f.genf)()),
            None => (any.downcast_ref::<CtlFile>().ok_or(EINVAL)?.get)(),
        };
        let no = match self.guard {
            Guard::Admin if !task::cred::capable(21) => return Err(EACCES),
            Guard::Read => EACCES,
            Guard::Lock | Guard::Admin => EPERM,
            _ => return text(),
        };
        self.sel.process().ok_or(ESRCH)?;
        self.sel.access(text)?.ok_or(no)?
    }
}

impl Node for PidFile {
    fn stat(&self) -> Stat {
        self.own.of(self.file.stat())
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        let mut mm = None;
        if self.show.is_some() && self.sel.thread().is_ok() {
            let of = self.sel.access(|| self.sel.thread().ok().map(|t| t.mm()))?;
            mm = of.ok_or(EACCES)?;
        }
        if matches!(self.guard, Guard::Open) && !self.sel.may_look() {
            return Err(EACCES);
        }
        let n = PidFile {
            sel: self.sel,
            own: self.own.clone(),
            file: self.file.clone(),
            seq: self.seq,
            show: self.show,
            mm: mm.as_ref().map(Arc::downgrade),
            guard: self.guard,
            early: self.early,
            anyway: self.anyway,
            text: crate::sync::SpinLock::new(None),
        };
        if n.early {
            n.text()?;
        }
        Ok(Arc::new(n))
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        if !self.seq {
            return Ok(copy_out(&self.text()?, off, buf));
        }
        if off == 0 || self.text.lock().is_none() {
            // What was there goes, also if there is nothing new.
            let old = self.text.lock().take();
            drop(old);
            let v = self.text()?;
            let n = copy_out(&v, off, buf);
            let old = self.text.lock().replace(v);
            drop(old);
            return Ok(n);
        }
        let t = self.text.lock();
        Ok(copy_out(t.as_deref().unwrap_or_default(), off, buf))
    }
    fn write_at(&self, off: u64, buf: &[u8], nb: bool) -> KResult<usize> {
        if !self.sel.there() {
            return Err(ESRCH);
        }
        match self.file.as_any().is::<CtlFile>() {
            true => self.file.write_at(off, buf, nb),
            false => Ok(buf.len()),
        }
    }
    /// O_TRUNC is ignored, as on Linux.
    fn truncate(&self, _len: u64) -> KResult<()> {
        Ok(())
    }
    fn no_pwrite(&self) -> bool {
        self.file.no_pwrite()
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// /proc/PID/io: the read and write syscall counts and bytes, and block
/// I/O, of the thread, or of the process with its exited threads and
/// reaped children.
fn io_text(sel: Sel) -> Vec<u8> {
    let c = match sel.in_task() {
        true => sel.thread().map(|t| t.ctr.get()),
        false => task::find_process(sel.pid)
            .map(|p| task::acct::reaped_counters(&p))
            .ok_or(ENOENT),
    };
    let Ok(c) = c else {
        return Vec::new();
    };
    use task::acct::*;
    format!(
        "rchar: {}\nwchar: {}\nsyscr: {}\nsyscw: {}\nread_bytes: {}\nwrite_bytes: {}\ncancelled_write_bytes: 0\n",
        c[RCHAR],
        c[WCHAR],
        c[SYSCR],
        c[SYSCW],
        c[INBLOCK] * 512,
        c[OUBLOCK] * 512
    )
    .into_bytes()
}

/// The Linux function a blocked thread sleeps in (/proc/PID/wchan): from
/// its syscall and, for file I/O, the file; "0" when running.
fn wchan_of(t: &task::Task) -> &'static str {
    use crate::fs::Wait;
    use task::State;
    match t.state() {
        State::Running | State::Runnable | State::Dead => return "0",
        State::Stopped if t.ptrace.st.lock().stopped => return "ptrace_stop",
        State::Stopped => return "do_signal_stop",
        _ => {}
    }
    let nr = t.sysno.load(core::sync::atomic::Ordering::Relaxed);
    if nr == 0 {
        return "0";
    }
    let nr = nr - 1;
    let fd_wait = match nr {
        0 | 17 | 19 | 45 | 47 | 295 | 299 | 327 => Some(Wait::Read),
        1 | 18 | 20 | 44 | 46 | 296 | 307 | 328 => Some(Wait::Write),
        43 | 288 => Some(Wait::Accept),
        _ => None,
    };
    if let Some(w) = fd_wait {
        let fd = t.trap_frame().rdi as i32;
        let f = t.files().lock().get(fd).ok();
        return f.and_then(|f| f.node.wchan(w)).unwrap_or("0");
    }
    match nr {
        35 | 230 => "hrtimer_nanosleep",
        34 => "__do_sys_pause",
        130 => "sigsuspend.isra.0",
        128 => "do_sigtimedwait.isra.0",
        202 => "futex_do_wait",
        7 | 23 | 270 | 271 => "poll_schedule_timeout.constprop.0",
        232 | 281 | 441 => "ep_poll",
        61 | 247 => "do_wait",
        69 => "do_msgsnd",
        70 => "do_msgrcv",
        65 | 220 => "__do_semtimedop",
        72 => "fcntl_setlk",
        73 => "locks_lock_inode_wait",
        2 | 257 | 437 => "wait_for_partner",
        56 | 58 | 435 => "kernel_clone",
        _ => "0",
    }
}

/// /proc/PID/syscall: "running", or the syscall number, its arguments and
/// the user stack and instruction pointers ("-1 sp pc" outside one).
fn syscall_text(t: &task::Task) -> String {
    let cur = core::ptr::eq(t, task::current());
    if !cur && matches!(t.state(), task::State::Running | task::State::Runnable) {
        return "running\n".into();
    }
    let tf = t.trap_frame();
    let nr = t.sysno.load(core::sync::atomic::Ordering::Relaxed);
    if nr == 0 {
        return format!("-1 {:#x} {:#x}\n", tf.rsp, tf.rip);
    }
    let a = [tf.rdi, tf.rsi, tf.rdx, tf.r10, tf.r8, tf.r9];
    format!(
        "{} {:#x} {:#x} {:#x} {:#x} {:#x} {:#x} {:#x} {:#x}\n",
        (nr - 1) as i32,
        a[0],
        a[1],
        a[2],
        a[3],
        a[4],
        a[5],
        tf.rsp,
        tf.rip
    )
}

/// /proc/PID/stack: the blocking function and the syscall entry, or the
/// interrupt exit of a preempted task (offsets are not meaningful here).
fn stack_text(t: &task::Task) -> String {
    let cur = core::ptr::eq(t, task::current());
    if !cur && matches!(t.state(), task::State::Running | task::State::Runnable) {
        // Preempted (as Linux shows a task the reader's CPU took over).
        return "[<0>] irqentry_exit+0x0/0x0\n[<0>] asm_sysvec_apic_timer_interrupt+0x0/0x0\n"
            .into();
    }
    match wchan_of(t) {
        "0" => String::new(),
        w => format!(
            "[<0>] {w}+0x0/0x0\n[<0>] do_syscall_64+0x0/0x0\n[<0>] entry_SYSCALL_64_after_hwframe+0x0/0x0\n"
        ),
    }
}

fn pid_dir(pid: u32) -> Arc<dyn Node> {
    task_dir(Sel {
        pid,
        tid: None,
        whole: false,
        start: task::find_process(pid).map_or(0, |p| p.start_ns),
    })
}

/// /proc/TID: unlisted, but there (proc_pid_lookup).
fn tid_dir(t: &task::Task) -> Arc<dyn Node> {
    if t.tid() == t.process.pid {
        return pid_dir(t.process.pid);
    }
    task_dir(Sel {
        pid: t.process.pid,
        tid: Some(t.tid()),
        whole: true,
        start: t.process.start_ns,
    })
}

/// Entries of /proc/PID (process) and /proc/PID/task/TID (thread), in
/// Linux's order, with Linux's permission bits.
const NAMES: [(&str, Kind, u32); 57] = [
    // Linux's tgid_base_stuff order (readdir lists in it).
    ("task", Kind::Dir, 0o555),
    ("fd", Kind::Dir, 0o500),
    ("map_files", Kind::Dir, 0o500),
    ("fdinfo", Kind::Dir, 0o555),
    ("ns", Kind::Dir, 0o511),
    ("net", Kind::Dir, 0o555),
    ("environ", Kind::File, 0o400),
    ("auxv", Kind::File, 0o400),
    ("status", Kind::File, 0o444),
    ("personality", Kind::File, 0o400),
    ("limits", Kind::File, 0o444),
    ("sched", Kind::File, 0o644),
    ("autogroup", Kind::File, 0o644),
    ("timens_offsets", Kind::File, 0o644),
    ("comm", Kind::File, 0o644),
    ("syscall", Kind::File, 0o400),
    ("cmdline", Kind::File, 0o444),
    ("stat", Kind::File, 0o444),
    ("statm", Kind::File, 0o444),
    ("maps", Kind::File, 0o444),
    ("children", Kind::File, 0o444),
    ("numa_maps", Kind::File, 0o444),
    ("mem", Kind::File, 0o600),
    ("cwd", Kind::Symlink, 0o777),
    ("root", Kind::Symlink, 0o777),
    ("exe", Kind::Symlink, 0o777),
    ("mounts", Kind::File, 0o444),
    ("mountinfo", Kind::File, 0o444),
    ("mountstats", Kind::File, 0o400),
    ("clear_refs", Kind::File, 0o200),
    ("smaps", Kind::File, 0o444),
    ("smaps_rollup", Kind::File, 0o444),
    ("pagemap", Kind::File, 0o400),
    ("attr", Kind::Dir, 0o555),
    ("wchan", Kind::File, 0o444),
    ("stack", Kind::File, 0o400),
    ("schedstat", Kind::File, 0o444),
    ("latency", Kind::File, 0o444),
    ("cgroup", Kind::File, 0o444),
    ("cpu_resctrl_groups", Kind::File, 0o444),
    ("oom_score", Kind::File, 0o444),
    ("oom_adj", Kind::File, 0o644),
    ("oom_score_adj", Kind::File, 0o644),
    ("loginuid", Kind::File, 0o644),
    ("sessionid", Kind::File, 0o444),
    ("coredump_filter", Kind::File, 0o644),
    ("io", Kind::File, 0o400),
    ("uid_map", Kind::File, 0o644),
    ("gid_map", Kind::File, 0o644),
    ("projid_map", Kind::File, 0o644),
    ("setgroups", Kind::File, 0o644),
    ("timers", Kind::File, 0o444),
    ("timerslack_ns", Kind::File, 0o666),
    ("patch_state", Kind::File, 0o400),
    ("arch_status", Kind::File, 0o444),
    ("ksm_merging_pages", Kind::File, 0o400),
    ("ksm_stat", Kind::File, 0o400),
];

fn has_entry(sel: Sel, name: &str) -> bool {
    match name {
        "task" | "timens_offsets" | "autogroup" | "mountstats" | "coredump_filter" | "timers"
        | "timerslack_ns" | "map_files" => !sel.in_task(),
        "children" => sel.in_task(),
        _ => NAMES.iter().any(|(n, _, _)| *n == name),
    }
}

/// A /proc/PID control file owned like the process's other entries.
fn ctl(
    pid: u32,
    ino: u64,
    mode: u32,
    get: impl Fn() -> KResult<Vec<u8>> + Send + Sync + 'static,
    put: impl Fn(u64, &[u8]) -> KResult<usize> + Send + Sync + 'static,
) -> Arc<dyn Node> {
    Arc::new(CtlFile {
        ino,
        pos: CtlPos::Stream,
        mode,
        owner: Box::new(move || dump_owner(pid)),
        get: Arc::new(get),
        put: Box::new(put),
    })
}

/// An unsigned integer written to a /proc file, as Linux's kstrtou64:
/// an optional `+`, digits in `base` (0: by prefix, 0x/0 as in C; 16
/// allows 0x), an optional trailing newline. EINVAL if malformed, ERANGE
/// on overflow.
fn kstrtou64(buf: &[u8], base: u32) -> KResult<u64> {
    let mut s = core::str::from_utf8(buf).map_err(|_| EINVAL)?;
    s = s.strip_suffix('\n').unwrap_or(s);
    s = s.strip_prefix('+').unwrap_or(s);
    let lower = |p: &str| s.len() > 2 && s.get(..2).is_some_and(|x| x.eq_ignore_ascii_case(p));
    let (base, digits) = match base {
        0 if lower("0x") => (16, &s[2..]),
        0 if s.len() > 1 && s.starts_with('0') => (8, &s[1..]),
        0 => (10, s),
        16 if lower("0x") => (16, &s[2..]),
        b => (b, s),
    };
    if digits.is_empty() {
        return Err(EINVAL);
    }
    let mut v: u64 = 0;
    for c in digits.chars() {
        let d = c.to_digit(base).ok_or(EINVAL)?;
        v = v
            .checked_mul(base as u64)
            .and_then(|v| v.checked_add(d as u64))
            .ok_or(ERANGE)?;
    }
    Ok(v)
}

fn kstrtou32(buf: &[u8], base: u32) -> KResult<u32> {
    u32::try_from(kstrtou64(buf, base)?).map_err(|_| ERANGE)
}

/// Audit session ids handed out by writes to /proc/PID/loginuid.
static SESSION_ID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// /proc/PID/loginuid: the audit login uid (no newline). Only the task
/// itself may write it; changing a set one needs CAP_AUDIT_CONTROL. Setting
/// it starts a new session; -1 unsets both.
fn loginuid_file(sel: Sel, ino: u64, mode: u32) -> Arc<dyn Node> {
    use core::sync::atomic::Ordering::Relaxed;
    const CAP_AUDIT_CONTROL: u32 = 30;
    ctl(
        sel.pid,
        ino,
        mode,
        move || {
            let kid = sel.facts()?.loginuid;
            let uid = crate::userns::current().up(kid, false).unwrap_or(u32::MAX);
            Ok(format!("{uid}").into_bytes())
        },
        move |off, buf| {
            let t = sel.thread()?;
            if t.tid() != task::current().tid() {
                return Err(EPERM);
            }
            if off != 0 {
                return Err(EINVAL);
            }
            let v = kstrtou32(buf, 10)?;
            let kid = if v == u32::MAX {
                v
            } else {
                crate::userns::down(v, false).ok_or(EINVAL)?
            };
            let a = &t.attrs;
            if a.loginuid.load(Relaxed) != u32::MAX
                && !crate::task::cred::capable(CAP_AUDIT_CONTROL)
            {
                return Err(EPERM);
            }
            let sid = if kid == u32::MAX {
                u32::MAX
            } else {
                loop {
                    let n = SESSION_ID.fetch_add(1, Relaxed).wrapping_add(1);
                    if n != u32::MAX {
                        break n;
                    }
                }
            };
            a.sessionid.store(sid, Relaxed);
            a.loginuid.store(kid, Relaxed);
            Ok(buf.len())
        },
    )
}

/// /proc/PID/timerslack_ns: another task's needs CAP_SYS_NICE (over its
/// user namespace), to read or write; 0 restores the default; RT tasks
/// keep none.
fn timerslack_file(sel: Sel, ino: u64, mode: u32) -> Arc<dyn Node> {
    use core::sync::atomic::Ordering::Relaxed;
    const CAP_SYS_NICE: u32 = 23;
    let allowed = move || -> KResult<()> {
        if sel.tid.unwrap_or(sel.pid) != task::current().tid() {
            let p = sel.process().ok_or(ESRCH)?;
            let ns = p.ns.lock().user.clone();
            if !crate::task::cred::ns_capable(&ns, CAP_SYS_NICE) {
                return Err(EPERM);
            }
        }
        Ok(())
    };
    ctl(
        sel.pid,
        ino,
        mode,
        move || {
            allowed()?;
            Ok(format!("{}\n", sel.facts()?.slack_ns).into_bytes())
        },
        move |_off, buf| {
            let mut v = kstrtou64(buf, 10)?;
            allowed()?;
            let t = sel.thread().map_err(|_| ESRCH)?;
            if t.rt_policy() {
                v = 0;
            } else if v == 0 {
                v = t.attrs.default_slack_ns.load(Relaxed);
            }
            t.attrs.slack_ns.store(v, Relaxed);
            Ok(buf.len())
        },
    )
}

/// /proc/PID/coredump_filter: 9 bits, written in any C base.
fn coredump_filter_file(sel: Sel, ino: u64, mode: u32) -> Arc<dyn Node> {
    use core::sync::atomic::Ordering::Relaxed;
    ctl(
        sel.pid,
        ino,
        mode,
        move || {
            Ok(task::find_process(sel.pid)
                .filter(|_| sel.thread().is_ok())
                .map(|p| format!("{:08x}\n", p.mem_attrs().core_filter.load(Relaxed)).into_bytes())
                .unwrap_or_default())
        },
        move |_off, buf| {
            let v = kstrtou32(buf, 0)?;
            let p = task::find_process(sel.pid)
                .filter(|_| sel.thread().is_ok())
                .ok_or(ESRCH)?;
            p.mem_attrs().core_filter.store(v & 0x1ff, Relaxed);
            Ok(buf.len())
        },
    )
}

/// /proc/PID/sched: Linux's layout. Load tracking (PELT) and NUMA
/// balancing aren't modelled: those fields are 0.
fn sched_text(sel: Sel) -> KResult<Vec<u8>> {
    let f = sel.facts()?;
    let p = sel.process().ok_or(ESRCH)?;
    let mut s = format!(
        "{} ({}, #threads: {})\n{}\n",
        f.comm,
        vnr(sel.tid.unwrap_or(sel.pid)),
        p.nr_threads(),
        "-".repeat(67)
    );
    let pn = |s: &mut String, k: &str, ns: u64| {
        *s += &format!("{:<45}:{:>14}.{:06}\n", k, ns / 1_000_000, ns % 1_000_000)
    };
    let pv = |s: &mut String, k: &str, v: i64| *s += &format!("{:<45}:{:>21}\n", k, v);
    let run = f.runtime;
    pn(&mut s, "se.exec_start", f.ran_at);
    pn(&mut s, "se.vruntime", run);
    pn(&mut s, "se.sum_exec_runtime", run);
    pv(&mut s, "se.nr_migrations", 0);
    let c = f.ctr;
    let (vol, invol) = (c[task::acct::NVCSW] as i64, c[task::acct::NIVCSW] as i64);
    pv(&mut s, "nr_switches", vol + invol);
    pv(&mut s, "nr_voluntary_switches", vol);
    pv(&mut s, "nr_involuntary_switches", invol);
    let nice = f.nice;
    pv(&mut s, "se.load.weight", nice_weight(nice) as i64 * 1024);
    for k in [
        "se.avg.load_sum",
        "se.avg.runnable_sum",
        "se.avg.util_sum",
        "se.avg.load_avg",
        "se.avg.runnable_avg",
        "se.avg.util_avg",
        "se.avg.last_update_time",
        "se.avg.util_est",
    ] {
        pv(&mut s, k, 0);
    }
    pv(&mut s, "uclamp.min", 0);
    pv(&mut s, "uclamp.max", 1024);
    pv(&mut s, "effective uclamp.min", 0);
    pv(&mut s, "effective uclamp.max", 1024);
    let (policy, rtprio) = f.sched;
    let policy = policy & 0xff;
    pv(&mut s, "policy", policy as i64);
    let prio = match policy {
        1 | 2 => 99 - rtprio as i64,
        6 => -1,
        _ => 120 + nice as i64,
    };
    pv(&mut s, "prio", prio);
    let n = crate::smp::ncpus().clamp(1, 8);
    pv(&mut s, "se.slice", 700_000 * (1 + n.ilog2() as i64));
    pv(&mut s, "ext.enabled", 0);
    let t0 = crate::arch::time::monotonic_ns();
    let t1 = crate::arch::time::monotonic_ns();
    pv(&mut s, "clock-delta", (t1 - t0) as i64);
    pv(&mut s, "mm->numa_scan_seq", 0);
    pv(&mut s, "numa_pages_migrated", 0);
    pv(&mut s, "numa_preferred_nid", -1);
    pv(&mut s, "total_numa_faults", 0);
    s += "current_node=0, numa_group_id=0\n";
    s += "numa_faults node=0 task_private=0 task_shared=0 group_private=0 group_shared=0\n";
    Ok(s.into_bytes())
}

/// The CFS load weight of a nice value (Linux's sched_prio_to_weight).
fn nice_weight(nice: i32) -> u32 {
    const W: [u32; 40] = [
        88761, 71755, 56483, 46273, 36291, 29154, 23254, 18705, 14949, 11916, 9548, 7620, 6100,
        4904, 3906, 3121, 2501, 1991, 1586, 1277, 1024, 820, 655, 526, 423, 335, 272, 215, 172,
        137, 110, 87, 70, 56, 45, 36, 29, 23, 18, 15,
    ];
    W[(nice.clamp(-20, 19) + 20) as usize]
}

/// /proc/PID/mountstats: one line per mount (no per-fs statistics).
fn mountstats(v: &MntView) -> String {
    mounts(v)
        .lines()
        .filter_map(|l| {
            let mut w = l.split(' ');
            let (src, dst, fs) = (w.next()?, w.next()?, w.next()?);
            Some(format!("device {src} mounted on {dst} with fstype {fs}\n"))
        })
        .collect()
}

/// /proc/PID/arch_status: AVX-512 use, on CPUs with it (-1: never used;
/// not tracked).
fn arch_status() -> Vec<u8> {
    let xcr0 = crate::arch::XCR0.load(core::sync::atomic::Ordering::Relaxed);
    if xcr0 & 0xe0 == 0xe0 {
        b"AVX512_elapsed_ms:\t-1\n".to_vec()
    } else {
        Vec::new()
    }
}

/// /proc/PID/attr: LSM attributes. No LSM here provides them (Landlock
/// doesn't): reads and writes fail with EINVAL, as on Linux.
fn attr_dir(sel: Sel) -> Arc<dyn Node> {
    const FILES: [(&str, u32); 6] = [
        ("current", 0o666),
        ("prev", 0o444),
        ("exec", 0o666),
        ("fscreate", 0o666),
        ("keycreate", 0o666),
        ("sockcreate", 0o666),
    ];
    fn lsm_dir(sel: Sel, base: u32, files: &'static [(&'static str, u32)]) -> Arc<dyn Node> {
        Arc::new(Dir {
            order: DirOrder::List,
            ino: sel.ino(8, base),
            mode: 0o555,
            owner: Some(sel.pid),

            count_subdirs: false,
            self_access: false,
            sized: false,
            parent: None,
            own: None,
            of: Some((sel, Held::Empty)),
            root: None,
            list: Arc::new(move || {
                let mut v: Vec<_> = files
                    .iter()
                    .map(|(n, _)| (n.to_string(), Kind::File))
                    .collect();
                if base == 0 {
                    v.push(("smack".into(), Kind::Dir));
                    v.push(("apparmor".into(), Kind::Dir));
                }
                v
            }),
            get: Arc::new(move |name| {
                if base == 0 {
                    match name {
                        "smack" => return Ok(lsm_dir(sel, 16, &[("current", 0o666)])),
                        "apparmor" => {
                            return Ok(lsm_dir(
                                sel,
                                32,
                                &[("current", 0o666), ("prev", 0o444), ("exec", 0o666)],
                            ));
                        }
                        _ => {}
                    }
                }
                let i = files.iter().position(|(n, _)| *n == name).ok_or(ENOENT)?;
                let file = ctl(
                    sel.pid,
                    sel.ino(8, base + 1 + i as u32),
                    files[i].1,
                    || Err(EINVAL),
                    |_, _| Err(EINVAL),
                );
                Ok(PidFile::with(
                    sel,
                    None,
                    file,
                    false,
                    Guard::None,
                    false,
                    false,
                ))
            }),
        })
    }
    lsm_dir(sel, 0, &FILES)
}

fn task_dir(sel: Sel) -> Arc<dyn Node> {
    let pid = sel.pid;
    Arc::new(Dir {
        order: DirOrder::List,
        ino: sel.ino(0, 0),
        mode: 0o555,
        owner: Some(sel.pid),

        count_subdirs: true,
        self_access: false,
        sized: false,
        parent: None,
        own: None,
        of: Some((
            sel,
            if sel.in_task() {
                Held::Empty
            } else {
                Held::Process
            },
        )),
        root: None,
        list: Arc::new(move || {
            NAMES
                .iter()
                .filter(|(n, _, _)| has_entry(sel, n))
                .map(|(n, k, _)| (n.to_string(), *k))
                .collect()
        }),
        get: Arc::new(move |name| {
            // A zombie keeps its /proc/PID entries; a gone thread does not.
            if !sel.there() {
                return Err(ENOENT);
            }
            if !has_entry(sel, name) {
                return Err(ENOENT);
            }
            let idx = NAMES
                .iter()
                .position(|(n, _, _)| *n == name)
                .ok_or(ENOENT)?;
            let ino = sel.ino(3, idx as u32);
            let mode = NAMES[idx].2;
            use core::sync::atomic::Ordering::Relaxed;
            let n: Arc<dyn Node> = match name {
                "fd" => fd_dir(sel),
                "fdinfo" => fdinfo_dir(sel),
                "exe" => Arc::new(Link {
                    of: Some((sel, Owner::look(sel, ino, S_IFLNK))),
                    ino,
                    target: Box::new(move || {
                        let p = sel.thread()?.process.clone();
                        let live = p.exe_live.lock().clone();
                        Ok(match live {
                            Some(l) if l.deleted() => l.get() + " (deleted)",
                            Some(l) => l.get(),
                            None => p.exe.lock().clone(),
                        })
                    }),
                    magic: None,
                }),
                "cwd" | "root" => {
                    let is_cwd = name == "cwd";
                    Arc::new(Link {
                        of: Some((sel, Owner::look(sel, ino, S_IFLNK))),
                        ino,
                        target: Box::new(move || {
                            let t = sel.thread()?;
                            Ok(if is_cwd {
                                let c = t.fs().lock().cwd.clone();
                                let mut p = c.path();
                                if c.deleted() {
                                    p += " (deleted)";
                                }
                                p
                            } else {
                                "/".into()
                            })
                        }),
                        magic: None,
                    })
                }
                "cmdline" => pidf(ino, mode, move || {
                    sel.thread()
                        .map(|t| cmdline_of(&t.mm(), false))
                        .unwrap_or_default()
                }),
                "stat" => pidf(ino, mode, move || {
                    task::find_process(pid)
                        .map(|p| pid_stat(&p, sel).into_bytes())
                        .unwrap_or_default()
                }),
                "schedstat" => pidf(ino, mode, move || {
                    sel.facts()
                        .map(|f| {
                            format!("{} {} {}\n", f.runtime, f.run_delay, f.pcount).into_bytes()
                        })
                        .unwrap_or_default()
                }),
                "status" => pidf(ino, mode, move || {
                    task::find_process(pid)
                        .map(|p| pid_status(&p, sel).into_bytes())
                        .unwrap_or_default()
                }),
                "comm" => comm_file(sel, ino),
                "children" => pidf(ino, mode, move || children_of(sel).into_bytes()),
                // Their text is PidFile's.
                "maps" | "smaps" | "smaps_rollup" | "numa_maps" => pidf(ino, mode, Vec::new),

                "mounts" => Arc::new(MntFile {
                    own: Owner::look(sel, ino, S_IFREG),
                    sel,
                    ino,
                    mode,
                    polls: Polls::Reads,
                    show: mounts,
                }),
                "mountinfo" => Arc::new(MntFile {
                    own: Owner::look(sel, ino, S_IFREG),
                    sel,
                    ino,
                    mode,
                    polls: Polls::Reads,
                    show: mountinfo,
                }),
                "ns" => ns_dir(sel),
                "net" => net_dir(sel),
                "pagemap" => Arc::new(Pagemap {
                    own: Owner::look(sel, ino, S_IFREG),
                    ino,
                    sel,
                    mm: None,
                    show_pfn: false,
                }),
                "clear_refs" => clear_refs_file(sel, ino, mode),
                "map_files" => map_files_dir(sel),
                "mem" | "auxv" | "environ" => Arc::new(MemFile {
                    own: Owner::look(sel, ino, S_IFREG),
                    ino,
                    sel,
                    what: match name {
                        "mem" => MemPart::All,
                        "auxv" => MemPart::Auxv,
                        _ => MemPart::Environ,
                    },
                    mm: None,
                    kept_auxv: Vec::new(),
                }),
                "cgroup" => pidf(ino, mode, move || {
                    task::find_process(pid)
                        .map(|p| crate::cgroup::proc_cgroup(&p).into_bytes())
                        .unwrap_or_default()
                }),
                "uid_map" => userns_file(sel, ino, "uid_map"),
                "gid_map" => userns_file(sel, ino, "gid_map"),
                "setgroups" => userns_file(sel, ino, "setgroups"),
                "timens_offsets" => timens_file(sel, ino),
                "oom_score_adj" | "oom_adj" => oom_adj_file(pid, ino, name == "oom_adj"),
                "oom_score" => pidf(ino, mode, move || {
                    task::find_process(pid)
                        .map(|p| format!("{}\n", crate::oom::score(&p)).into_bytes())
                        .unwrap_or_default()
                }),
                "statm" => pidf(ino, mode, move || {
                    task::find_process(pid)
                        .map(|_| pid_statm(sel).into_bytes())
                        .unwrap_or_default()
                }),
                "limits" => pidf(ino, mode, move || {
                    task::find_process(pid)
                        .map(|p| limits_text(&p).into_bytes())
                        .unwrap_or_default()
                }),
                "personality" => pidf(ino, mode, move || {
                    task::find_process(pid)
                        .map(|p| format!("{:08x}\n", p.personality.load(Relaxed)).into_bytes())
                        .unwrap_or_default()
                }),
                "sched" => ctl(pid, ino, mode, move || sched_text(sel), |_, b| Ok(b.len())),
                "autogroup" => ctl(pid, ino, mode, || Ok(Vec::new()), |_, _| Err(EINVAL)),
                "mountstats" => Arc::new(MntFile {
                    own: Owner::look(sel, ino, S_IFREG),
                    sel,
                    ino,
                    mode,
                    polls: Polls::AsOthers,
                    show: mountstats,
                }),
                "attr" => attr_dir(sel),
                "io" => pidf(ino, mode, move || io_text(sel)),
                "syscall" => pidf(ino, mode, move || {
                    sel.thread()
                        .map_or("-1 0x0 0x0\n".into(), |t| syscall_text(&t))
                        .into_bytes()
                }),
                "stack" => pidf(ino, mode, move || {
                    sel.thread()
                        .map(|t| stack_text(&t))
                        .unwrap_or_default()
                        .into_bytes()
                }),
                "wchan" => pidf(ino, mode, move || {
                    let ok = task::find_process(pid)
                        .is_some_and(|p| task::cred::may_look(&task::current().process, &p));
                    let w = sel.thread().ok().filter(|_| ok).map(|t| wchan_of(&t));
                    w.unwrap_or("0").as_bytes().to_vec()
                }),
                "latency" => ctl(
                    pid,
                    ino,
                    mode,
                    || Ok(b"Latency Top version : v0.1\n".to_vec()),
                    |_, b| Ok(b.len()),
                ),
                "cpu_resctrl_groups" => pidf(ino, mode, || b"res:\nmon:\n".to_vec()),
                "loginuid" => loginuid_file(sel, ino, mode),
                "sessionid" => pidf(ino, mode, move || {
                    sel.facts()
                        .map(|f| format!("{}", f.sessionid).into_bytes())
                        .unwrap_or_default()
                }),
                "coredump_filter" => coredump_filter_file(sel, ino, mode),
                "projid_map" => userns_file(sel, ino, "projid_map"),
                "timers" => pidf(ino, mode, move || {
                    task::find_process(pid)
                        .map(|p| task::itimer::proc_timers(&p).into_bytes())
                        .unwrap_or_default()
                }),
                "timerslack_ns" => timerslack_file(sel, ino, mode),
                "patch_state" => pidf(ino, mode, || b"-1\n".to_vec()),
                "arch_status" => pidf(ino, mode, arch_status),
                "ksm_merging_pages" => pidf(ino, mode, || b"0\n".to_vec()),
                "ksm_stat" => pidf(ino, mode, move || {
                    let any = task::find_process(pid).is_some_and(|p| {
                        p.mem_attrs().flags.load(Relaxed) & crate::syscall::prctl::MM_MERGE_ANY != 0
                    });
                    let yn = if any { "yes" } else { "no" };
                    format!("ksm_rmap_items 0\nksm_zero_pages 0\nksm_merging_pages 0\nksm_process_profit 0\nksm_merge_any: {yn}\nksm_mergeable: {yn}\n").into_bytes()
                }),
                "task" => task_list_dir(sel),
                _ => return Err(ENOENT),
            };
            Ok(PidFile::of(sel, name, n))
        }),
    })
}

/// /proc/PID/task: one directory per thread.
fn task_list_dir(sel: Sel) -> Arc<dyn Node> {
    let pid = sel.pid;
    Arc::new(Dir {
        order: DirOrder::List,
        ino: ino_for(pid, 4, 0),
        mode: 0o555,
        owner: Some(pid),

        count_subdirs: true,
        self_access: false,
        sized: false,
        parent: None,
        own: None,
        of: Some((sel, Held::Closed)),
        root: None,
        list: Arc::new(move || {
            task::find_process(pid)
                .map(|p| {
                    let v = p.threads.lock();
                    let ended = v.first().is_none_or(|t| t.tid() != pid);
                    ended
                        .then_some(pid)
                        .into_iter()
                        .chain(v.iter().map(|t| t.tid()))
                        .map(|t| (vnr(t).to_string(), Kind::Dir))
                        .collect()
                })
                .unwrap_or_default()
        }),
        get: Arc::new(move |n| {
            let tid: u32 = n.parse().map_err(|_| ENOENT)?;
            // The first thread's stays once it has ended.
            let t = match tid == vnr(pid) {
                true => pid,
                false => crate::pidns::find_task(tid)
                    .filter(|t| t.pid() == pid)
                    .ok_or(ENOENT)?
                    .tid(),
            };
            Ok(task_dir(Sel {
                tid: Some(t),
                whole: false,
                ..sel
            }))
        }),
    })
}

/// /proc/PID/comm: the thread's name; writable within its thread group
/// (the first 15 bytes, up to a NUL), else EINVAL, as Linux.
fn comm_file(sel: Sel, ino: u64) -> Arc<dyn Node> {
    Arc::new(CtlFile {
        ino,
        pos: CtlPos::Stream,
        mode: 0o644,
        owner: Box::new(move || dump_owner(sel.pid)),
        get: Arc::new(ok(move || {
            sel.facts()
                .map(|f| format!("{}\n", f.comm).into_bytes())
                .unwrap_or_default()
        })),
        put: Box::new(move |_off, buf| {
            let t = sel.thread().map_err(|_| ESRCH)?;
            if t.pid() != task::current().pid() {
                return Err(EINVAL);
            }
            let b = &buf[..buf.len().min(15)];
            let mut b = &b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())];
            if let Some(x) = b.strip_suffix(b"\n") {
                b = x;
            }
            t.inner.lock().comm = String::from_utf8_lossy(b).into_owned();
            Ok(buf.len())
        }),
    })
}

/// /proc/PID/task/TID/children: pids of the children that thread created
/// (a dead creator's children count as the main thread's).
fn children_of(sel: Sel) -> String {
    use core::sync::atomic::Ordering::Relaxed;
    let (Some(p), Some(tid)) = (sel.process(), sel.tid) else {
        return String::new();
    };
    let threads: Vec<u32> = p.threads.lock().iter().map(|t| t.tid()).collect();
    let mut out = String::new();
    for c in p.children.lock().iter() {
        let by = c.parent_tid.load(Relaxed);
        let owner = if threads.contains(&by) { by } else { p.pid };
        if owner == tid {
            out += &format!("{} ", vnr(c.pid));
        }
    }
    out
}

/// /proc/PID/limits.
fn limits_text(p: &Process) -> String {
    const ROWS: [(&str, &str); 16] = [
        ("Max cpu time", "seconds"),
        ("Max file size", "bytes"),
        ("Max data size", "bytes"),
        ("Max stack size", "bytes"),
        ("Max core file size", "bytes"),
        ("Max resident set", "bytes"),
        ("Max processes", "processes"),
        ("Max open files", "files"),
        ("Max locked memory", "bytes"),
        ("Max address space", "bytes"),
        ("Max file locks", "locks"),
        ("Max pending signals", "signals"),
        ("Max msgqueue size", "bytes"),
        ("Max nice priority", ""),
        ("Max realtime priority", ""),
        ("Max realtime timeout", "us"),
    ];
    let rl = *p.rlimits.lock();
    let v = |x: u64| {
        if x == u64::MAX {
            "unlimited".to_string()
        } else {
            x.to_string()
        }
    };
    let mut s = format!(
        "{:<25} {:<20} {:<20} {:<10}\n",
        "Limit", "Soft Limit", "Hard Limit", "Units"
    );
    for (i, (name, unit)) in ROWS.iter().enumerate() {
        s += &format!("{:<25} {:<20} {:<20} ", name, v(rl[i].0), v(rl[i].1));
        if !unit.is_empty() {
            s += &format!("{unit:<10}");
        }
        s.push('\n');
    }
    s
}

/// A process's mount namespace, and its root there.
#[derive(Clone)]
struct MntView {
    ns: Arc<super::path::MntNs>,
    root: String,
}

/// None for a dead process.
fn mnt_view(sel: Sel) -> Option<MntView> {
    let ns = live_ns(sel)?.mnt;
    let t = sel.thread().ok()?;
    let root = t.fs().lock().root_path.clone();
    Some(MntView { ns, root })
}

/// /proc/PID/{mounts,mountinfo,mountstats}: opened, it stays with the
/// namespace and root the process had then.
struct MntFile {
    sel: Sel,
    ino: u64,
    own: Arc<Owner>,
    mode: u32,
    polls: Polls,
    show: fn(&MntView) -> String,
}

impl MntFile {
    fn pinned(&self) -> KResult<Arc<GenFile>> {
        let (v, show) = (mnt_view(self.sel).ok_or(EINVAL)?, self.show);
        Ok(Arc::new(GenFile {
            proc_reg: false,
            ino: self.ino,
            polls: self.polls,
            mode: self.mode,
            changes: (self.polls == Polls::Reads).then(|| v.ns.changes.clone()),
            owner: Some(self.own.clone()),
            genf: Box::new(move || show(&v).into_bytes()),
        }))
    }
}

impl Node for MntFile {
    fn stat(&self) -> Stat {
        self.own.of(stat_of(self.ino, S_IFREG | self.mode, 0))
    }
    fn open(self: Arc<Self>, f: u32) -> KResult<Arc<dyn Node>> {
        self.pinned()?.open(f)
    }
    fn read_at(&self, off: u64, buf: &mut [u8], nb: bool) -> KResult<usize> {
        self.pinned()?.read_at(off, buf, nb)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// The mounts that can be reached from the view's root, relative to it (its
/// root entry first).
fn ns_mounts(v: &MntView) -> Vec<(super::path::MountInfo, Arc<dyn Node>)> {
    let rp = &v.root;
    super::path::mount_entries_in(&v.ns)
        .into_iter()
        .filter_map(|m| {
            let t = super::path::beneath(&m.info.target, rp)?;
            Some((
                super::path::MountInfo {
                    target: t,
                    ..m.info
                },
                m.root,
            ))
        })
        .collect()
}

/// Filesystem-specific options shown after the generic ones.
fn fs_options(fstype: &str, dev: u64) -> String {
    match fstype {
        "devpts" => crate::pty::show_options(dev),
        "tmpfs" => crate::fs::tmpfs::show_options(dev),
        "ramfs" => match crate::fs::tmpfs::ramfs_mode(dev) {
            Some(m) if m != 0o755 => alloc::format!(",mode={m:o}"),
            _ => String::new(),
        },
        "proc" => show_options(dev),
        _ => String::new(),
    }
}

fn mounts(v: &MntView) -> String {
    let mut s = String::new();
    for (m, _) in ns_mounts(v) {
        if m.target == "/" && m.fstype == "rootfs" {
            s += "rootfs / rootfs rw 0 0\n";
            continue;
        }
        s += &format!(
            "{} {} {} {}{}{} 0 0\n",
            m.source,
            m.target,
            m.fstype,
            if m.ro || path::sb_ro(m.dev) {
                "ro"
            } else {
                "rw"
            },
            path::attr_opts(m.attrs),
            fs_options(&m.fstype, m.dev)
        );
    }
    s
}

fn mountinfo(v: &MntView) -> String {
    let mut s = String::new();
    for m in super::path::mount_entries_in(&v.ns) {
        let Some(target) = super::path::beneath(&m.info.target, &v.root) else {
            continue;
        };
        // The mount's own read-only flag, then its superblock's
        // (/proc/mounts shows either).
        let sb = path::sb_ro(m.info.dev);
        let o = if m.info.ro { "ro" } else { "rw" };
        let so = if sb { "ro" } else { "rw" };
        let dev = m.info.dev;
        s += &format!(
            "{} {} {}:{} {} {} {}{} - {} {} {}{}\n",
            m.id,
            m.parent_id,
            (dev >> 8) & 0xfff | (dev >> 32) & !0xfff,
            dev & 0xff | (dev >> 12) & !0xff,
            m.info.root,
            target,
            o,
            path::attr_opts(m.info.attrs),
            m.info.fstype,
            m.info.source,
            so,
            fs_options(&m.info.fstype, m.info.dev)
        );
    }
    s
}

fn loadavg() -> String {
    use core::sync::atomic::Ordering::Relaxed;
    let f = |i: usize| {
        let v = task::acct::LOADAVG[i].load(Relaxed);
        format!("{}.{:02}", v >> 11, ((v & 2047) * 100) >> 11)
    };
    let all = task::all_processes();
    let running = all
        .iter()
        .flat_map(|p| p.threads.lock().clone())
        .filter(|t| matches!(t.state(), task::State::Running | task::State::Runnable))
        .count();
    let last = all.iter().map(|p| vnr(p.pid)).max().unwrap_or(1);
    format!(
        "{} {} {} {}/{} {}\n",
        f(0),
        f(1),
        f(2),
        running,
        all.len(),
        last
    )
}

/// A fixed /proc directory of `names` (Linux's order: length, then name),
/// each made by `make(ino, name)`; entries made by small_dir are
/// directories, the rest files.
fn small_dir(
    ino: u64,
    names: &'static [&'static str],
    make: fn(u64, &str) -> Arc<dyn Node>,
) -> Arc<dyn Node> {
    Arc::new(Dir {
        order: DirOrder::LenName,
        ino,
        mode: 0o555,
        owner: None,
        count_subdirs: true,
        self_access: false,
        sized: false,
        parent: None,
        own: None,
        of: None,
        root: None,
        list: Arc::new(move || {
            names
                .iter()
                .map(|n| {
                    let i = 0x0800_0000 + ino * 16 + 1;
                    let k = if make(i, n).stat().mode & S_IFMT == S_IFDIR {
                        Kind::Dir
                    } else {
                        Kind::File
                    };
                    (n.to_string(), k)
                })
                .collect()
        }),
        get: Arc::new(move |name| {
            let i = names.iter().position(|n| *n == name).ok_or(ENOENT)?;
            Ok(make(0x0800_0000 + ino * 16 + 1 + i as u64, names[i]))
        }),
    })
}

/// /proc/driver/rtc as Linux's rtc_proc_show for the CMOS clock: its time,
/// the alarm (registers clear: midnight, next due), and the chip's fixed
/// settings.
fn rtc_proc() -> String {
    let t = crate::arch::time::rtc_read();
    let date = |t: u64| {
        let days = (t / 86400) as i64;
        let (y, m, d) = crate::arch::time::civil_from_days(days);
        format!("{y:04}-{m:02}-{d:02}")
    };
    let s = t % 86400;
    let alarm_day = if s == 0 { t } else { t + 86400 };
    format!(
        "rtc_time\t: {:02}:{:02}:{:02}\nrtc_date\t: {}\nalrm_time\t: 00:00:00\nalrm_date\t: {}\n\
         alarm_IRQ\t: no\nalrm_pending\t: no\nupdate IRQ enabled\t: no\nperiodic IRQ enabled\t: no\n\
         periodic IRQ frequency\t: 1024\nmax user IRQ frequency\t: 64\n24hr\t\t: yes\n\
         periodic_IRQ\t: no\nupdate_IRQ\t: no\nHPET_emulated\t: yes\nBCD\t\t: yes\n\
         DST_enable\t: no\nperiodic_freq\t: 1024\nbatt_status\t: okay\n",
        s / 3600,
        s / 60 % 60,
        s % 60,
        date(t),
        date(alarm_day)
    )
}

/// /proc/schedstat (version 17): per CPU the run-queue counters (the
/// schedstats ones stay 0 while schedstats are off, Linux's default), its
/// time running tasks, and with more than one CPU the MC domain line.
fn schedstat() -> String {
    use core::sync::atomic::Ordering::Relaxed;
    let ms = crate::arch::time::monotonic_ns() / 1_000_000;
    // Jiffies at HZ 1000 from Linux's INITIAL_JIFFIES (-300 s, 32 bits).
    let jiffies = u32::MAX as u64 + 1 - 300_000 + ms;
    let mut out = format!("version 17\ntimestamp {jiffies}\n");
    let n = crate::smp::ncpus();
    for c in 0..n {
        let st = &crate::smp::cpu(c).stat;
        let busy =
            (st[0].load(Relaxed) + st[1].load(Relaxed)) * (1_000_000_000 / crate::arch::time::HZ);
        out += &format!("cpu{c} 0 0 0 0 0 0 {busy} 0 0\n");
        if n > 1 {
            let mask = if n >= 64 { u64::MAX } else { (1u64 << n) - 1 };
            out += &format!("domain0 MC {mask:x}{}\n", " 0".repeat(45));
        }
    }
    out
}

/// /proc/sysrq-trigger: write-only; keys are taken but nothing is done.
struct SysrqTrigger {
    ino: u64,
}

impl Node for SysrqTrigger {
    fn stat(&self) -> Stat {
        stat_of(self.ino, S_IFREG | 0o200, 0)
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn read_at(&self, _off: u64, _buf: &mut [u8], _nb: bool) -> KResult<usize> {
        Err(EIO)
    }
    fn write_at(&self, _off: u64, buf: &[u8], _nb: bool) -> KResult<usize> {
        Ok(buf.len())
    }
    fn truncate(&self, _len: u64) -> KResult<()> {
        Ok(())
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// /proc/kmsg: the kernel log ring read as syslog(2)'s READ, sharing its
/// unread position; needs CAP_SYSLOG.
struct Kmsg {
    ino: u64,
}

impl Node for Kmsg {
    fn stat(&self) -> Stat {
        stat_of(self.ino, S_IFREG | 0o400, 0)
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        const CAP_SYSLOG: u32 = 34;
        if !crate::task::cred::ns_capable(&crate::userns::init(), CAP_SYSLOG) {
            return Err(EPERM);
        }
        Ok(self)
    }
    fn is_stream(&self) -> bool {
        true
    }
    fn read_at(&self, _off: u64, buf: &mut [u8], nb: bool) -> KResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let v = crate::task::wait::wait_event(&[&crate::console::READERS], None, true, || {
            let mut log = crate::console::log();
            if log.unread() > 0 {
                Some(Ok(log.take(buf.len())))
            } else if nb {
                Some(Err(EAGAIN))
            } else {
                None
            }
        })
        .map_err(|_| ERESTARTSYS)??;
        buf[..v.len()].copy_from_slice(&v);
        Ok(v.len())
    }
    fn poll(&self) -> u16 {
        if crate::console::log().unread() > 0 {
            POLL_READ
        } else {
            0
        }
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

fn proc_stat() -> String {
    use core::sync::atomic::Ordering::Relaxed;
    use task::acct::*;
    // /proc/stat is in USER_HZ (100) units.
    let d = crate::arch::time::HZ / 100;
    let (u, s, i) = (
        CPU_USER.load(Relaxed) / d,
        CPU_SYS.load(Relaxed) / d,
        CPU_IDLE.load(Relaxed) / d,
    );
    let boot = crate::ns::clock_to_ns(7, crate::arch::time::monotonic_ns());
    let btime = crate::arch::time::realtime_ns().saturating_sub(boot) / 1_000_000_000;
    let threads: Vec<_> = task::all_processes()
        .iter()
        .flat_map(|p| p.threads.lock().clone())
        .collect();
    let running = threads
        .iter()
        .filter(|t| matches!(t.state(), task::State::Running | task::State::Runnable))
        .count();
    let blocked = threads
        .iter()
        .filter(|t| t.state() == task::State::Uninterruptible)
        .count();
    let mut out = format!("cpu  {u} 0 {s} {i} 0 0 0 0 0 0\n");
    for c in 0..crate::smp::ncpus() {
        let st = &crate::smp::cpu(c).stat;
        let [u, s, i] = [0, 1, 2].map(|k| st[k].load(Relaxed) / d);
        out += &format!("cpu{c} {u} 0 {s} {i} 0 0 0 0 0 0\n");
    }
    out + &format!(
        "intr 0\nctxt {}\nbtime {btime}\nprocesses {}\nprocs_running {}\nprocs_blocked {blocked}\nsoftirq 0\n",
        CTXT.load(Relaxed),
        FORKS.load(Relaxed) + 1,
        running,
    )
}

fn meminfo() -> String {
    let (free, total) = crate::mm::frame::stats();
    let (f, t) = (free as u64 * 4, total as u64 * 4);
    let threads: u64 = crate::task::all_processes()
        .iter()
        .map(|p| p.threads.lock().len() as u64)
        .sum();
    let stacks = threads * crate::task::KSTACK_SIZE as u64 / 1024;
    // Linux 7.0's keys and layout (show_val_kb: the key padded to 16, the
    // value to 8). Only what Lynux tracks is non-zero; no swap, no huge
    // page pool, all memory direct-mapped in 2 MiB pages.
    let kb: &[(&str, u64)] = &[
        ("MemTotal", t),
        ("MemFree", f),
        ("MemAvailable", f),
        ("Buffers", 0),
        ("Cached", 0),
        ("SwapCached", 0),
        ("Active", 0),
        ("Inactive", 0),
        ("Active(anon)", 0),
        ("Inactive(anon)", 0),
        ("Active(file)", 0),
        ("Inactive(file)", 0),
        ("Unevictable", 0),
        ("Mlocked", 0),
        ("SwapTotal", 0),
        ("SwapFree", 0),
        ("Zswap", 0),
        ("Zswapped", 0),
        ("Dirty", 0),
        ("Writeback", 0),
        ("AnonPages", 0),
        ("Mapped", 0),
        ("Shmem", 0),
        ("KReclaimable", 0),
        ("Slab", 0),
        ("SReclaimable", 0),
        ("SUnreclaim", 0),
        ("KernelStack", stacks),
        ("PageTables", 0),
        ("SecPageTables", 0),
        ("NFS_Unstable", 0),
        ("Bounce", 0),
        ("WritebackTmp", 0),
        // vm.overcommit_ratio (50%) of RAM, no swap.
        ("CommitLimit", t / 2),
        ("Committed_AS", t - f),
        ("VmallocTotal", 34_359_738_367),
        ("VmallocUsed", 0),
        ("VmallocChunk", 0),
        ("Percpu", 0),
    ];
    let mut out = String::new();
    let row = |out: &mut String, k: &str, v: u64, unit: &str| {
        *out += &format!("{:<16}{:>8}{}\n", alloc::format!("{k}:"), v, unit);
    };
    for &(k, v) in kb {
        row(&mut out, k, v, " kB");
    }
    out += "HardwareCorrupted:     0 kB\n";
    for k in [
        "AnonHugePages",
        "ShmemHugePages",
        "ShmemPmdMapped",
        "FileHugePages",
        "FilePmdMapped",
        "CmaTotal",
        "CmaFree",
        "Unaccepted",
        "Balloon",
        "GPUActive",
        "GPUReclaim",
    ] {
        row(&mut out, k, 0, " kB");
    }
    for k in [
        "HugePages_Total",
        "HugePages_Free",
        "HugePages_Rsvd",
        "HugePages_Surp",
    ] {
        row(&mut out, k, 0, "");
    }
    row(&mut out, "Hugepagesize", 2048, " kB");
    row(&mut out, "Hugetlb", 0, " kB");
    row(&mut out, "DirectMap4k", 0, " kB");
    row(&mut out, "DirectMap2M", t, " kB");
    row(&mut out, "DirectMap1G", 0, " kB");
    out
}

/// /proc/vmstat keys, in Linux 7.0's order (x86-64, one NUMA node).
const VMSTAT_KEYS: &[&str] = &[
    "nr_free_pages",
    "nr_free_pages_blocks",
    "nr_zone_inactive_anon",
    "nr_zone_active_anon",
    "nr_zone_inactive_file",
    "nr_zone_active_file",
    "nr_zone_unevictable",
    "nr_zone_write_pending",
    "nr_mlock",
    "nr_zspages",
    "nr_free_cma",
    "nr_unaccepted",
    "numa_hit",
    "numa_miss",
    "numa_foreign",
    "numa_interleave",
    "numa_local",
    "numa_other",
    "nr_inactive_anon",
    "nr_active_anon",
    "nr_inactive_file",
    "nr_active_file",
    "nr_unevictable",
    "nr_slab_reclaimable",
    "nr_slab_unreclaimable",
    "nr_isolated_anon",
    "nr_isolated_file",
    "workingset_nodes",
    "workingset_refault_anon",
    "workingset_refault_file",
    "workingset_activate_anon",
    "workingset_activate_file",
    "workingset_restore_anon",
    "workingset_restore_file",
    "workingset_nodereclaim",
    "nr_anon_pages",
    "nr_mapped",
    "nr_file_pages",
    "nr_dirty",
    "nr_writeback",
    "nr_shmem",
    "nr_shmem_hugepages",
    "nr_shmem_pmdmapped",
    "nr_file_hugepages",
    "nr_file_pmdmapped",
    "nr_anon_transparent_hugepages",
    "nr_vmscan_write",
    "nr_vmscan_immediate_reclaim",
    "nr_dirtied",
    "nr_written",
    "nr_throttled_written",
    "nr_kernel_misc_reclaimable",
    "nr_foll_pin_acquired",
    "nr_foll_pin_released",
    "nr_kernel_stack",
    "nr_page_table_pages",
    "nr_sec_page_table_pages",
    "nr_iommu_pages",
    "nr_swapcached",
    "pgpromote_success",
    "pgpromote_candidate",
    "pgpromote_candidate_nrl",
    "pgdemote_kswapd",
    "pgdemote_direct",
    "pgdemote_khugepaged",
    "pgdemote_proactive",
    "nr_hugetlb",
    "nr_balloon_pages",
    "nr_kernel_file_pages",
    "nr_gpu_active",
    "nr_gpu_reclaim",
    "nr_dirty_threshold",
    "nr_dirty_background_threshold",
    "nr_memmap_pages",
    "nr_memmap_boot_pages",
    "pgpgin",
    "pgpgout",
    "pswpin",
    "pswpout",
    "pgalloc_dma",
    "pgalloc_dma32",
    "pgalloc_normal",
    "pgalloc_movable",
    "pgalloc_device",
    "allocstall_dma",
    "allocstall_dma32",
    "allocstall_normal",
    "allocstall_movable",
    "allocstall_device",
    "pgskip_dma",
    "pgskip_dma32",
    "pgskip_normal",
    "pgskip_movable",
    "pgskip_device",
    "pgfree",
    "pgactivate",
    "pgdeactivate",
    "pglazyfree",
    "pgfault",
    "pgmajfault",
    "pglazyfreed",
    "pgrefill",
    "pgreuse",
    "pgsteal_kswapd",
    "pgsteal_direct",
    "pgsteal_khugepaged",
    "pgsteal_proactive",
    "pgscan_kswapd",
    "pgscan_direct",
    "pgscan_khugepaged",
    "pgscan_proactive",
    "pgscan_direct_throttle",
    "pgscan_anon",
    "pgscan_file",
    "pgsteal_anon",
    "pgsteal_file",
    "zone_reclaim_success",
    "zone_reclaim_failed",
    "pginodesteal",
    "slabs_scanned",
    "kswapd_inodesteal",
    "kswapd_low_wmark_hit_quickly",
    "kswapd_high_wmark_hit_quickly",
    "pageoutrun",
    "pgrotated",
    "drop_pagecache",
    "drop_slab",
    "oom_kill",
    "numa_pte_updates",
    "numa_huge_pte_updates",
    "numa_hint_faults",
    "numa_hint_faults_local",
    "numa_pages_migrated",
    "pgmigrate_success",
    "pgmigrate_fail",
    "thp_migration_success",
    "thp_migration_fail",
    "thp_migration_split",
    "compact_migrate_scanned",
    "compact_free_scanned",
    "compact_isolated",
    "compact_stall",
    "compact_fail",
    "compact_success",
    "compact_daemon_wake",
    "compact_daemon_migrate_scanned",
    "compact_daemon_free_scanned",
    "htlb_buddy_alloc_success",
    "htlb_buddy_alloc_fail",
    "cma_alloc_success",
    "cma_alloc_fail",
    "unevictable_pgs_culled",
    "unevictable_pgs_scanned",
    "unevictable_pgs_rescued",
    "unevictable_pgs_mlocked",
    "unevictable_pgs_munlocked",
    "unevictable_pgs_cleared",
    "unevictable_pgs_stranded",
    "thp_fault_alloc",
    "thp_fault_fallback",
    "thp_fault_fallback_charge",
    "thp_collapse_alloc",
    "thp_collapse_alloc_failed",
    "thp_file_alloc",
    "thp_file_fallback",
    "thp_file_fallback_charge",
    "thp_file_mapped",
    "thp_split_page",
    "thp_split_page_failed",
    "thp_deferred_split_page",
    "thp_underused_split_page",
    "thp_split_pmd",
    "thp_scan_exceed_none_pte",
    "thp_scan_exceed_swap_pte",
    "thp_scan_exceed_share_pte",
    "thp_split_pud",
    "thp_zero_page_alloc",
    "thp_zero_page_alloc_failed",
    "thp_swpout",
    "thp_swpout_fallback",
    "balloon_inflate",
    "balloon_deflate",
    "balloon_migrate",
    "swap_ra",
    "swap_ra_hit",
    "swpin_zero",
    "swpout_zero",
    "ksm_swpin_copy",
    "cow_ksm",
    "zswpin",
    "zswpout",
    "zswpwb",
    "direct_map_level2_splits",
    "direct_map_level3_splits",
    "direct_map_level2_collapses",
    "direct_map_level3_collapses",
    "nr_unstable",
];

/// /proc/vmstat: free pages from the frame allocator and OOM kills; the
/// other counters (paging, swap, reclaim) are not kept and read 0.
fn vmstat() -> String {
    let (free, _) = crate::mm::frame::stats();
    let mut out = String::new();
    for k in VMSTAT_KEYS {
        let v = match *k {
            "nr_free_pages" => free as u64,
            "oom_kill" => crate::oom::KILLS.load(core::sync::atomic::Ordering::Relaxed),
            _ => 0,
        };
        out += &format!("{k} {v}\n");
    }
    out
}

/// Linux 7.0's /proc/cpuinfo flag names (cpufeatures.h): (word, bit,
/// name), in its order. The words are cpu_words(); hidden flags have no
/// row.
const CPU_FLAGS: &[(usize, u8, &str)] = &[
    (0, 0, "fpu"),
    (0, 1, "vme"),
    (0, 2, "de"),
    (0, 3, "pse"),
    (0, 4, "tsc"),
    (0, 5, "msr"),
    (0, 6, "pae"),
    (0, 7, "mce"),
    (0, 8, "cx8"),
    (0, 9, "apic"),
    (0, 11, "sep"),
    (0, 12, "mtrr"),
    (0, 13, "pge"),
    (0, 14, "mca"),
    (0, 15, "cmov"),
    (0, 16, "pat"),
    (0, 17, "pse36"),
    (0, 18, "pn"),
    (0, 19, "clflush"),
    (0, 21, "dts"),
    (0, 22, "acpi"),
    (0, 23, "mmx"),
    (0, 24, "fxsr"),
    (0, 25, "sse"),
    (0, 26, "sse2"),
    (0, 27, "ss"),
    (0, 28, "ht"),
    (0, 29, "tm"),
    (0, 30, "ia64"),
    (0, 31, "pbe"),
    (1, 11, "syscall"),
    (1, 19, "mp"),
    (1, 20, "nx"),
    (1, 22, "mmxext"),
    (1, 25, "fxsr_opt"),
    (1, 26, "pdpe1gb"),
    (1, 27, "rdtscp"),
    (1, 29, "lm"),
    (1, 30, "3dnowext"),
    (1, 31, "3dnow"),
    (3, 0, "cxmmx"),
    (3, 1, "k6_mtrr"),
    (3, 2, "cyrix_arr"),
    (3, 3, "centaur_mcr"),
    (3, 4, "k8"),
    (3, 5, "zen5"),
    (3, 6, "zen6"),
    (3, 8, "constant_tsc"),
    (3, 9, "up"),
    (3, 10, "art"),
    (3, 11, "arch_perfmon"),
    (3, 12, "pebs"),
    (3, 13, "bts"),
    (3, 16, "rep_good"),
    (3, 17, "amd_lbr_v2"),
    (3, 19, "acc_power"),
    (3, 20, "nopl"),
    (3, 22, "xtopology"),
    (3, 23, "tsc_reliable"),
    (3, 24, "nonstop_tsc"),
    (3, 25, "cpuid"),
    (3, 26, "extd_apicid"),
    (3, 27, "amd_dcm"),
    (3, 28, "aperfmperf"),
    (3, 29, "rapl"),
    (3, 30, "nonstop_tsc_s3"),
    (3, 31, "tsc_known_freq"),
    (4, 0, "pni"),
    (4, 1, "pclmulqdq"),
    (4, 2, "dtes64"),
    (4, 3, "monitor"),
    (4, 4, "ds_cpl"),
    (4, 5, "vmx"),
    (4, 6, "smx"),
    (4, 7, "est"),
    (4, 8, "tm2"),
    (4, 9, "ssse3"),
    (4, 10, "cid"),
    (4, 11, "sdbg"),
    (4, 12, "fma"),
    (4, 13, "cx16"),
    (4, 14, "xtpr"),
    (4, 15, "pdcm"),
    (4, 17, "pcid"),
    (4, 18, "dca"),
    (4, 19, "sse4_1"),
    (4, 20, "sse4_2"),
    (4, 21, "x2apic"),
    (4, 22, "movbe"),
    (4, 23, "popcnt"),
    (4, 24, "tsc_deadline_timer"),
    (4, 25, "aes"),
    (4, 26, "xsave"),
    (4, 28, "avx"),
    (4, 29, "f16c"),
    (4, 30, "rdrand"),
    (4, 31, "hypervisor"),
    (6, 0, "lahf_lm"),
    (6, 1, "cmp_legacy"),
    (6, 2, "svm"),
    (6, 3, "extapic"),
    (6, 4, "cr8_legacy"),
    (6, 5, "abm"),
    (6, 6, "sse4a"),
    (6, 7, "misalignsse"),
    (6, 8, "3dnowprefetch"),
    (6, 9, "osvw"),
    (6, 10, "ibs"),
    (6, 11, "xop"),
    (6, 12, "skinit"),
    (6, 13, "wdt"),
    (6, 15, "lwp"),
    (6, 16, "fma4"),
    (6, 17, "tce"),
    (6, 19, "nodeid_msr"),
    (6, 21, "tbm"),
    (6, 22, "topoext"),
    (6, 23, "perfctr_core"),
    (6, 24, "perfctr_nb"),
    (6, 26, "bpext"),
    (6, 27, "ptsc"),
    (6, 28, "perfctr_llc"),
    (6, 29, "mwaitx"),
    (7, 0, "ring3mwait"),
    (7, 1, "cpuid_fault"),
    (7, 2, "cpb"),
    (7, 3, "epb"),
    (7, 4, "cat_l3"),
    (7, 5, "cat_l2"),
    (7, 6, "cdp_l3"),
    (7, 8, "hw_pstate"),
    (7, 9, "proc_feedback"),
    (7, 11, "pti"),
    (7, 14, "intel_ppin"),
    (7, 15, "cdp_l2"),
    (7, 17, "ssbd"),
    (7, 18, "mba"),
    (7, 20, "perfmon_v2"),
    (7, 25, "ibrs"),
    (7, 26, "ibpb"),
    (7, 27, "stibp"),
    (7, 28, "zen"),
    (7, 30, "ibrs_enhanced"),
    (8, 0, "tpr_shadow"),
    (8, 1, "flexpriority"),
    (8, 2, "ept"),
    (8, 3, "vpid"),
    (8, 15, "vmmcall"),
    (8, 17, "ept_ad"),
    (8, 22, "tdx_guest"),
    (9, 0, "fsgsbase"),
    (9, 1, "tsc_adjust"),
    (9, 2, "sgx"),
    (9, 3, "bmi1"),
    (9, 4, "hle"),
    (9, 5, "avx2"),
    (9, 7, "smep"),
    (9, 8, "bmi2"),
    (9, 9, "erms"),
    (9, 10, "invpcid"),
    (9, 11, "rtm"),
    (9, 12, "cqm"),
    (9, 14, "mpx"),
    (9, 15, "rdt_a"),
    (9, 16, "avx512f"),
    (9, 17, "avx512dq"),
    (9, 18, "rdseed"),
    (9, 19, "adx"),
    (9, 20, "smap"),
    (9, 21, "avx512ifma"),
    (9, 23, "clflushopt"),
    (9, 24, "clwb"),
    (9, 25, "intel_pt"),
    (9, 26, "avx512pf"),
    (9, 27, "avx512er"),
    (9, 28, "avx512cd"),
    (9, 29, "sha_ni"),
    (9, 30, "avx512bw"),
    (9, 31, "avx512vl"),
    (10, 0, "xsaveopt"),
    (10, 1, "xsavec"),
    (10, 2, "xgetbv1"),
    (10, 3, "xsaves"),
    (10, 4, "xfd"),
    (12, 4, "avx_vnni"),
    (12, 5, "avx512_bf16"),
    (12, 7, "cmpccxadd"),
    (12, 8, "arch_perfmon_ext"),
    (12, 10, "fzrm"),
    (12, 11, "fsrs"),
    (12, 12, "fsrc"),
    (12, 18, "lkgs"),
    (12, 21, "amx_fp16"),
    (12, 23, "avx_ifma"),
    (12, 26, "lam"),
    (13, 0, "clzero"),
    (13, 1, "irperf"),
    (13, 2, "xsaveerptr"),
    (13, 4, "rdpru"),
    (13, 9, "wbnoinvd"),
    (13, 12, "amd_ibpb"),
    (13, 14, "amd_ibrs"),
    (13, 15, "amd_stibp"),
    (13, 17, "amd_stibp_always_on"),
    (13, 23, "amd_ppin"),
    (13, 24, "amd_ssbd"),
    (13, 25, "virt_ssbd"),
    (13, 26, "amd_ssb_no"),
    (13, 27, "cppc"),
    (13, 28, "amd_psfd"),
    (13, 29, "btc_no"),
    (13, 31, "brs"),
    (14, 0, "dtherm"),
    (14, 1, "ida"),
    (14, 2, "arat"),
    (14, 4, "pln"),
    (14, 6, "pts"),
    (14, 7, "hwp"),
    (14, 8, "hwp_notify"),
    (14, 9, "hwp_act_window"),
    (14, 10, "hwp_epp"),
    (14, 11, "hwp_pkg_req"),
    (14, 19, "hfi"),
    (15, 0, "npt"),
    (15, 1, "lbrv"),
    (15, 2, "svm_lock"),
    (15, 3, "nrip_save"),
    (15, 4, "tsc_scale"),
    (15, 5, "vmcb_clean"),
    (15, 6, "flushbyasid"),
    (15, 7, "decodeassists"),
    (15, 10, "pausefilter"),
    (15, 12, "pfthreshold"),
    (15, 13, "avic"),
    (15, 15, "v_vmsave_vmload"),
    (15, 16, "vgif"),
    (15, 18, "x2avic"),
    (15, 20, "v_spec_ctrl"),
    (15, 25, "vnmi"),
    (15, 28, "svme_addr_chk"),
    (16, 1, "avx512vbmi"),
    (16, 2, "umip"),
    (16, 3, "pku"),
    (16, 4, "ospke"),
    (16, 5, "waitpkg"),
    (16, 6, "avx512_vbmi2"),
    (16, 8, "gfni"),
    (16, 9, "vaes"),
    (16, 10, "vpclmulqdq"),
    (16, 11, "avx512_vnni"),
    (16, 12, "avx512_bitalg"),
    (16, 13, "tme"),
    (16, 14, "avx512_vpopcntdq"),
    (16, 16, "la57"),
    (16, 22, "rdpid"),
    (16, 24, "bus_lock_detect"),
    (16, 25, "cldemote"),
    (16, 27, "movdiri"),
    (16, 28, "movdir64b"),
    (16, 29, "enqcmd"),
    (16, 30, "sgx_lc"),
    (17, 0, "overflow_recov"),
    (17, 1, "succor"),
    (17, 3, "smca"),
    (18, 2, "avx512_4vnniw"),
    (18, 3, "avx512_4fmaps"),
    (18, 4, "fsrm"),
    (18, 8, "avx512_vp2intersect"),
    (18, 10, "md_clear"),
    (18, 14, "serialize"),
    (18, 16, "tsxldtrk"),
    (18, 18, "pconfig"),
    (18, 19, "arch_lbr"),
    (18, 20, "ibt"),
    (18, 22, "amx_bf16"),
    (18, 23, "avx512_fp16"),
    (18, 24, "amx_tile"),
    (18, 25, "amx_int8"),
    (18, 28, "flush_l1d"),
    (18, 29, "arch_capabilities"),
];

/// Linux's VMX feature names (vmxfeatures.h), for "vmx flags": (word, bit,
/// name), the words from vmx_words().
const VMX_FLAGS: &[(usize, u8, &str)] = &[
    (0, 5, "vnmi"),
    (0, 6, "preemption_timer"),
    (0, 7, "posted_intr"),
    (0, 16, "invvpid"),
    (0, 17, "ept_x_only"),
    (0, 18, "ept_ad"),
    (0, 19, "ept_1gb"),
    (0, 20, "ept_5level"),
    (0, 24, "flexpriority"),
    (0, 25, "apicv"),
    (1, 3, "tsc_offset"),
    (1, 21, "vtpr"),
    (1, 27, "mtf"),
    (2, 0, "vapic"),
    (2, 1, "ept"),
    (2, 5, "vpid"),
    (2, 7, "unrestricted_guest"),
    (2, 8, "vapic_reg"),
    (2, 9, "vid"),
    (2, 10, "ple"),
    (2, 14, "shadow_vmcs"),
    (2, 17, "pml"),
    (2, 18, "ept_violation_ve"),
    (2, 22, "ept_mode_based_exec"),
    (2, 25, "tsc_scaling"),
    (2, 26, "usr_wait_pause"),
    (2, 31, "notify_vm_exiting"),
    (3, 4, "ipi_virt"),
];

/// The VMX capability words Linux's init_vmx_capabilities builds from the
/// VMX MSRs: misc (pin-based controls, EPT/VPID capabilities and the
/// aggregate APIC features), primary, secondary and tertiary controls.
fn vmx_words() -> Option<[u32; 4]> {
    use crate::arch::msr::rdmsr_safe;
    if crate::arch::cpuid(1, 0).2 & (1 << 5) == 0 {
        return None;
    }
    let high = |m: u32| rdmsr_safe(m).map_or(0, |v| (v >> 32) as u32);
    let pin = high(0x481);
    let primary = high(0x482);
    let secondary = if primary & (1 << 31) != 0 {
        high(0x48b)
    } else {
        0
    };
    let tertiary = if primary & (1 << 17) != 0 {
        rdmsr_safe(0x492).unwrap_or(0) as u32
    } else {
        0
    };
    let funcs = if secondary & (1 << 13) != 0 {
        rdmsr_safe(0x491).unwrap_or(0) as u32
    } else {
        0
    };
    let mut misc = (pin & 0xffff) | ((funcs & 0xf) << 28);
    if secondary & ((1 << 1) | (1 << 5)) != 0 {
        let cap = rdmsr_safe(0x48c).unwrap_or(0);
        let (ept, vpid) = (cap as u32, (cap >> 32) as u32);
        for (bit, flag) in [(0, 17), (21, 18), (17, 19), (7, 20)] {
            if ept & (1 << bit) != 0 {
                misc |= 1 << flag;
            }
        }
        if vpid & 1 != 0 {
            misc |= 1 << 16;
        }
    }
    let vtpr = primary & (1 << 21) != 0;
    if vtpr && secondary & 1 != 0 {
        misc |= 1 << 24;
    }
    if vtpr && secondary & (1 << 8) != 0 && secondary & (1 << 9) != 0 && pin & (1 << 7) != 0 {
        misc |= 1 << 25;
    }
    Some([misc, primary, secondary, tertiary])
}

/// "vmx flags" as Linux prints it; None without VMX.
fn vmx_flags() -> Option<String> {
    let w = vmx_words()?;
    let names: Vec<&str> = VMX_FLAGS
        .iter()
        .filter(|&&(word, bit, _)| w[word] & (1 << bit) != 0)
        .map(|r| r.2)
        .collect();
    Some(names.join(" "))
}

/// The capability words Linux's /proc/cpuinfo flags come from: CPUID
/// leaves where Linux reads them, and its synthetic words (3, 7, 8, and
/// vnmi in 15) as it sets them on this kind of CPU. Lynux does not isolate
/// page tables, so no pti; vector extensions need their XSAVE state, and
/// la57 and ospke the paging and protection keys Lynux does not enable.
fn cpu_words() -> [u32; 19] {
    use crate::arch::cpuid;
    let max = cpuid(0, 0).0;
    let ext = cpuid(0x8000_0000, 0).0;
    let leaf = |l: u32, s: u32| {
        let ok = if l >= 0x8000_0000 { l <= ext } else { l <= max };
        if ok { cpuid(l, s) } else { (0, 0, 0, 0) }
    };
    let (_, b0, c, d) = cpuid(0, 0);
    let intel = (b0, d, c) == (0x756e_6547, 0x4965_6e69, 0x6c65_746e);
    let fam = (cpuid(1, 0).0 >> 8) & 0xf;
    let mut w = [0u32; 19];
    w[0] = leaf(1, 0).3;
    // AMD's copies of word 0's bits have no names here.
    w[1] = leaf(0x8000_0001, 0).3;
    w[4] = leaf(1, 0).2 & !(1 << 27);
    w[6] = leaf(0x8000_0001, 0).2;
    w[9] = leaf(7, 0).1;
    w[10] = leaf(0xd, 1).0;
    w[12] = leaf(7, 1).0;
    // AMD's speculation bits, which KVM also offers Intel guests: Linux
    // lists them on AMD only.
    if !intel {
        w[13] = leaf(0x8000_0008, 0).1;
    }
    w[14] = leaf(6, 0).0;
    w[16] = leaf(7, 0).2 & !((1 << 4) | (1 << 16));
    w[17] = leaf(0x8000_0007, 0).1;
    w[18] = leaf(7, 0).3;
    if w[6] & (1 << 2) != 0 {
        w[15] = leaf(0x8000_000a, 0).3;
    }
    // Word 3.
    let set = |w: &mut [u32; 19], word: usize, bit: u32| w[word] |= 1 << bit;
    if leaf(0x8000_0007, 0).3 & (1 << 8) != 0 {
        set(&mut w, 3, 8);
        set(&mut w, 3, 24);
    }
    let pm = leaf(0xa, 0).0;
    if intel && pm & 0xff != 0 && (pm >> 8) & 0xff > 1 {
        set(&mut w, 3, 11);
    }
    if intel && fam == 6 {
        set(&mut w, 3, 16);
    }
    set(&mut w, 3, 20);
    if max >= 0xb && cpuid(0xb, 0).1 != 0 {
        set(&mut w, 3, 22);
    }
    set(&mut w, 3, 25);
    // kvmclock calibrates the TSC (kvm_get_tsc_khz).
    let (_, h1, h2, h3) = cpuid(0x4000_0000, 0);
    let kvm = w[4] & (1 << 31) != 0 && (h1, h2, h3) == (0x4b4d_564b, 0x564b_4d56, 0x4d);
    if kvm && cpuid(0x4000_0001, 0).0 & ((1 << 0) | (1 << 3)) != 0 {
        set(&mut w, 3, 31);
    }
    // Word 7.
    if intel && crate::arch::msr::rdmsr_safe(0xce).is_some_and(|v| v & (1 << 31) != 0) {
        set(&mut w, 7, 1);
    }
    if w[18] & (1 << 31) != 0 || w[13] & (1 << 24) != 0 {
        set(&mut w, 7, 17);
    }
    if w[18] & (1 << 26) != 0 {
        set(&mut w, 7, 25);
        set(&mut w, 7, 26);
    }
    if w[18] & (1 << 27) != 0 {
        set(&mut w, 7, 27);
    }
    if cpu_bugs::ibrs_enhanced() {
        set(&mut w, 7, 30);
    }
    // Word 8 and vnmi, from the VMX capabilities.
    if let Some([misc, primary, secondary, _]) = vmx_words() {
        for (on, bit) in [
            (primary & (1 << 21) != 0, 0),
            (misc & (1 << 24) != 0, 1),
            (secondary & (1 << 1) != 0, 2),
            (secondary & (1 << 5) != 0, 3),
            (misc & (1 << 18) != 0, 17),
        ] {
            if on {
                set(&mut w, 8, bit);
            }
        }
        if misc & (1 << 5) != 0 {
            set(&mut w, 15, 25);
        }
    }
    w
}

fn cpu_flags() -> String {
    let xcr0 = crate::task::switch::xcr0();
    let w = cpu_words();
    let mut out = String::new();
    for &(word, bit, name) in CPU_FLAGS {
        let needs = if name.starts_with("avx512") || name.starts_with("amx") {
            if name.starts_with("amx") {
                0x60000
            } else {
                0xe0
            }
        } else if matches!(
            name,
            "avx" | "avx2" | "fma" | "f16c" | "vaes" | "vpclmulqdq" | "avx_vnni" | "avx_ifma"
        ) {
            4
        } else if name.starts_with("xsave") || name == "xgetbv1" || name == "xfd" {
            1
        } else if name == "mpx" {
            // Its bound registers' XSAVE state.
            0x18
        } else {
            0
        };
        // fsgsbase only where Lynux turned it on.
        let usable = name != "fsgsbase" || crate::arch::fsgsbase();
        if w[word] & (1 << bit) != 0 && xcr0 & needs == needs && usable {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(name);
        }
    }
    out
}

/// Largest cache (Linux's "cache size": L3, else L2) from CPUID leaf 4, in KiB.
fn cache_kb() -> u64 {
    let mut kb = 0;
    if crate::arch::cpuid(0, 0).0 < 4 {
        return 0;
    }
    for sub in 0..16 {
        let (a, b, c, _) = crate::arch::cpuid(4, sub);
        if a & 0x1f == 0 {
            break;
        }
        let ways = (b >> 22) as u64 + 1;
        let parts = ((b >> 12) & 0x3ff) as u64 + 1;
        let line = (b & 0xfff) as u64 + 1;
        let sets = c as u64 + 1;
        kb = kb.max(ways * parts * line * sets / 1024);
    }
    kb
}

fn cpuinfo() -> String {
    use crate::arch::cpuid;
    let mhz = crate::arch::time::tsc_hz() / 1_000_000;
    let n = crate::smp::ncpus();
    let flags = cpu_flags();
    let bugs = cpu_bugs::bugs();
    let bugs = if bugs.is_empty() {
        bugs
    } else {
        format!(" {bugs}")
    };
    let vmx = vmx_flags()
        .map(|v| format!("vmx flags\t: {v}\n"))
        .unwrap_or_default();
    let (level, vb, vc, vd) = cpuid(0, 0);
    let vendor: Vec<u8> = [vb, vd, vc].iter().flat_map(|r| r.to_le_bytes()).collect();
    let vendor = String::from_utf8_lossy(&vendor).into_owned();
    let (sig, misc, _, _) = cpuid(1, 0);
    let base_family = (sig >> 8) & 0xf;
    let family = base_family
        + if base_family == 0xf {
            (sig >> 20) & 0xff
        } else {
            0
        };
    let model = ((sig >> 4) & 0xf)
        | if base_family >= 6 {
            ((sig >> 16) & 0xf) << 4
        } else {
            0
        };
    let stepping = sig & 0xf;
    let ext = cpuid(0x8000_0000, 0).0;
    let name = if ext >= 0x8000_0004 {
        let b: Vec<u8> = (0x8000_0002..=0x8000_0004u32)
            .flat_map(|l| {
                let r = cpuid(l, 0);
                [r.0, r.1, r.2, r.3]
                    .into_iter()
                    .flat_map(|x| x.to_le_bytes())
            })
            .take_while(|&c| c != 0)
            .collect();
        String::from_utf8_lossy(&b).trim().into()
    } else {
        String::from("unknown")
    };
    // IA32_BIOS_SIGN_ID: write 0, CPUID(1), the revision is the high half.
    crate::arch::msr::wrmsr(0x8b, 0);
    cpuid(1, 0);
    let microcode = crate::arch::msr::rdmsr(0x8b) >> 32;
    let clflush = ((misc >> 8) & 0xff) * 8;
    let (phys, virt) = if ext >= 0x8000_0008 {
        let a = cpuid(0x8000_0008, 0).0;
        (a & 0xff, (a >> 8) & 0xff)
    } else {
        (36, 48)
    };
    // Power flags (CPUID 0x80000007 EDX), as Linux's x86_power_flags; bit 8
    // (invariant TSC) prints nothing.
    const POWER: [&str; 13] = [
        "ts",
        "fid",
        "vid",
        "ttp",
        "tm",
        "stc",
        "100mhzsteps",
        "hwpstate",
        "",
        "cpb",
        "eff_freq_ro",
        "proc_feedback",
        "acc_power",
    ];
    let pm = if ext >= 0x8000_0007 {
        cpuid(0x8000_0007, 0).3
    } else {
        0
    };
    let mut power = String::new();
    for i in 0..32 {
        if pm & (1 << i) != 0 {
            match POWER.get(i) {
                Some(&"") => {}
                Some(f) => power += &format!(" {f}"),
                None => power += &format!(" [{i}]"),
            }
        }
    }
    let cache = cache_kb();
    let fpu = if flags.split(' ').any(|f| f == "fpu") {
        "yes"
    } else {
        "no"
    };
    let mut out = String::new();
    for c in 0..n {
        let apic = crate::smp::cpu(c)
            .apic_id
            .load(core::sync::atomic::Ordering::Relaxed);
        out += &format!(
            "processor\t: {c}\nvendor_id\t: {vendor}\ncpu family\t: {family}\nmodel\t\t: {model}\nmodel name\t: {name}\nstepping\t: {stepping}\nmicrocode\t: {microcode:#x}\ncpu MHz\t\t: {mhz}.000\ncache size\t: {cache} KB\nphysical id\t: 0\nsiblings\t: {n}\ncore id\t\t: {c}\ncpu cores\t: {n}\napicid\t\t: {apic}\ninitial apicid\t: {apic}\nfpu\t\t: {fpu}\nfpu_exception\t: {fpu}\ncpuid level\t: {level}\nwp\t\t: yes\nflags\t\t: {flags}\n{vmx}bugs\t\t:{bugs}\nbogomips\t: {}.00\nclflush size\t: {clflush}\ncache_alignment\t: {clflush}\naddress sizes\t: {phys} bits physical, {virt} bits virtual\npower management:{power}\n\n",
            mhz * 2
        );
    }
    out
}

/// A /proc/<pid>/net file, of the network namespace the process had when it
/// was looked up (Linux PDE_NET).
struct NetFile {
    ino: u64,
    net: Arc<crate::net::NetNs>,
    name: &'static str,
    /// In this /proc/net directory.
    dir: Option<&'static str>,
}

impl NetFile {
    fn pinned(&self) -> KResult<Arc<GenFile>> {
        let ns = self.net.clone();
        let (name, dir) = (self.name, self.dir);
        Ok(Arc::new(GenFile {
            proc_reg: true,
            ino: self.ino,
            polls: Polls::Always,
            mode: 0o444,
            changes: None,
            owner: None,
            genf: Box::new(move || {
                match dir {
                    None => crate::net::procnet::file(&ns, name),
                    Some(d) => crate::net::procnet::dir_file(&ns, d, name),
                }
                .unwrap_or_default()
                .into_bytes()
            }),
        }))
    }
}

impl Node for NetFile {
    fn stat(&self) -> Stat {
        stat_of(self.ino, S_IFREG | 0o444, 0)
    }
    fn open(self: Arc<Self>, f: u32) -> KResult<Arc<dyn Node>> {
        self.pinned()?.open(f)
    }
    fn read_at(&self, off: u64, buf: &mut [u8], nb: bool) -> KResult<usize> {
        self.pinned()?.read_at(off, buf, nb)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// /proc/<pid>/net: the process's network namespace.
fn net_dir(sel: Sel) -> Arc<dyn Node> {
    let pid = sel.pid;
    use crate::net::procnet::{DIRS, FILES};
    Arc::new(Dir {
        order: DirOrder::LenName,
        ino: ino_for(pid, 6, 0),
        mode: 0o555,
        owner: Some(pid),

        count_subdirs: true,
        self_access: false,
        sized: false,
        parent: None,
        own: None,
        of: Some((sel, Held::Net)),
        root: None,
        list: Arc::new(move || {
            if live_ns(sel).is_none() {
                return Vec::new();
            }
            FILES
                .iter()
                .map(|n| (n.to_string(), Kind::File))
                .chain(DIRS.iter().map(|n| (n.to_string(), Kind::Dir)))
                .collect()
        }),
        get: Arc::new(move |name| {
            let net = live_ns(sel).ok_or(ENOENT)?.net;
            if let Some(d) = DIRS.iter().position(|n| *n == name) {
                return Ok(net_subdir(sel, d));
            }
            let i = FILES.iter().position(|n| *n == name).ok_or(ENOENT)?;
            Ok(Arc::new(NetFile {
                ino: ino_for(pid, 6, 1 + i as u32),
                net,
                name: FILES[i],
                dir: None,
            }))
        }),
    })
}

/// /proc/<pid>/net/{dev_snmp6,netfilter,stat}.
fn net_subdir(sel: Sel, d: usize) -> Arc<dyn Node> {
    let pid = sel.pid;
    use crate::net::procnet::{DIRS, dir_files};
    let files = move || {
        live_ns(sel)
            .map(|n| dir_files(&n.net, DIRS[d]))
            .unwrap_or_default()
    };
    Arc::new(Dir {
        order: DirOrder::LenName,
        ino: ino_for(pid, 6, 100 + d as u32),
        mode: 0o555,
        owner: Some(pid),
        count_subdirs: true,
        self_access: false,
        sized: false,
        parent: None,
        own: None,
        of: None,
        root: None,
        list: Arc::new(move || {
            files()
                .into_iter()
                .map(|n| (n.to_string(), Kind::File))
                .collect()
        }),
        get: Arc::new(move |name| {
            let all = files();
            let i = all.iter().position(|n| *n == name).ok_or(ENOENT)?;
            Ok(Arc::new(NetFile {
                ino: ino_for(pid, 6, 200 + 100 * d as u32 + i as u32),
                net: live_ns(sel).ok_or(ENOENT)?.net,
                name: all[i],
                dir: Some(DIRS[d]),
            }))
        }),
    })
}

/// proc mount options as parsed: only those given are applied.
#[derive(Clone, Copy, Default)]
pub struct ProcOpts {
    hidepid: Option<u8>,
    gid: Option<u32>,
    subset_pid: Option<bool>,
}

/// One proc mount's options (Linux proc_fs_info).
#[derive(Clone, Copy, Default)]
struct Opts {
    /// 0 off, 1 noaccess, 2 invisible, 4 ptraceable.
    hidepid: u8,
    /// Members of this group see every process (hidepid 1 and 2).
    gid: Option<u32>,
    /// subset=pid: only the process directories and self, thread-self.
    subset_pid: bool,
}

impl Opts {
    fn apply(&mut self, o: ProcOpts) {
        if let Some(h) = o.hidepid {
            self.hidepid = h;
        }
        if let Some(g) = o.gid {
            self.gid = Some(g);
        }
        if let Some(sp) = o.subset_pid {
            self.subset_pid = sp;
        }
    }

    /// Linux has_pid_permissions: may the caller see (`min` 2) or enter
    /// (`min` 1) the directory of process `pid`?
    fn allows(&self, pid: u32, min: u8) -> bool {
        let Some(p) = task::find_process(pid) else {
            return true;
        };
        let ptraceable = || crate::task::cred::may_look(&task::current().process, &p);
        if self.hidepid == 4 {
            return ptraceable();
        }
        if self.hidepid < min || self.gid.is_some_and(super::perm::in_group) {
            return true;
        }
        ptraceable()
    }
}

/// Parse proc mount option `key`.
pub fn parse_opt(key: &str, val: Option<&str>, o: &mut ProcOpts) -> KResult<()> {
    let v = val.ok_or(EINVAL)?;
    match key {
        // Numbers as Linux's kstrtouint with base 0 ("02", "0x2", "+2").
        "hidepid" => {
            o.hidepid = Some(match kstrtou32(v.as_bytes(), 0) {
                Ok(n @ (0 | 1 | 2 | 4)) => n as u8,
                Ok(_) => return Err(EINVAL),
                Err(_) => match v {
                    "off" => 0,
                    "noaccess" => 1,
                    "invisible" => 2,
                    "ptraceable" => 4,
                    _ => return Err(EINVAL),
                },
            })
        }
        "gid" => {
            let id = kstrtou32(v.as_bytes(), 0).map_err(|_| EINVAL)?;
            o.gid = Some(crate::userns::down(id, true).ok_or(EINVAL)?);
        }
        // A comma-separated list; empty elements are skipped, but the value
        // itself can't be empty.
        "subset" => {
            if v.is_empty() {
                return Err(EINVAL);
            }
            let mut pid = false;
            for e in v.split(',').filter(|e| !e.is_empty()) {
                if e != "pid" {
                    return Err(EINVAL);
                }
                pid = true;
            }
            o.subset_pid = Some(pid);
        }
        _ => {}
    }
    Ok(())
}

/// The options of each proc filesystem, by its number (MountInfo.dev).
static INSTANCES: crate::sync::SpinLock<Vec<(u64, alloc::sync::Weak<SpinLock<Opts>>)>> =
    crate::sync::SpinLock::new(Vec::new());

fn instance(dev: u64) -> Option<Arc<SpinLock<Opts>>> {
    let mut v = INSTANCES.lock();
    v.retain(|(_, w)| w.strong_count() > 0);
    v.iter()
        .find(|(d, _)| *d == dev)
        .and_then(|(_, w)| w.upgrade())
}

/// A new proc filesystem with options `o`: its root and number.
pub fn new_instance(o: ProcOpts) -> (Arc<dyn Node>, u64) {
    let mut opts = Opts::default();
    opts.apply(o);
    let inst = Arc::new(SpinLock::new(opts));
    let r = root_with(inst.clone());
    let dev = super::tmpfs::new_dev();
    INSTANCES.lock().push((dev, Arc::downgrade(&inst)));
    (r, dev)
}

/// remount of the proc filesystem `dev`: apply the options
/// given, keep the rest (Linux proc_reconfigure).
pub fn reconfigure(dev: u64, o: ProcOpts) {
    if let Some(i) = instance(dev) {
        i.lock().apply(o);
    }
}

/// The options of the proc filesystem `dev`, as /proc/mounts
/// shows them.
pub fn show_options(dev: u64) -> String {
    let Some(i) = instance(dev) else {
        return String::new();
    };
    let o = *i.lock();
    let mut s = String::new();
    if let Some(g) = o.gid {
        s += &format!(",gid={}", crate::userns::munge(g, true));
    }
    if o.hidepid != 0 {
        let h = match o.hidepid {
            1 => "noaccess",
            2 => "invisible",
            _ => "ptraceable",
        };
        s += &format!(",hidepid={h}");
    }
    if o.subset_pid {
        s += ",subset=pid";
    }
    s
}

/// A process directory the caller may not enter (hidepid=noaccess): it
/// stats as usual, but opening or searching it is EPERM.
struct Denied(Arc<dyn Node>);

impl Node for Denied {
    fn stat(&self) -> Stat {
        self.0.stat()
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Err(EPERM)
    }
    fn lookup(&self, _name: &str) -> KResult<Arc<dyn Node>> {
        Err(EPERM)
    }
    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        Err(EPERM)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// /proc/buddyinfo as Linux's frag_show_print.
const ZONE_NODE_STATS: [&str; 53] = [
    "nr_inactive_anon",
    "nr_active_anon",
    "nr_inactive_file",
    "nr_active_file",
    "nr_unevictable",
    "nr_slab_reclaimable",
    "nr_slab_unreclaimable",
    "nr_isolated_anon",
    "nr_isolated_file",
    "workingset_nodes",
    "workingset_refault_anon",
    "workingset_refault_file",
    "workingset_activate_anon",
    "workingset_activate_file",
    "workingset_restore_anon",
    "workingset_restore_file",
    "workingset_nodereclaim",
    "nr_anon_pages",
    "nr_mapped",
    "nr_file_pages",
    "nr_dirty",
    "nr_writeback",
    "nr_shmem",
    "nr_shmem_hugepages",
    "nr_shmem_pmdmapped",
    "nr_file_hugepages",
    "nr_file_pmdmapped",
    "nr_anon_transparent_hugepages",
    "nr_vmscan_write",
    "nr_vmscan_immediate_reclaim",
    "nr_dirtied",
    "nr_written",
    "nr_throttled_written",
    "nr_kernel_misc_reclaimable",
    "nr_foll_pin_acquired",
    "nr_foll_pin_released",
    "nr_kernel_stack",
    "nr_page_table_pages",
    "nr_sec_page_table_pages",
    "nr_iommu_pages",
    "nr_swapcached",
    "pgpromote_success",
    "pgpromote_candidate",
    "pgpromote_candidate_nrl",
    "pgdemote_kswapd",
    "pgdemote_direct",
    "pgdemote_khugepaged",
    "pgdemote_proactive",
    "nr_hugetlb",
    "nr_balloon_pages",
    "nr_kernel_file_pages",
    "nr_gpu_active",
    "nr_gpu_reclaim",
];
const ZONE_STATS: [&str; 18] = [
    "nr_free_pages",
    "nr_free_pages_blocks",
    "nr_zone_inactive_anon",
    "nr_zone_active_anon",
    "nr_zone_inactive_file",
    "nr_zone_active_file",
    "nr_zone_unevictable",
    "nr_zone_write_pending",
    "nr_mlock",
    "nr_zspages",
    "nr_free_cma",
    "nr_unaccepted",
    "numa_hit",
    "numa_miss",
    "numa_foreign",
    "numa_interleave",
    "numa_local",
    "numa_other",
];

/// /proc/zoneinfo as Linux's zoneinfo_show: node 0's zones (DMA, DMA32,
/// Normal, Movable, Device); node statistics in its first populated zone.
/// Watermarks follow min_free_kbytes (45056) shared by managed pages and
/// watermark_scale_factor 10. Event counters read 0.
fn zoneinfo() -> String {
    use core::fmt::Write;
    let zones = crate::mm::frame::zones();
    let managed_total: usize = zones.iter().map(|z| z.2 - z.1.max(1)).sum();
    let min_pages = 45056 / 4;
    let ncpu = crate::smp::ncpus();
    let mut out = String::new();
    let mut first = true;
    for name in ["DMA", "DMA32", "Normal", "Movable", "Device"] {
        let _ = write!(out, "Node 0, zone {name:>8}");
        let z = zones.iter().find(|z| z.0 == name);
        let (start, span) = z.map_or((0, 0), |z| (z.1.max(1), z.2 - z.1.max(1)));
        let free: u64 = z.map_or(0, |z| {
            crate::mm::frame::buddy_counts(z.1, z.2)
                .iter()
                .enumerate()
                .map(|(o, c)| c << o)
                .sum()
        });
        if span > 0 && first {
            first = false;
            out += "\n  per-node stats";
            for k in ZONE_NODE_STATS {
                let _ = write!(out, "\n      {k:<12} 0");
            }
        }
        let min = (min_pages * span).checked_div(managed_total).unwrap_or(0);
        let step = (min / 4).max(span * 10 / 10000);
        let (min, step) = if name == "Movable" {
            (32, 0)
        } else {
            (min, step)
        };
        let _ = write!(out, "\n  pages free     {free}");
        for (k, v) in [
            ("boost", 0),
            ("min", min),
            ("low", min + step),
            ("high", min + 2 * step),
            ("promo", min + 3 * step),
            ("spanned", span),
            ("present", span),
            ("managed", span),
            ("cma", 0),
        ] {
            let _ = write!(out, "\n        {k:<8} {v}");
        }
        out += "\n        protection: (0, 0, 0, 0, 0)";
        if span == 0 {
            out += "\n";
            continue;
        }
        for k in ZONE_STATS {
            let v = if k == "nr_free_pages" { free } else { 0 };
            let _ = write!(out, "\n      {k:<12} {v}");
        }
        out += "\n  pagesets";
        for c in 0..ncpu {
            let _ = write!(
                out,
                "\n    cpu: {c}\n              count:    0\n              high:     0\n              batch:    1\n              high_min: 0\n              high_max: 0\n  vm stats threshold: 0"
            );
        }
        let _ = write!(
            out,
            "\n  node_unreclaimable:  0\n  start_pfn:           {start}\n  reserved_highatomic: 0\n  free_highatomic:     0\n"
        );
    }
    out
}

/// /proc/pagetypeinfo as Linux's pagetypeinfo_show: Lynux has no migrate
/// types, so every free block and every pageblock counts as Movable.
fn pagetypeinfo() -> String {
    use core::fmt::Write;
    const TYPES: [&str; 6] = [
        "Unmovable",
        "Movable",
        "Reclaimable",
        "HighAtomic",
        "CMA",
        "Isolate",
    ];
    let zones = crate::mm::frame::zones();
    let mut out = String::from("Page block order: 9\nPages per block:  512\n\n");
    let _ = write!(out, "{:<43} ", "Free pages count per migrate type at order");
    for o in 0..11 {
        let _ = write!(out, "{o:>6} ");
    }
    out += "\n";
    for (name, s, e) in &zones {
        let counts = crate::mm::frame::buddy_counts(*s, *e);
        for t in TYPES {
            let _ = write!(out, "Node {:>4}, zone {name:>8}, type {t:>12} ", 0);
            for c in &counts {
                let _ = write!(out, "{:>6} ", if t == "Movable" { *c } else { 0 });
            }
            out += "\n";
        }
    }
    let _ = write!(out, "\n{:<23}", "Number of blocks type ");
    for t in TYPES {
        let _ = write!(out, "{t:>12} ");
    }
    out += "\n";
    for (name, s, e) in &zones {
        let blocks = (e - (*s).max(1)).div_ceil(512);
        let _ = write!(out, "Node 0, zone {name:>8} ");
        for t in TYPES {
            let _ = write!(out, "{:>12} ", if t == "Movable" { blocks } else { 0 });
        }
        out += "\n";
    }
    out
}

/// /proc/iomem or /proc/ioports: whether addresses show is decided by
/// the opener's credentials (Linux's r_show checks the file's), so a
/// later credential change does not alter an open file's view.
struct ResFile {
    ino: u64,
    io: bool,
}

impl Node for ResFile {
    fn stat(&self) -> Stat {
        stat_of(self.ino, S_IFREG | 0o444, 0)
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        let show = task::cred::capable(task::cred::CAP_SYS_ADMIN);
        Ok(Arc::new(ResOpen {
            data: crate::sync::SpinLock::new(resources(self.io, show).into_bytes()),
            src: self,
            show,
        }))
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        let show = task::cred::capable(task::cred::CAP_SYS_ADMIN);
        Ok(copy_out(resources(self.io, show).as_bytes(), off, buf))
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// /proc/kallsyms: addresses shown as the opener may see them
/// (kallsyms_show_value, checked at open: CAP_SYSLOG in the initial user
/// namespace).
struct KallsymsFile {
    ino: u64,
}

fn kallsyms_show() -> bool {
    const CAP_SYSLOG: u32 = 34;
    task::cred::ns_capable(&crate::userns::init(), CAP_SYSLOG)
}

impl Node for KallsymsFile {
    fn stat(&self) -> Stat {
        stat_of(self.ino, S_IFREG | 0o444, 0)
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        let show = kallsyms_show();
        Ok(Arc::new(KallsymsOpen {
            data: crate::sync::SpinLock::new(crate::kallsyms::text(show).into_bytes()),
            src: self,
            show,
        }))
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        Ok(copy_out(
            crate::kallsyms::text(kallsyms_show()).as_bytes(),
            off,
            buf,
        ))
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// An open /proc/kallsyms: keeps the opener's visibility through rewinds
/// and dups; reopening (/proc/self/fd/N) checks afresh.
struct KallsymsOpen {
    src: Arc<KallsymsFile>,
    show: bool,
    data: crate::sync::SpinLock<Vec<u8>>,
}

impl Node for KallsymsOpen {
    fn stat(&self) -> Stat {
        self.src.stat()
    }
    fn open(self: Arc<Self>, f: u32) -> KResult<Arc<dyn Node>> {
        self.src.clone().open(f)
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        if off == 0 {
            *self.data.lock() = crate::kallsyms::text(self.show).into_bytes();
        }
        Ok(copy_out(&self.data.lock(), off, buf))
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// An open /proc/iomem or /proc/ioports: regenerated at offset 0 with
/// the opener's visibility; reopening (/proc/self/fd/N) opens afresh.
struct ResOpen {
    src: Arc<ResFile>,
    show: bool,
    data: crate::sync::SpinLock<Vec<u8>>,
}

impl Node for ResOpen {
    fn stat(&self) -> Stat {
        self.src.stat()
    }
    fn open(self: Arc<Self>, f: u32) -> KResult<Arc<dyn Node>> {
        self.src.clone().open(f)
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        if off == 0 {
            *self.data.lock() = resources(self.src.io, self.show).into_bytes();
        }
        Ok(copy_out(&self.data.lock(), off, buf))
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// /proc/iomem and /proc/ioports as Linux's r_show: each resource as
/// "start-end : name", nested two spaces per level, addresses zero
/// without CAP_SYS_ADMIN. Lynux registers the firmware memory map and
/// the kernel image's sections, and the legacy ports it or Linux claims
/// (reserve_standard_io_resources, serial, rtc, vga, PCI conf1); no PCI
/// bus windows or device BARs.
fn resources(io: bool, show: bool) -> String {
    use core::fmt::Write;
    unsafe extern "C" {
        static __text_start: u8;
        static __text_end: u8;
        static __rodata_start: u8;
        static __rodata_end: u8;
        static __data_start: u8;
        static __data_end: u8;
        static __bss_start: u8;
        static __bss_end: u8;
    }
    let phys = |p: *const u8| p as u64 - crate::KERNEL_VMA;
    let mut r: Vec<(u32, u64, u64, &str)> = Vec::new();
    if io {
        for (s, e, n) in [
            (0x00, 0x1f, "dma1"),
            (0x20, 0x21, "pic1"),
            (0x40, 0x43, "timer0"),
            (0x50, 0x53, "timer1"),
            (0x60, 0x60, "keyboard"),
            (0x64, 0x64, "keyboard"),
            (0x70, 0x77, "rtc0"),
            (0x80, 0x8f, "dma page reg"),
            (0xa0, 0xa1, "pic2"),
            (0xc0, 0xdf, "dma2"),
            (0xf0, 0xff, "fpu"),
            (0x3c0, 0x3df, "vga+"),
            (0x3f8, 0x3ff, "serial"),
            (0xcf8, 0xcff, "PCI conf1"),
        ] {
            r.push((0, s, e, n));
        }
    } else {
        for (s, e, ty) in crate::mm::frame::e820() {
            let name = match ty {
                1 => "System RAM",
                3 => "ACPI Tables",
                4 => "ACPI Non-volatile Storage",
                5 => "Unusable memory",
                7 => "Persistent Memory",
                _ => "Reserved",
            };
            r.push((0, s, e, name));
            if ty == 1 {
                let secs = [
                    (
                        &raw const __text_start,
                        &raw const __text_end,
                        "Kernel code",
                    ),
                    (
                        &raw const __rodata_start,
                        &raw const __rodata_end,
                        "Kernel rodata",
                    ),
                    (
                        &raw const __data_start,
                        &raw const __data_end,
                        "Kernel data",
                    ),
                    (&raw const __bss_start, &raw const __bss_end, "Kernel bss"),
                ];
                for (a, b, n) in secs {
                    let (a, b) = (phys(a), phys(b));
                    if b > a && a >= s && b - 1 <= e {
                        r.push((1, a, b - 1, n));
                    }
                }
            }
        }
    }
    let w = if io { 4 } else { 8 };
    let mut out = String::new();
    for (depth, s, e, n) in r {
        let (s, e) = if show { (s, e) } else { (0, 0) };
        let _ = writeln!(
            out,
            "{:1$}{s:02$x}-{e:02$x} : {n}",
            "",
            depth as usize * 2,
            w
        );
    }
    out
}

fn buddyinfo() -> String {
    let mut out = String::new();
    for (name, s, e) in crate::mm::frame::zones() {
        out += &format!("Node 0, zone {name:>8} ");
        for c in crate::mm::frame::buddy_counts(s, e) {
            out += &format!("{c:>6} ");
        }
        out += "\n";
    }
    out
}

/// The firmware's variable-range MTRRs as Linux's mtrr_seq_show, each
/// (register, base, size, type); none without the MTRR feature.
fn mtrrs() -> Vec<(usize, u64, u64, u8)> {
    use crate::arch::msr::rdmsr;
    let edx = core::arch::x86_64::__cpuid(1).edx;
    if edx & (1 << 12) == 0 {
        return Vec::new();
    }
    let n = (rdmsr(0xfe) & 0xff) as usize;
    (0..n)
        .filter_map(|i| {
            let base = rdmsr(0x200 + 2 * i as u32);
            let mask = rdmsr(0x201 + 2 * i as u32);
            let m = mask & !0xfff;
            (mask & (1 << 11) != 0 && m != 0)
                .then(|| (i, base & !0xfff, 1u64 << m.trailing_zeros(), base as u8))
        })
        .collect()
}

/// /proc/mtrr: root only (Linux's mtrr_open needs CAP_SYS_ADMIN). Changing
/// MTRRs is not supported: every write fails with EINVAL, as Linux's
/// mtrr_write does for malformed requests.
struct MtrrFile {
    ino: u64,
}

const MTRR_TYPES: [&str; 7] = [
    "uncachable",
    "write-combining",
    "?",
    "?",
    "write-through",
    "write-protect",
    "write-back",
];

fn mtrr_text() -> String {
    use core::fmt::Write;
    let mut out = String::new();
    for (i, base, size, ty) in mtrrs() {
        let (sz, unit) = if size >= 1 << 20 {
            (size >> 20, 'M')
        } else {
            (size >> 10, 'K')
        };
        let name = MTRR_TYPES.get(ty as usize).copied().unwrap_or("?");
        let _ = writeln!(
            out,
            "reg{i:02}: base=0x{:06x}000 ({:5}MB), size={sz:5}{unit}B, count=1: {name}",
            base >> 12,
            base >> 20
        );
    }
    out
}

impl Node for MtrrFile {
    fn stat(&self) -> Stat {
        stat_of(self.ino, S_IFREG | 0o644, 0)
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        if !task::cred::capable(task::cred::CAP_SYS_ADMIN) {
            return Err(EPERM);
        }
        Ok(self)
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        Ok(copy_out(mtrr_text().as_bytes(), off, buf))
    }
    fn write_at(&self, _off: u64, _buf: &[u8], _nb: bool) -> KResult<usize> {
        Err(EINVAL)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// /proc/kpagecount, kpageflags, kpagecgroup: a u64 per page frame.
struct KpageFile {
    ino: u64,
    which: u8,
}

impl Node for KpageFile {
    fn stat(&self) -> Stat {
        stat_of(self.ino, S_IFREG | 0o400, 0)
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        if !off.is_multiple_of(8) || !buf.len().is_multiple_of(8) {
            return Err(EINVAL);
        }
        let first = off / 8;
        if first >= crate::mm::frame::max_pfn() as u64 {
            return Ok(0);
        }
        let n = (buf.len() / 8).min(1 << 16);
        let pages = crate::mm::frame::page_info(first as usize, n);
        for (i, p) in pages.iter().enumerate() {
            let v = match self.which {
                0 => p.count,
                1 => p.flags,
                _ => p.cgroup,
            };
            buf[i * 8..i * 8 + 8].copy_from_slice(&v.to_ne_bytes());
        }
        Ok(pages.len() * 8)
    }
    fn write_at(&self, _off: u64, _buf: &[u8], _nb: bool) -> KResult<usize> {
        Err(EINVAL)
    }
    /// mem_lseek: SEEK_SET and SEEK_CUR only.
    fn seek(&self, _off: i64, whence: u32) -> Option<KResult<u64>> {
        (whence > 1).then_some(Err(EINVAL))
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// /proc/timer_list as Linux's (version v0.10) for Lynux's periodic tick:
/// the PIT on CPU 0, each other CPU's LAPIC timer, at HZ; no high
/// resolution mode, no NOHZ, no broadcast device. The hrtimers are the
/// sleeping tasks (hrtimer_wakeup), on CPU 0's monotonic base. Pointers
/// print as %pK does for root with kptr_restrict 0: hashed; Lynux prints
/// zeros.
fn timer_list() -> String {
    use crate::arch::time::{HZ, monotonic_ns, realtime_ns};
    use core::sync::atomic::Ordering::Relaxed;
    const KTIME_MAX: u64 = i64::MAX as u64;
    let now = monotonic_ns();
    let real_off = realtime_ns().saturating_sub(now);
    let tick_ns = 1_000_000_000 / HZ;
    let jiffies = (u32::MAX as u64 + 1 - 300 * HZ) + now / tick_ns;
    let sleeps = task::wait::deadlines();
    let mut o =
        format!("Timer List Version: v0.10\nHRTIMER_MAX_CLOCK_BASES: 8\nnow at {now} nsecs\n\n");
    let ncpus = crate::smp::ncpus();
    for c in 0..ncpus {
        o += &format!("cpu: {c}\n");
        for b in 0..8 {
            // MONOTONIC, REALTIME, BOOTTIME, TAI, then their _SOFT bases.
            let off = if b % 2 == 1 { real_off } else { 0 };
            o += &format!(
                " clock {b}:\n  .base:       {:016x}\n  .index:      {b}\n  .resolution: 1 nsecs\n  .offset:     {off} nsecs\nactive timers:\n",
                0
            );
            if c == 0 && b == 0 {
                for (i, d) in sleeps.iter().enumerate() {
                    let left = *d as i64 - now as i64;
                    o += &format!(
                        " #{i}: <{:016x}>, hrtimer_wakeup, S:01\n # expires at {d}-{d} nsecs [in {left} to {left} nsecs]\n",
                        0
                    );
                }
            }
        }
        let cpu = crate::smp::cpu(c);
        let events = cpu.irqs[0].load(Relaxed) + cpu.irqs[crate::smp::IRQ_LOC].load(Relaxed);
        let next = if c == 0 {
            sleeps.first().copied().unwrap_or(KTIME_MAX)
        } else {
            KTIME_MAX
        };
        let last_tick = now / tick_ns * tick_ns;
        let idle = cpu.stat[2].load(Relaxed) * tick_ns;
        let p = |n: &str, v: u64| format!("  .{n:<15}: {v}\n");
        let pn = |n: &str, v: u64| format!("  .{n:<15}: {v} nsecs\n");
        o += &pn("expires_next", next);
        o += &p("hres_active", 0);
        o += &p("nr_events", events);
        o += &p("nr_retries", 0);
        o += &p("nr_hangs", 0);
        o += &p("max_hang_time", 0);
        o += &p("nohz", 0);
        o += &p("highres", 0);
        o += &pn("last_tick", last_tick);
        o += &p("tick_stopped", 0);
        o += &p("idle_jiffies", 0);
        o += &p("idle_calls", 0);
        o += &p("idle_sleeps", 0);
        o += &pn("idle_entrytime", 0);
        o += &pn("idle_waketime", 0);
        o += &pn("idle_exittime", 0);
        o += &pn("idle_sleeptime", idle);
        o += "  .iowait_sleeptime: 0 nsecs\n";
        o += &p("last_jiffies", jiffies);
        o += &p("next_timer", 0);
        o += &pn("idle_expires", 0);
        o += &format!("jiffies: {jiffies}\n\n");
    }
    // Tick devices: no broadcast device; periodic per-CPU devices.
    o += "Tick Device: mode:     0\nBroadcast device\nClock Event Device: <NULL>\n";
    o += "tick_broadcast_mask: 0\ntick_broadcast_oneshot_mask: 0\n\n";
    let next_tick = (now / tick_ns + 1) * tick_ns;
    for c in 0..ncpus {
        // (name, rate Hz, max ticks, min ticks)
        let (name, rate, max, min) = if c == 0 {
            ("pit", 1_193_182u64, 0x7fffu64, 0xfu64)
        } else {
            (
                "lapic",
                crate::arch::apic::timer_hz().max(1),
                0x7fff_ffff,
                0xf,
            )
        };
        let mult = (rate << 32) / 1_000_000_000;
        let ns = |t: u64| t * 1_000_000_000 / rate;
        o +=
            &format!("Tick Device: mode:     0\nPer CPU device: {c}\nClock Event Device: {name}\n");
        o += &format!(
            " max_delta_ns:   {}\n min_delta_ns:   {}\n",
            ns(max),
            ns(min)
        );
        o += &format!(" mult:           {mult}\n shift:          32\n mode:           2\n");
        o += &format!(" next_event:     {next_tick} nsecs\n");
        if c == 0 {
            o += " set_next_event: pit_next_event\n shutdown:       pit_shutdown\n";
            o += " periodic:       pit_set_periodic\n oneshot:        pit_set_oneshot\n";
        } else {
            o += " set_next_event: lapic_next_event\n shutdown:       lapic_timer_shutdown\n";
            o += " periodic:       lapic_timer_set_periodic\n oneshot:        lapic_timer_set_oneshot\n";
            o += " oneshot stopped: lapic_timer_shutdown\n";
        }
        o += " event_handler:  tick_handle_periodic\n retries:        0\n";
        o += "Wakeup Device: <NULL>\n\n";
    }
    o
}

/// /proc/kcore (crate::kcore): opening needs CAP_SYS_RAWIO.
struct KcoreFile {
    ino: u64,
}

impl Node for KcoreFile {
    fn stat(&self) -> Stat {
        Stat {
            size: crate::kcore::size(),
            ..stat_of(self.ino, S_IFREG | 0o400, 0)
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        if !task::cred::capable(task::cred::CAP_SYS_RAWIO) {
            return Err(EPERM);
        }
        Ok(self)
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        Ok(crate::kcore::read(off, buf))
    }
    fn write_at(&self, _off: u64, _buf: &[u8], _nb: bool) -> KResult<usize> {
        Err(EINVAL)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// /proc/dynamic_debug inodes: apart from every pid-derived number.
const DDEBUG_INO: u64 = 0xf003_0000_0000;

/// A dynamic debug query as Linux's ddebug_tokenize: up to 9 words,
/// split at white space, quoted with ' or ", and a word starting with #
/// ending it. EINVAL for an unclosed quote or too many words.
fn ddebug_words(q: &[u8]) -> KResult<Vec<&[u8]>> {
    let mut words = Vec::new();
    let mut i = 0;
    loop {
        while i < q.len() && q[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= q.len() || q[i] == b'#' {
            return Ok(words);
        }
        if words.len() == 9 {
            return Err(EINVAL);
        }
        let (start, end) = if q[i] == b'"' || q[i] == b'\'' {
            let close = q[i + 1..].iter().position(|&c| c == q[i]).ok_or(EINVAL)?;
            (i + 1, i + 1 + close)
        } else {
            let n = q[i..]
                .iter()
                .position(|c| c.is_ascii_whitespace())
                .unwrap_or(q.len() - i);
            (i, i + n)
        };
        words.push(&q[start..end]);
        i = end + 1;
    }
}

/// A line range as Linux's parse_linerange: N, N-M, N- or -M, each
/// number decimal (as kstrtouint), empty meaning 0 (and an empty end no
/// limit). EINVAL when a range is already set (a nonzero bound), or
/// reversed.
fn ddebug_lines(v: &[u8], range: &mut (u32, u32)) -> KResult<()> {
    if *range != (0, 0) {
        return Err(EINVAL);
    }
    let num = |x: &[u8]| -> KResult<u32> {
        if x.is_empty() {
            return Ok(0);
        }
        u32::try_from(kstrtou64(x, 10).map_err(|_| EINVAL)?).map_err(|_| EINVAL)
    };
    match v.iter().position(|&c| c == b'-') {
        Some(d) => {
            let a = num(&v[..d])?;
            let z = match num(&v[d + 1..])? {
                0 => u32::MAX,
                z => z,
            };
            if z < a {
                return Err(EINVAL);
            }
            *range = (a, z);
        }
        None => {
            let a = num(v)?;
            *range = (a, a);
        }
    }
    Ok(())
}

/// One query as Linux's ddebug_exec_query: keyword/value pairs, then
/// flags: +, - or = and any of p, m, f, s, l, t, _. func, file, module,
/// format and class may each be given once; `file NAME:TAIL` names a
/// function when TAIL starts with a letter, * or ?, else a line range;
/// a line range (from line or file) once. Lynux has no pr_debug call
/// sites, so a valid query matches none.
fn ddebug_query(q: &[u8]) -> KResult<()> {
    let words = ddebug_words(q)?;
    let (flags, spec) = words.split_last().ok_or(EINVAL)?;
    if spec.len() % 2 != 0 {
        return Err(EINVAL);
    }
    let mut set: Vec<&[u8]> = Vec::new();
    let mut check_set = |k: &'static [u8]| {
        if set.contains(&k) {
            return Err(EINVAL);
        }
        set.push(k);
        Ok(())
    };
    let mut range = (0u32, 0u32);
    for pair in spec.chunks(2) {
        let (k, v) = (pair[0], pair[1]);
        match k {
            b"func" => check_set(b"func")?,
            b"module" => check_set(b"module")?,
            b"format" => check_set(b"format")?,
            b"class" => check_set(b"class")?,
            b"line" => ddebug_lines(v, &mut range)?,
            b"file" => {
                check_set(b"file")?;
                if let Some(c) = v.iter().position(|&c| c == b':') {
                    let tail = &v[c + 1..];
                    if tail
                        .first()
                        .is_some_and(|t| t.is_ascii_alphabetic() || *t == b'*' || *t == b'?')
                    {
                        check_set(b"func")?;
                    } else {
                        ddebug_lines(tail, &mut range)?;
                    }
                }
            }
            _ => return Err(EINVAL),
        }
    }
    match flags.split_first() {
        Some((b'+' | b'-' | b'=', rest)) if rest.iter().all(|c| b"pmfslt_".contains(c)) => Ok(()),
        _ => Err(EINVAL),
    }
}

/// /proc/dynamic_debug/control: the header, as no call site follows it.
/// Writes run each ;- or newline-separated query (Linux's
/// ddebug_exec_queries): the last error if any failed, else the length.
struct DdebugControl {
    ino: u64,
}

impl Node for DdebugControl {
    fn stat(&self) -> Stat {
        stat_of(self.ino, S_IFREG | 0o644, 0)
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        Ok(copy_out(
            b"# filename:lineno [module]function flags format\n",
            off,
            buf,
        ))
    }
    fn write_at(&self, _off: u64, buf: &[u8], _nb: bool) -> KResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if buf.len() > 4095 {
            return Err(E2BIG);
        }
        let mut err = None;
        for q in buf.split(|&c| c == b';' || c == b'\n') {
            let t = q.trim_ascii_start();
            if t.is_empty() || t[0] == b'#' {
                continue;
            }
            if let Err(e) = ddebug_query(t) {
                err = Some(e);
            }
        }
        err.map_or(Ok(buf.len()), Err)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

fn ddebug_dir(ino: u64) -> Arc<dyn Node> {
    Arc::new(Dir {
        order: DirOrder::LenName,
        ino,
        mode: 0o555,
        owner: None,
        count_subdirs: true,
        self_access: false,
        sized: false,
        parent: None,
        own: None,
        of: None,
        root: None,
        list: Arc::new(|| alloc::vec![("control".into(), Kind::File)]),
        get: Arc::new(|n| {
            if n == "control" {
                Ok(Arc::new(DdebugControl {
                    ino: DDEBUG_INO + 1,
                }))
            } else {
                Err(ENOENT)
            }
        }),
    })
}

/// /proc/bus inodes: apart from every pid-derived number.
const BUS_INO: u64 = 0xf002_0000_0000;

/// /proc/bus/pci/devices as Linux's show_device: bus and devfn, ids,
/// irq, the 7 resources' starts (with their flag bits) and sizes, and
/// the bound driver.
fn pci_devices() -> String {
    use core::fmt::Write;
    let mut out = String::new();
    for i in crate::pci::devices() {
        let d = i.dev;
        let _ = write!(
            out,
            "{:02x}{:02x}\t{:04x}{:04x}\t{:x}",
            d.bus,
            d.slot << 3 | d.func,
            d.vendor,
            d.device,
            i.irq
        );
        for r in i.res {
            let _ = write!(out, "\t{:16x}", r.0);
        }
        for r in i.res {
            let _ = write!(out, "\t{:16x}", r.1);
        }
        // Lynux's virtio-net and virtio-blk drivers (Linux's virtio-pci).
        let bound = d.vendor == 0x1af4 && matches!(d.device, 0x1000 | 0x1001);
        out += if bound { "\tvirtio-pci\n" } else { "\t\n" };
    }
    out
}

/// /proc/bus/pci/BB/SS.F: the function's configuration space, all 256
/// bytes for an opener with CAP_SYS_ADMIN, else the first 64 (Linux's
/// proc_bus_pci_read checks the file's credentials).
struct PciConfig {
    ino: u64,
    dev: crate::pci::Dev,
    full: bool,
}

impl Node for PciConfig {
    fn stat(&self) -> Stat {
        stat_of(self.ino, S_IFREG | 0o644, 256)
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(Arc::new(PciConfig {
            ino: self.ino,
            dev: self.dev,
            full: task::cred::capable(task::cred::CAP_SYS_ADMIN),
        }))
    }
    fn seek_max(&self) -> Option<u64> {
        Some(256)
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        let size = if self.full { 256 } else { 64 };
        if off >= size {
            return Ok(0);
        }
        let n = buf.len().min((size - off) as usize);
        crate::pci::read_bytes(&self.dev, off as usize, &mut buf[..n]);
        Ok(n)
    }
    fn write_at(&self, off: u64, buf: &[u8], _nb: bool) -> KResult<usize> {
        if off >= 256 {
            return Ok(0);
        }
        let n = buf.len().min((256 - off) as usize);
        // Width-appropriate transactions, as Linux's proc_bus_pci_write.
        crate::pci::write_bytes(&self.dev, off as usize, &buf[..n]);
        Ok(n)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

fn bus_root(ino: u64) -> Arc<dyn Node> {
    let bus_dir = |bus: u8| -> Arc<dyn Node> {
        let base = BUS_INO + 0x1000 + (bus as u64) * 0x200;
        let funcs = move || {
            crate::pci::devices()
                .into_iter()
                .map(|i| i.dev)
                .filter(move |d| d.bus == bus)
                .collect::<Vec<_>>()
        };
        Arc::new(Dir {
            order: DirOrder::LenName,
            ino: base,
            mode: 0o555,
            owner: None,
            count_subdirs: true,
            self_access: false,
            sized: false,
            parent: None,
            own: None,
            of: None,
            root: None,
            list: Arc::new(move || {
                funcs()
                    .iter()
                    .map(|d| (format!("{:02x}.{:x}", d.slot, d.func), Kind::File))
                    .collect()
            }),
            get: Arc::new(move |n| {
                let d = funcs()
                    .into_iter()
                    .find(|d| format!("{:02x}.{:x}", d.slot, d.func) == n)
                    .ok_or(ENOENT)?;
                Ok(Arc::new(PciConfig {
                    ino: base + 1 + ((d.slot as u64) << 3 | d.func as u64),
                    dev: d,
                    full: false,
                }))
            }),
        })
    };
    let buses = || {
        let mut b: Vec<u8> = crate::pci::devices().iter().map(|i| i.dev.bus).collect();
        b.dedup();
        b
    };
    let pci = move || -> Arc<dyn Node> {
        Arc::new(Dir {
            order: DirOrder::LenName,
            ino: BUS_INO + 2,
            mode: 0o555,
            owner: None,
            count_subdirs: true,
            self_access: false,
            sized: false,
            parent: None,
            own: None,
            of: None,
            root: None,
            list: Arc::new(move || {
                let mut v: Vec<(String, Kind)> = buses()
                    .iter()
                    .map(|b| (format!("{b:02x}"), Kind::Dir))
                    .collect();
                v.push(("devices".into(), Kind::File));
                v
            }),
            get: Arc::new(move |n| {
                if n == "devices" {
                    return Ok(genf(BUS_INO + 3, || pci_devices().into_bytes()));
                }
                let b = buses()
                    .into_iter()
                    .find(|b| format!("{b:02x}") == n)
                    .ok_or(ENOENT)?;
                Ok(bus_dir(b))
            }),
        })
    };
    Arc::new(Dir {
        order: DirOrder::LenName,
        ino,
        mode: 0o555,
        owner: None,
        count_subdirs: true,
        self_access: false,
        sized: false,
        parent: None,
        own: None,
        of: None,
        root: None,
        list: Arc::new(|| alloc::vec![("pci".into(), Kind::Dir), ("input".into(), Kind::Dir)]),
        get: Arc::new(move |n| match n {
            "pci" => Ok(pci()),
            // No input devices or handlers: Lynux has no input layer.
            "input" => Ok(Arc::new(Dir {
                order: DirOrder::LenName,
                ino: BUS_INO + 4,
                mode: 0o555,
                owner: None,
                count_subdirs: true,
                self_access: false,
                sized: false,
                parent: None,
                own: None,
                of: None,
                root: None,
                list: Arc::new(|| {
                    alloc::vec![
                        ("devices".into(), Kind::File),
                        ("handlers".into(), Kind::File)
                    ]
                }),
                get: Arc::new(|n| match n {
                    "devices" => Ok(genf(BUS_INO + 5, Vec::new)),
                    "handlers" => Ok(genf(BUS_INO + 6, Vec::new)),
                    _ => Err(ENOENT),
                }),
            })),
            _ => Err(ENOENT),
        }),
    })
}

/// /proc/scsi inodes: apart from every pid-derived number.
const SCSI_INO: u64 = 0xf001_0000_0000;

/// sg's allow_dio and def_reserved_size settings (Lynux has no SCSI
/// devices, so nothing uses them).
static SG_ALLOW_DIO: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static SG_RESERVED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(32768);

/// Linux 7.0's built-in SCSI device quirk table (scsi_devinfo), as
/// /proc/scsi/device_info lists it.
const SCSI_DEVINFO: &str = include_str!("scsi_devinfo.txt");

/// A file under /proc/scsi, as Linux's with no SCSI host.
struct ScsiFile {
    ino: u64,
    name: &'static str,
}

impl ScsiFile {
    fn text(&self) -> String {
        use core::sync::atomic::Ordering::Relaxed;
        match self.name {
            "scsi" => "Attached devices:\n".into(),
            "device_info" => SCSI_DEVINFO.into(),
            "allow_dio" => format!("{}\n", SG_ALLOW_DIO.load(Relaxed)),
            "def_reserved_size" => format!("{}\n", SG_RESERVED.load(Relaxed)),
            "debug" => format!(
                "max_active_device=0  def_reserved_size={}\n",
                SG_RESERVED.load(Relaxed)
            ),
            "device_hdr" => "host\tchan\tid\tlun\ttype\topens\tqdepth\tbusy\tonline\n".into(),
            "version" => "30536\t3.5.36 [20140603]\n".into(),
            _ => String::new(),
        }
    }
}

impl Node for ScsiFile {
    fn stat(&self) -> Stat {
        let mode = match self.name {
            "allow_dio" | "def_reserved_size" => 0o644,
            _ => 0o444,
        };
        stat_of(self.ino, S_IFREG | mode, 0)
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        Ok(copy_out(self.text().as_bytes(), off, buf))
    }
    fn write_at(&self, _off: u64, buf: &[u8], _nb: bool) -> KResult<usize> {
        use core::sync::atomic::Ordering::Relaxed;
        use task::cred::{CAP_SYS_ADMIN, CAP_SYS_RAWIO, capable};
        match self.name {
            // proc_scsi_write: add/remove-single-device need the host,
            // and there is none.
            "scsi" => {
                if buf.starts_with(b"scsi add-single-device")
                    || buf.starts_with(b"scsi remove-single-device")
                {
                    Err(ENXIO)
                } else {
                    Err(EINVAL)
                }
            }
            "allow_dio" | "def_reserved_size" => {
                if !capable(CAP_SYS_ADMIN) || !capable(CAP_SYS_RAWIO) {
                    return Err(EACCES);
                }
                let v = kstrtou64(buf, 0)?;
                if self.name == "allow_dio" {
                    SG_ALLOW_DIO.store((v != 0) as u64, Relaxed);
                } else if v <= 1 << 20 {
                    SG_RESERVED.store(v, Relaxed);
                } else {
                    return Err(ERANGE);
                }
                Ok(buf.len())
            }
            _ => Err(EIO),
        }
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// /proc/scsi/sg's files, in proc_dir_entry order (length, then name).
const SG_FILES: [&str; 7] = [
    "debug",
    "devices",
    "version",
    "allow_dio",
    "device_hdr",
    "device_strs",
    "def_reserved_size",
];

fn scsi_root(ino: u64) -> Arc<dyn Node> {
    let files = |names: &'static [&'static str], base: u64| {
        move |n: &str| -> KResult<Arc<dyn Node>> {
            let i = names.iter().position(|x| *x == n).ok_or(ENOENT)?;
            Ok(Arc::new(ScsiFile {
                ino: base + i as u64,
                name: names[i],
            }))
        }
    };
    const TOP: [&str; 2] = ["scsi", "device_info"];
    Arc::new(Dir {
        order: DirOrder::LenName,
        ino,
        mode: 0o555,
        owner: None,
        count_subdirs: true,
        self_access: false,
        sized: false,
        parent: None,
        own: None,
        of: None,
        root: None,
        list: Arc::new(|| {
            let mut v: Vec<(String, Kind)> = alloc::vec![("sg".into(), Kind::Dir)];
            v.extend(TOP.iter().map(|n| (n.to_string(), Kind::File)));
            v
        }),
        get: Arc::new(move |n| {
            if n != "sg" {
                return files(&TOP, SCSI_INO + 1)(n);
            }
            Ok(Arc::new(Dir {
                order: DirOrder::LenName,
                ino: SCSI_INO + 8,
                mode: 0o555,
                owner: None,
                count_subdirs: true,
                self_access: false,
                sized: false,
                parent: None,
                own: None,
                of: None,
                root: None,
                list: Arc::new(|| {
                    SG_FILES
                        .iter()
                        .map(|n| (n.to_string(), Kind::File))
                        .collect()
                }),
                get: Arc::new(files(&SG_FILES, SCSI_INO + 16)),
            }))
        }),
    })
}

/// /proc/irq inodes: apart from every pid-derived number.
const IRQ_INO: u64 = 0xf000_0000_0000;

/// Legacy IRQs: /proc/irq has a directory for each (Linux allocates the
/// 16 ISA descriptors on x86), and those with a handler a subdirectory
/// named after it (register_handler_proc).
const IRQ_HANDLERS: [(usize, &str); 2] = [(1, "i8042"), (4, "ttyS0")];

/// Affinity written to each IRQ's smp_affinity (0: unset, every CPU), and
/// at index 16 default_smp_affinity. Lynux's PIC still delivers to CPU 0.
static IRQ_AFFINITY: [core::sync::atomic::AtomicU64; 17] =
    [const { core::sync::atomic::AtomicU64::new(0) }; 17];

/// A CPU mask as Linux's %*pb: hex, nr_cpu_ids bits wide, in comma-separated
/// groups of 32 bits.
fn cpu_mask_hex(m: u64) -> String {
    let n = crate::smp::ncpus();
    let digits = n.div_ceil(4);
    let mut out = String::new();
    for d in (0..digits).rev() {
        let v = (m >> (d * 4)) & 0xf;
        out.push(char::from_digit(v as u32, 16).unwrap());
        if d % 8 == 0 && d != 0 {
            out.push(',');
        }
    }
    out
}

/// A CPU mask as Linux's %*pbl: ranges, comma separated.
fn cpu_mask_list(m: u64) -> String {
    let mut parts = Vec::new();
    let mut c = 0;
    while c < 64 {
        if m >> c & 1 == 0 {
            c += 1;
            continue;
        }
        let s = c;
        while c < 64 && m >> c & 1 == 1 {
            c += 1;
        }
        parts.push(if c - 1 == s {
            format!("{s}")
        } else {
            format!("{s}-{}", c - 1)
        });
    }
    parts.join(",")
}

/// Parse a written mask (hex groups, as bitmap_parse: EOVERFLOW past the
/// CPUs) or list (as bitmap_parselist: ERANGE past them); EINVAL when
/// malformed.
fn parse_cpu_mask(b: &[u8], list: bool) -> KResult<u64> {
    let t = core::str::from_utf8(b)
        .map_err(|_| EINVAL)?
        .trim_end_matches(['\n', '\0']);
    let possible = crate::smp::online_mask();
    let mut m: u64 = 0;
    if list {
        for part in t.split(',').filter(|p| !p.is_empty()) {
            let (a, z) = part.split_once('-').unwrap_or((part, part));
            let num = |x: &str| x.trim().parse::<u32>().map_err(|_| EINVAL);
            let (a, z) = (num(a)?, num(z)?);
            if a > z {
                return Err(EINVAL);
            }
            if z >= 64 || (1u64 << z) & !possible != 0 {
                return Err(ERANGE);
            }
            for c in a..=z {
                m |= 1 << c;
            }
        }
    } else {
        for g in t.split(',') {
            let g = g.trim();
            if g.len() > 8 || (g.is_empty() && t.contains(',')) {
                return Err(EINVAL);
            }
            let v = if g.is_empty() {
                0
            } else {
                u64::from_str_radix(g, 16).map_err(|_| EINVAL)?
            };
            if m >> 32 != 0 {
                return Err(EOVERFLOW);
            }
            m = (m << 32) | v;
        }
        if m & !possible != 0 {
            return Err(EOVERFLOW);
        }
    }
    Ok(m)
}

/// A file in /proc/irq: `irq` None for default_smp_affinity.
struct IrqFile {
    ino: u64,
    irq: Option<usize>,
    name: &'static str,
}

impl IrqFile {
    fn affinity(&self) -> u64 {
        let all = crate::smp::online_mask();
        match IRQ_AFFINITY[self.irq.unwrap_or(16)].load(core::sync::atomic::Ordering::Relaxed) {
            0 => all,
            m => m,
        }
    }
    fn writable(&self) -> bool {
        // IRQ 0's (the timer) affinity is fixed (irq_can_set_affinity_usr).
        match self.irq {
            None => true,
            Some(i) => i != 0 && self.name.starts_with("smp_affinity"),
        }
    }
    fn text(&self) -> String {
        let irq = self.irq.unwrap_or(0);
        match self.name {
            "default_smp_affinity" | "smp_affinity" => cpu_mask_hex(self.affinity()),
            "smp_affinity_list" => cpu_mask_list(self.affinity()),
            "affinity_hint" => cpu_mask_hex(0),
            "effective_affinity" => cpu_mask_hex(1),
            "effective_affinity_list" => cpu_mask_list(1),
            "node" => "0".into(),
            _ => {
                let total: u64 = (0..crate::smp::ncpus())
                    .map(|c| {
                        crate::smp::cpu(c).irqs[irq].load(core::sync::atomic::Ordering::Relaxed)
                    })
                    .sum();
                format!(
                    "count {}\nunhandled 0\nlast_unhandled 0 ms",
                    total % 100_000
                )
            }
        }
    }
}

impl Node for IrqFile {
    fn stat(&self) -> Stat {
        let mode = if self.writable() { 0o644 } else { 0o444 };
        stat_of(self.ino, S_IFREG | mode, 0)
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        Ok(copy_out(format!("{}\n", self.text()).as_bytes(), off, buf))
    }
    fn write_at(&self, _off: u64, buf: &[u8], _nb: bool) -> KResult<usize> {
        if !self.writable() {
            return Err(EPERM);
        }
        let m = parse_cpu_mask(buf, self.name.ends_with("_list"))?;
        if m & crate::smp::online_mask() == 0 {
            return Err(EINVAL);
        }
        IRQ_AFFINITY[self.irq.unwrap_or(16)].store(m, core::sync::atomic::Ordering::Relaxed);
        Ok(buf.len())
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// Files in each /proc/irq/N, in proc_dir_entry order (length, then name).
const IRQ_FILES: [&str; 7] = [
    "node",
    "spurious",
    "smp_affinity",
    "affinity_hint",
    "smp_affinity_list",
    "effective_affinity",
    "effective_affinity_list",
];

fn empty_dir(ino: u64) -> Arc<dyn Node> {
    Arc::new(Dir {
        order: DirOrder::List,
        ino,
        mode: 0o555,
        owner: None,
        count_subdirs: true,
        self_access: false,
        sized: false,
        parent: None,
        own: None,
        of: None,
        root: None,
        list: Arc::new(Vec::new),
        get: Arc::new(|_| Err(ENOENT)),
    })
}

fn irq_dir(irq: usize) -> Arc<dyn Node> {
    let base = IRQ_INO + (irq as u64 + 1) * 32;
    let handler = IRQ_HANDLERS.iter().find(|h| h.0 == irq).map(|h| h.1);
    Arc::new(Dir {
        order: DirOrder::LenName,
        ino: base,
        mode: 0o555,
        owner: None,
        count_subdirs: true,
        self_access: false,
        sized: false,
        parent: None,
        own: None,
        of: None,
        root: None,
        list: Arc::new(move || {
            let mut v: Vec<(String, Kind)> = IRQ_FILES
                .iter()
                .map(|n| (n.to_string(), Kind::File))
                .collect();
            if let Some(h) = handler {
                v.push((h.to_string(), Kind::Dir));
            }
            v
        }),
        get: Arc::new(move |n| {
            if Some(n) == handler {
                return Ok(empty_dir(base + 31));
            }
            let i = IRQ_FILES.iter().position(|x| *x == n).ok_or(ENOENT)?;
            Ok(Arc::new(IrqFile {
                ino: base + 1 + i as u64,
                irq: Some(irq),
                name: IRQ_FILES[i],
            }))
        }),
    })
}

fn irq_root(ino: u64) -> Arc<dyn Node> {
    Arc::new(Dir {
        order: DirOrder::LenName,
        ino,
        mode: 0o555,
        owner: None,
        count_subdirs: true,
        self_access: false,
        sized: false,
        parent: None,
        own: None,
        of: None,
        root: None,
        list: Arc::new(|| {
            let mut v: Vec<(String, Kind)> = (0..16).map(|i| (format!("{i}"), Kind::Dir)).collect();
            v.push(("default_smp_affinity".into(), Kind::File));
            v
        }),
        get: Arc::new(|n| {
            if n == "default_smp_affinity" {
                return Ok(Arc::new(IrqFile {
                    ino: IRQ_INO + 1,
                    irq: None,
                    name: "default_smp_affinity",
                }));
            }
            match n.parse::<usize>() {
                Ok(i) if i < 16 && n == format!("{i}") => Ok(irq_dir(i)),
                _ => Err(ENOENT),
            }
        }),
    })
}

/// /proc/pressure files (no irq: Linux's needs IRQ time accounting).
const PSI: [&str; 3] = ["cpu", "memory", "io"];

/// A /proc/pressure file: no stall is accounted, so every share reads 0;
/// cpu's "some" total is the time runnable tasks waited for a CPU (us).
fn pressure(which: &str) -> String {
    let some = if which == "cpu" {
        task::all_processes()
            .iter()
            .flat_map(|p| p.threads.lock().clone())
            .map(|t| {
                t.sched_stat
                    .run_delay
                    .load(core::sync::atomic::Ordering::Relaxed)
            })
            .sum::<u64>()
            / 1000
    } else {
        0
    };
    format!(
        "some avg10=0.00 avg60=0.00 avg300=0.00 total={some}\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"
    )
}

/// A /proc/pressure file: readable, and takes one trigger per open file
/// (Linux psi_write).
struct PsiFile {
    ino: u64,
    which: &'static str,
}

/// An open /proc/pressure file.
struct PsiOpen {
    src: Arc<PsiFile>,
    /// CAP_SYS_RESOURCE when opened (Linux checks the file's credentials).
    privileged: bool,
    trigger: crate::sync::SpinLock<Option<(u32, u32)>>,
    data: crate::sync::SpinLock<Vec<u8>>,
}

impl Node for PsiFile {
    fn stat(&self) -> Stat {
        stat_of(self.ino, S_IFREG | 0o666, 0)
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(Arc::new(PsiOpen {
            data: crate::sync::SpinLock::new(pressure(self.which).into_bytes()),
            src: self,
            privileged: crate::task::cred::capable(24),
            trigger: crate::sync::SpinLock::new(None),
        }))
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        Ok(copy_out(pressure(self.which).as_bytes(), off, buf))
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// Kernel vsscanf's %u: skips white space, then needs a digit (no sign).
fn scan_uint(s: &[u8], i: &mut usize) -> Option<u32> {
    while s
        .get(*i)
        .is_some_and(|c| c.is_ascii_whitespace() || *c == 0x0b)
    {
        *i += 1;
    }
    let start = *i;
    let mut v: u64 = 0;
    while let Some(c) = s.get(*i).filter(|c| c.is_ascii_digit()) {
        v = v.wrapping_mul(10).wrapping_add((c - b'0') as u64);
        *i += 1;
    }
    (*i > start).then_some(v as u32)
}

/// Linux psi_trigger_create's parse and checks of "some|full THRESHOLD
/// WINDOW" (microseconds).
fn psi_trigger(buf: &[u8], privileged: bool) -> KResult<(u32, u32)> {
    let s = &buf[..buf.iter().position(|&c| c == 0).unwrap_or(buf.len())];
    if !s.starts_with(b"some") && !s.starts_with(b"full") {
        return Err(EINVAL);
    }
    let mut i = 4;
    let threshold = scan_uint(s, &mut i).ok_or(EINVAL)?;
    let window = scan_uint(s, &mut i).ok_or(EINVAL)?;
    if window == 0 || window > 10_000_000 {
        return Err(EINVAL);
    }
    // Unprivileged triggers need a window of whole 2s periods.
    if !privileged && window % 2_000_000 != 0 {
        return Err(EINVAL);
    }
    if threshold == 0 || threshold > window {
        return Err(EINVAL);
    }
    Ok((threshold, window))
}

impl Node for PsiOpen {
    fn stat(&self) -> Stat {
        self.src.stat()
    }
    /// Reopening (/proc/self/fd/N) is a fresh open with its own trigger.
    fn open(self: Arc<Self>, f: u32) -> KResult<Arc<dyn Node>> {
        self.src.clone().open(f)
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        if off == 0 {
            *self.data.lock() = pressure(self.src.which).into_bytes();
        }
        Ok(copy_out(&self.data.lock(), off, buf))
    }
    /// Linux psi_write: at most 32 bytes, the last replaced by NUL; one
    /// trigger per open file.
    fn write_at(&self, _off: u64, buf: &[u8], _nb: bool) -> KResult<usize> {
        if buf.is_empty() {
            return Err(EINVAL);
        }
        let mut b = [0u8; 32];
        let n = buf.len().min(32);
        b[..n - 1].copy_from_slice(&buf[..n - 1]);
        let mut t = self.trigger.lock();
        if t.is_some() {
            return Err(EBUSY);
        }
        *t = Some(psi_trigger(&b[..n], self.privileged)?);
        Ok(buf.len())
    }
    /// Linux psi_trigger_poll: an error without a trigger. Lynux's stall
    /// averages stay 0, so a trigger never fires.
    fn poll(&self) -> u16 {
        let base = POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM;
        if self.trigger.lock().is_none() {
            base | POLLERR | POLLPRI
        } else {
            base
        }
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// The online CPUs' counts of interrupt slot `slot`, each " %10u".
fn irq_counts(slot: usize) -> String {
    (0..crate::smp::ncpus())
        .map(|c| {
            let n = crate::smp::cpu(c).irqs[slot].load(core::sync::atomic::Ordering::Relaxed);
            format!(" {n:>10}")
        })
        .collect()
}

/// /proc/interrupts as Linux's show_interrupts and x86's
/// arch_show_interrupts: the legacy lines in use, then the APIC and
/// exception counters.
fn interrupts() -> String {
    use crate::smp::{IRQ_LOC, IRQ_RES, IRQ_SPU, IRQ_TLB};
    let n = crate::smp::ncpus();
    let prec = 3;
    let mut out = format!("{:prec$}", "", prec = prec + 8);
    for c in 0..n {
        out += &format!("CPU{c:<8}");
    }
    out += "\n";
    for (irq, name) in [(0usize, "timer"), (1, "i8042"), (4, "ttyS0")] {
        out += &format!(
            "{irq:>prec$}:{}   XT-PIC {irq:>3}-edge      {name}\n",
            irq_counts(irq)
        );
    }
    let zero: String = (0..n).map(|_| format!(" {:>10}", 0)).collect();
    let rows: [(&str, Option<usize>, &str); 19] = [
        ("NMI", None, "Non-maskable interrupts"),
        ("LOC", Some(IRQ_LOC), "Local timer interrupts"),
        ("SPU", Some(IRQ_SPU), "Spurious interrupts"),
        ("PMI", None, "Performance monitoring interrupts"),
        ("IWI", None, "IRQ work interrupts"),
        ("RTR", None, "APIC ICR read retries"),
        ("RES", Some(IRQ_RES), "Rescheduling interrupts"),
        ("CAL", None, "Function call interrupts"),
        ("TLB", Some(IRQ_TLB), "TLB shootdowns"),
        ("TRM", None, "Thermal event interrupts"),
        ("THR", None, "Threshold APIC interrupts"),
        ("DFR", None, "Deferred Error APIC interrupts"),
        ("MCE", None, "Machine check exceptions"),
        ("MCP", None, "Machine check polls"),
        ("HYP", None, "Hypervisor callback interrupts"),
        ("PIN", None, "Posted-interrupt notification event"),
        ("NPI", None, "Nested posted-interrupt event"),
        ("PIW", None, "Posted-interrupt wakeup event"),
        ("VPMI", None, "Perf Guest Mediated PMI"),
    ];
    // Descriptions start in one column whatever the name's width.
    let col = prec + 1 + 11 * n + 2;
    for (name, slot, text) in rows {
        if name == "PIN" {
            out += &format!("{:>prec$}: {:>10}\n{:>prec$}: {:>10}\n", "ERR", 0, "MIS", 0);
        }
        let mut line = format!("{name:>prec$}:");
        line += &slot.map_or_else(|| zero.clone(), irq_counts);
        while line.len() < col {
            line.push(' ');
        }
        out += &format!("{line} {text}\n");
    }
    out
}

/// /proc/softirqs: Lynux runs no softirqs; TIMER counts the local timer
/// ticks that would raise it.
fn softirqs() -> String {
    let n = crate::smp::ncpus();
    let mut out = format!("{:20}", "");
    for c in 0..n {
        out += &format!("CPU{c:<8}");
    }
    out += "\n";
    let zero: String = (0..n).map(|_| format!(" {:>10}", 0)).collect();
    for name in [
        "HI", "TIMER", "NET_TX", "NET_RX", "BLOCK", "IRQ_POLL", "TASKLET", "SCHED", "HRTIMER",
        "RCU",
    ] {
        let counts = if name == "TIMER" {
            irq_counts(crate::smp::IRQ_LOC)
        } else {
            zero.clone()
        };
        out += &format!("{name:>12}:{counts}\n");
    }
    out
}

/// /proc/partitions as Linux's show_partition: disks and partitions with
/// their size in KiB.
fn partitions() -> String {
    let mut out = String::from("major minor  #blocks  name\n\n");
    for d in crate::blk::all() {
        out += &format!(
            "{:4}  {:7} {:10} {}\n",
            d.rdev >> 8,
            d.rdev & 0xff,
            d.sectors / 2,
            d.name
        );
    }
    out
}

/// /proc/diskstats as Linux's diskstats_show: I/O counts and sectors; the
/// times, merges, in-flight, discard and flush-time fields read 0.
fn diskstats() -> String {
    let mut out = String::new();
    for d in crate::blk::all() {
        out += &format!("{:4} {:7} {}", d.rdev >> 8, d.rdev & 0xff, d.name);
        for v in d.stat_fields() {
            out += &format!(" {v}");
        }
        out += "\n";
    }
    out
}

/// /proc/slabinfo in SLUB's layout (Linux cache_show), for the caches
/// whose objects Lynux counts: Linux 7.0's object sizes, objects per slab
/// and pages per slab, in its order (newest cache first).
fn slabinfo() -> String {
    let procs = task::all_processes();
    let threads: usize = procs.iter().map(|p| p.threads.lock().len()).sum();
    let socks = crate::net::procnet::slab_socks();
    let files = crate::fd::NR_FILES.load(core::sync::atomic::Ordering::Relaxed);
    let p = procs.len();
    let caches: [(&str, usize, u32, u32, u32); 14] = [
        ("UDPv6", socks[3], 1472, 22, 8),
        ("TCPv6", socks[1], 2560, 12, 8),
        ("UDP", socks[2], 1344, 12, 4),
        ("TCP", socks[0], 2432, 13, 8),
        ("sock_inode_cache", socks[4], 832, 19, 4),
        (
            "shmem_inode_cache",
            crate::fs::tmpfs::node_count(),
            768,
            21,
            4,
        ),
        ("filp", files, 192, 21, 1),
        ("files_cache", p, 704, 23, 4),
        ("signal_cache", p, 1152, 14, 4),
        ("sighand_cache", p, 2112, 15, 8),
        ("task_struct", threads, 11008, 2, 8),
        ("pid", threads, 192, 21, 1),
        ("mm_struct", p, 1792, 18, 8),
        // One kmem_cache object per cache listed.
        ("kmem_cache", 14, 256, 16, 1),
    ];
    let mut out = String::from(
        "slabinfo - version: 2.1\n# name            <active_objs> <num_objs> <objsize> <objperslab> <pagesperslab> : tunables <limit> <batchcount> <sharedfactor> : slabdata <active_slabs> <num_slabs> <sharedavail>\n",
    );
    for (name, active, size, per, pages) in caches {
        let slabs = active.div_ceil(per as usize);
        let num = slabs * per as usize;
        out += &format!(
            "{name:<17} {active:>6} {num:>6} {size:>6} {per:>4} {pages:>4} : tunables {:>4} {:>4} {:>4} : slabdata {slabs:>6} {slabs:>6} {:>6}\n",
            0, 0, 0, 0
        );
    }
    out
}

/// /proc/devices: the character and block majors Lynux registers, in
/// Linux's chrdev_show / blkdev_show layout.
const DEVICES: &str = "Character devices:\n  1 mem\n  4 /dev/vc/0\n  4 tty\n  4 ttyS\n  5 /dev/tty\n  5 /dev/console\n  5 /dev/ptmx\n  7 vcs\n128 ptm\n136 pts\n248 rtc\n\nBlock devices:\n254 virtblk\n";

/// /proc/tty/drivers as Linux's show_tty_driver: the fixed system devices,
/// then the serial port, the Unix98 ptys and the virtual consoles.
fn tty_drivers() -> String {
    let mut out = String::new();
    for (name, dev, minor, kind) in [
        ("/dev/tty", "tty", 0, "system:/dev/tty"),
        ("/dev/console", "console", 1, "system:console"),
        ("/dev/ptmx", "ptmx", 2, "system"),
    ] {
        out += &format!("{name:<20} /dev/{dev:<8} {:>3} {minor:>7} {kind}\n", 5);
    }
    out += &format!(
        "{:<20} /dev/{:<8} {:>3} {:>7} system:vtmaster\n",
        "/dev/vc/0", "vc/0", 4, 0
    );
    for (name, dev, major, minors, kind) in [
        ("serial", "ttyS", 4, "64", "serial"),
        ("pty_slave", "pts", 136, "0-1048575", "pty:slave"),
        ("pty_master", "ptm", 128, "0-1048575", "pty:master"),
    ] {
        out += &format!("{name:<20} /dev/{dev:<8} {major:>3} {minors:>7} {kind}\n");
    }
    let vts = format!("1-{}", crate::vt::NVT);
    out += &format!(
        "{:<20} /dev/{:<8} {:>3} {vts:>7} console\n",
        "unknown", "tty", 4
    );
    out
}

/// /proc/consoles: the kernel console (the serial port, or the active VT
/// when that is the console), as Linux's show_console_dev.
fn consoles() -> String {
    let (name, minor) = if crate::vt::CONSOLE_VT.load(core::sync::atomic::Ordering::Relaxed) != 0 {
        ("tty0", 0)
    } else {
        ("ttyS0", 64)
    };
    format!("{name:<21}-W- (EC Np a)    4:{minor}\n")
}

/// /proc/tty: drivers and ldiscs, and the driver/ and ldisc/ directories.
fn tty_dir(ino: u64) -> Arc<dyn Node> {
    const NAMES: [&str; 4] = ["driver", "drivers", "ldisc", "ldiscs"];
    Arc::new(Dir {
        order: DirOrder::List,
        ino,
        mode: 0o555,
        owner: None,
        count_subdirs: true,
        self_access: false,
        sized: false,
        parent: None,
        own: None,
        of: None,
        root: None,
        list: Arc::new(|| {
            NAMES
                .iter()
                .map(|n| {
                    (
                        n.to_string(),
                        if n.ends_with('s') {
                            Kind::File
                        } else {
                            Kind::Dir
                        },
                    )
                })
                .collect()
        }),
        get: Arc::new(|n| {
            let i = NAMES.iter().position(|x| *x == n).ok_or(ENOENT)? as u64;
            Ok(match n {
                "drivers" => genf(190 + i, || tty_drivers().into_bytes()),
                "ldiscs" => genf(190 + i, || b"n_tty       0\n".to_vec()),
                _ => Arc::new(Dir {
                    order: DirOrder::List,
                    ino: 190 + i,
                    // driver/ is root's only, as Linux.
                    mode: if n == "driver" { 0o500 } else { 0o555 },
                    owner: None,
                    count_subdirs: false,
                    self_access: false,
                    sized: false,
                    parent: None,
                    own: None,
                    of: None,
                    root: None,
                    list: Arc::new(Vec::new),
                    get: Arc::new(|_| Err(ENOENT)),
                }) as Arc<dyn Node>,
            })
        }),
    })
}

fn root_with(inst: Arc<SpinLock<Opts>>) -> Arc<dyn Node> {
    let opts = move || *inst.lock();
    let (lo, go) = (opts.clone(), opts);
    const STATIC: [&str; 60] = [
        "self",
        "thread-self",
        "version",
        "cpuinfo",
        "meminfo",
        "uptime",
        "mounts",
        "cgroups",
        "filesystems",
        "locks",
        "loadavg",
        "stat",
        "sys",
        "cmdline",
        "net",
        "vmstat",
        "sysvipc",
        "swaps",
        "modules",
        "interrupts",
        "softirqs",
        "pressure",
        "slabinfo",
        "tty",
        "consoles",
        "execdomains",
        "devices",
        "misc",
        "partitions",
        "diskstats",
        "buddyinfo",
        "pagetypeinfo",
        "iomem",
        "irq",
        "mtrr",
        "scsi",
        "bus",
        "dynamic_debug",
        "ioports",
        "zoneinfo",
        "keys",
        "key-users",
        "dma",
        "fb",
        "mdstat",
        "latency_stats",
        "bootconfig",
        "schedstat",
        "sysrq-trigger",
        "kmsg",
        "acpi",
        "driver",
        "fs",
        "kpagecount",
        "kpageflags",
        "kpagecgroup",
        "timer_list",
        "vmallocinfo",
        "kallsyms",
        "kcore",
    ];
    Arc::new_cyclic(|me| Dir {
        of: None,
        root: Some(me.clone()),
        order: DirOrder::List,
        ino: 1,
        mode: 0o555,
        owner: None,

        count_subdirs: true,
        self_access: false,
        sized: false,
        parent: None,
        own: None,
        list: Arc::new(move || {
            let o = lo();
            let mut v: Vec<(String, Kind)> = STATIC
                .iter()
                .filter(|n| !o.subset_pid || matches!(**n, "self" | "thread-self"))
                .map(|n| {
                    let k = match *n {
                        "sys" | "sysvipc" | "pressure" | "irq" | "scsi" | "bus"
                        | "dynamic_debug" | "tty" | "acpi" | "driver" | "fs" => Kind::Dir,
                        "self" | "thread-self" | "net" | "mounts" => Kind::Symlink,
                        _ => Kind::File,
                    };
                    (n.to_string(), k)
                })
                .collect();
            // Linux's order: proc_dir_entries by (length, name), then
            // self and thread-self, then the processes, ascending.
            v.retain(|(n, _)| n != "self" && n != "thread-self");
            v.sort_by(|a, b| (a.0.len(), &a.0).cmp(&(b.0.len(), &b.0)));
            v.push(("self".into(), Kind::Symlink));
            v.push(("thread-self".into(), Kind::Symlink));
            // Processes as numbered in the reader's PID namespace (Linux
            // uses the mounter's; they agree for `unshare -pf --mount-proc`).
            let mut pids: Vec<u32> = crate::pidns::visible_processes()
                .iter()
                .filter(|p| p.pid > 0 && o.allows(p.pid, 2))
                .map(|p| vnr(p.pid))
                .collect();
            pids.sort_unstable();
            v.extend(pids.into_iter().map(|p| (p.to_string(), Kind::Dir)));
            v
        }),
        get: Arc::new(move |name| {
            let o = go();
            if let Ok(nr) = name.parse::<u32>() {
                let (p, t) = crate::task::signal::by_number(nr)
                    .filter(|(p, _)| p.pid > 0 && o.allows(p.pid, 2))
                    .ok_or(ENOENT)?;
                let dir = t.map_or_else(|| pid_dir(p.pid), |t| tid_dir(&t));
                if !o.allows(p.pid, 1) {
                    return Ok(Arc::new(Denied(dir)));
                }
                return Ok(dir);
            }
            if o.subset_pid && !matches!(name, "self" | "thread-self") {
                return Err(ENOENT);
            }
            let ino = 2 + STATIC.iter().position(|n| *n == name).unwrap_or(50) as u64;
            Ok(match name {
                "self" => Arc::new(Link {
                    of: None,
                    ino,
                    target: Box::new(|| Ok(vnr(task::current().pid()).to_string())),
                    magic: None,
                }),
                "thread-self" => Arc::new(Link {
                    of: None,
                    ino,
                    target: Box::new(|| {
                        let t = task::current();
                        Ok(format!("{}/task/{}", vnr(t.pid()), vnr(t.tid())))
                    }),
                    magic: None,
                }),
                "version" => genf(ino, || {
                    b"Linux version 6.8.0-lynux (lynux@lynux) (rustc) #1 SMP Lynux\n".to_vec()
                }),
                "cpuinfo" => genf(ino, || cpuinfo().into_bytes()),
                "meminfo" => genf(ino, || meminfo().into_bytes()),
                "vmstat" => genf(ino, || vmstat().into_bytes()),
                "sysvipc" => Arc::new(Dir {
                    order: DirOrder::Name,
                    ino,
                    mode: 0o555,
                    owner: None,

                    count_subdirs: false,
                    self_access: false,
                    sized: false,
                    parent: None,
                    own: None,
                    of: None,
                    root: None,
                    list: Arc::new(|| {
                        ["msg", "sem", "shm"]
                            .iter()
                            .map(|n| (n.to_string(), Kind::File))
                            .collect()
                    }),
                    get: Arc::new(|n| {
                        crate::ipc::proc_file(n).ok_or(ENOENT)?;
                        let ino = 140
                            + ["msg", "sem", "shm"].iter().position(|x| *x == n).unwrap() as u64;
                        let n: &'static str = match n {
                            "msg" => "msg",
                            "sem" => "sem",
                            _ => "shm",
                        };
                        Ok(genf(ino, move || {
                            crate::ipc::proc_file(n).unwrap_or_default().into_bytes()
                        }))
                    }),
                }),
                "uptime" => genf(ino, || {
                    let ns = crate::ns::clock_to_ns(7, crate::arch::time::monotonic_ns());
                    let idle = task::acct::CPU_IDLE.load(core::sync::atomic::Ordering::Relaxed)
                        * (1_000_000_000 / crate::arch::time::HZ);
                    format!(
                        "{}.{:02} {}.{:02}\n",
                        ns / 1_000_000_000,
                        (ns / 10_000_000) % 100,
                        idle / 1_000_000_000,
                        (idle / 10_000_000) % 100
                    )
                    .into_bytes()
                }),
                "mounts" => Arc::new(Link {
                    of: None,
                    ino,
                    target: Box::new(|| Ok("self/mounts".into())),
                    magic: None,
                }),
                "cgroups" => genf(ino, || crate::cgroup::proc_cgroups().into_bytes()),
                "filesystems" => genf(ino, || {
                    // The same order as sysfs(2) indexes.
                    let mut out = String::new();
                    for t in crate::syscall::misc::fs_types() {
                        let dev = if t.starts_with("ext") { "" } else { "nodev" };
                        out.push_str(&alloc::format!("{dev}\t{t}\n"));
                    }
                    out.into_bytes()
                }),
                "loadavg" => genf(ino, || loadavg().into_bytes()),
                "locks" => genf(ino, || crate::fs::locks::proc_locks().into_bytes()),
                "stat" => genf(ino, || proc_stat().into_bytes()),
                "cmdline" => genf(ino, || b"lynux\n".to_vec()),
                "swaps" => gen_with(ino, Polls::Reads, || {
                    b"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n".to_vec()
                }),
                "modules" => genf(ino, Vec::new),
                "buddyinfo" => genf(ino, || buddyinfo().into_bytes()),
                "zoneinfo" => genf(ino, || zoneinfo().into_bytes()),
                "irq" => irq_root(ino),
                "mtrr" => Arc::new(MtrrFile { ino }),
                "timer_list" => Arc::new(GenFile {
                    proc_reg: true,
                    ino,
                    polls: Polls::AsOthers,
                    mode: 0o400,
                    changes: None,
                    owner: None,
                    genf: Box::new(|| timer_list().into_bytes()),
                }),
                // No vmalloc: the kernel heap is in the direct map.
                "vmallocinfo" => Arc::new(GenFile {
                    proc_reg: true,
                    ino,
                    polls: Polls::AsOthers,
                    mode: 0o400,
                    changes: None,
                    owner: None,
                    genf: Box::new(Vec::new),
                }),
                "kpagecount" => Arc::new(KpageFile { ino, which: 0 }),
                "kpageflags" => Arc::new(KpageFile { ino, which: 1 }),
                "kpagecgroup" => Arc::new(KpageFile { ino, which: 2 }),
                "scsi" => scsi_root(ino),
                "bus" => bus_root(ino),
                "dynamic_debug" => ddebug_dir(ino),
                "iomem" => Arc::new(ResFile { ino, io: false }),
                "ioports" => Arc::new(ResFile { ino, io: true }),
                "pagetypeinfo" => Arc::new(GenFile {
                    proc_reg: true,
                    ino,
                    polls: Polls::AsOthers,
                    mode: 0o400,
                    changes: None,
                    owner: None,
                    genf: Box::new(|| pagetypeinfo().into_bytes()),
                }),
                "interrupts" => genf(ino, || interrupts().into_bytes()),
                "softirqs" => genf(ino, || softirqs().into_bytes()),
                "pressure" => Arc::new(Dir {
                    order: DirOrder::List,
                    ino,
                    mode: 0o555,
                    owner: None,
                    count_subdirs: false,
                    self_access: false,
                    sized: false,
                    parent: None,
                    own: None,
                    of: None,
                    root: None,
                    list: Arc::new(|| PSI.iter().map(|n| (n.to_string(), Kind::File)).collect()),
                    get: Arc::new(|n| {
                        let i = PSI.iter().position(|x| *x == n).ok_or(ENOENT)?;
                        Ok(Arc::new(PsiFile {
                            ino: 150 + i as u64,
                            which: PSI[i],
                        }))
                    }),
                }),
                "slabinfo" => Arc::new(GenFile {
                    proc_reg: true,
                    ino,
                    polls: Polls::AsOthers,
                    mode: 0o400,
                    changes: None,
                    owner: None,
                    genf: Box::new(|| slabinfo().into_bytes()),
                }),
                "tty" => tty_dir(ino),
                "kallsyms" => Arc::new(KallsymsFile { ino }),
                "kcore" => Arc::new(KcoreFile { ino }),
                "consoles" => genf(ino, || consoles().into_bytes()),
                "execdomains" => genf(ino, || b"0-0\tLinux           \t[kernel]\n".to_vec()),
                "devices" => genf(ino, || DEVICES.as_bytes().to_vec()),
                // No misc (major 10) devices.
                "misc" => genf(ino, Vec::new),
                "keys" => genf(ino, || crate::keys::proc_keys().into_bytes()),
                "key-users" => genf(ino, || crate::keys::proc_key_users().into_bytes()),
                // ISA DMA channels: only the cascade, as on a PC.
                "dma" => genf(ino, || b" 4: cascade\n".to_vec()),
                // No framebuffers, boot configuration or md arrays.
                "fb" | "bootconfig" => genf(ino, Vec::new),
                "mdstat" => gen_with(ino, Polls::Reads, || {
                    b"Personalities : \nunused devices: <none>\n".to_vec()
                }),
                // LatencyTOP is off: the header only; writes (clear) are taken.
                "latency_stats" => Arc::new(CtlFile {
                    ino,
                    pos: CtlPos::Stream,
                    mode: 0o644,
                    owner: Box::new(|| (0, 0)),
                    get: Arc::new(|| Ok(b"Latency Top version : v0.1\n".to_vec())),
                    put: Box::new(|_, b| Ok(b.len())),
                }),
                "schedstat" => genf(ino, || schedstat().into_bytes()),
                "sysrq-trigger" => Arc::new(SysrqTrigger { ino }),
                "kmsg" => Arc::new(Kmsg { ino }),
                "acpi" => small_dir(ino, &["wakeup"], |i, _| {
                    // No wakeup-capable ACPI devices; writes are taken.
                    Arc::new(CtlFile {
                        ino: i,
                        pos: CtlPos::Stream,
                        mode: 0o644,
                        owner: Box::new(|| (0, 0)),
                        get: Arc::new(|| Ok(b"Device\tS-state\t  Status   Sysfs node\n".to_vec())),
                        put: Box::new(|_, b| Ok(b.len())),
                    })
                }),
                "driver" => small_dir(ino, &["rtc"], |i, _| genf(i, || rtc_proc().into_bytes())),
                // Per-filesystem directories, empty with nothing to report.
                "fs" => small_dir(ino, &["ext4", "jbd2", "nfsd"], |i, _| {
                    small_dir(i, &[], |_, _| unreachable!())
                }),
                "partitions" => genf(ino, || partitions().into_bytes()),
                "diskstats" => genf(ino, || diskstats().into_bytes()),
                "sys" => sys_dir(),
                "net" => Arc::new(Link {
                    of: None,
                    ino,
                    target: Box::new(|| Ok("self/net".into())),
                    magic: None,
                }),
                _ => return Err(ENOENT),
            })
        }),
    })
}

/// /proc/sys/kernel/random, as Linux 7.0.
const RANDOM_SYSCTL: [&str; 6] = [
    "boot_id",
    "entropy_avail",
    "poolsize",
    "urandom_min_reseed_secs",
    "uuid",
    "write_wakeup_threshold",
];
static RESEED_SECS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(60);
static WAKEUP_THRESHOLD: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(256);

/// A random UUID (version 4) as text with a newline.
fn uuid_text(mut b: [u8; 16]) -> Vec<u8> {
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{:02x}", x)).collect();
    format!(
        "{}-{}-{}-{}-{}\n",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
    .into_bytes()
}

/// kernel.random.boot_id: drawn once, at first read.
fn boot_id() -> [u8; 16] {
    static ID: crate::sync::SpinLock<Option<[u8; 16]>> = crate::sync::SpinLock::new(None);
    let mut id = ID.lock();
    *id.get_or_insert_with(|| {
        let mut b = [0u8; 16];
        crate::dev::fill_random(&mut b);
        b
    })
}

/// fs.nr_open: the most RLIMIT_NOFILE may be raised to.
pub static NR_OPEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1 << 20);

const FS_SYSCTL: [(&str, &str); 4] = [
    ("protected_fifos", "0\n"),
    ("protected_hardlinks", "1\n"),
    ("protected_regular", "0\n"),
    ("protected_symlinks", "1\n"),
];

const PIPE_SYSCTL: [&str; 3] = [
    "pipe-max-size",
    "pipe-user-pages-hard",
    "pipe-user-pages-soft",
];

/// /proc/sys/fs/pipe-*: root-writable numbers; pipe-max-size is rounded as
/// a pipe size (EINVAL past 2 GiB).
fn pipe_sysctl(i: usize) -> Arc<dyn Node> {
    use crate::pipe::{PIPE_MAX_SIZE, USER_PAGES_HARD, USER_PAGES_SOFT};
    let v: &'static core::sync::atomic::AtomicU64 =
        [&PIPE_MAX_SIZE, &USER_PAGES_HARD, &USER_PAGES_SOFT][i];
    Arc::new(CtlFile {
        ino: 140 + i as u64,
        pos: CtlPos::SysNum,
        mode: 0o644,
        owner: Box::new(|| (0, 0)),
        get: Arc::new(move || {
            Ok(format!("{}\n", v.load(core::sync::atomic::Ordering::Relaxed)).into_bytes())
        }),
        put: Box::new(move |_, b| {
            let mut n = kstrtou64(b, 10)?;
            if i == 0 {
                n = crate::pipe::round_size(n);
                if n == 0 {
                    return Err(EINVAL);
                }
            }
            v.store(n, core::sync::atomic::Ordering::Relaxed);
            Ok(b.len())
        }),
    })
}

/// /proc/sys/fs integer controls of notification and leases.
const FS_CTL: [&str; 3] = ["dir-notify-enable", "lease-break-time", "leases-enable"];

fn fs_ctl(i: usize) -> Arc<dyn Node> {
    let v: &'static core::sync::atomic::AtomicU64 = [
        &crate::inotify::DIR_NOTIFY_ENABLE,
        &crate::fs::locks::LEASE_BREAK_TIME,
        &crate::fs::locks::LEASES_ENABLE,
    ][i];
    Arc::new(CtlFile {
        ino: 145 + i as u64,
        pos: CtlPos::SysNum,
        mode: 0o644,
        owner: Box::new(|| (0, 0)),
        // proc_dointvec: signed ints, kept as written.
        get: Arc::new(move || {
            let n = v.load(core::sync::atomic::Ordering::Relaxed) as i32;
            Ok(format!("{}\n", n).into_bytes())
        }),
        put: Box::new(move |_, b| {
            let n = dointvec(b)?;
            v.store(n as i64 as u64, core::sync::atomic::Ordering::Relaxed);
            Ok(b.len())
        }),
    })
}

/// /proc/sys/vm: Linux 7.0's entries, modes and defaults. memfd_noexec
/// is live; the rest keep what is written.
const VM_SYSCTL: [(&str, u32, &str); 55] = [
    ("admin_reserve_kbytes", 0o644, "8192"),
    ("compact_memory", 0o200, ""),
    ("compact_unevictable_allowed", 0o644, "1"),
    ("compaction_proactiveness", 0o644, "20"),
    ("defrag_mode", 0o644, "0"),
    ("dirty_background_bytes", 0o644, "0"),
    ("dirty_background_ratio", 0o644, "10"),
    ("dirty_bytes", 0o644, "0"),
    ("dirty_expire_centisecs", 0o644, "3000"),
    ("dirty_ratio", 0o644, "20"),
    ("dirty_writeback_centisecs", 0o644, "500"),
    ("dirtytime_expire_seconds", 0o644, "43200"),
    ("drop_caches", 0o200, ""),
    ("enable_soft_offline", 0o644, "1"),
    ("extfrag_threshold", 0o644, "500"),
    ("hugetlb_optimize_vmemmap", 0o644, "0"),
    ("hugetlb_shm_group", 0o644, "0"),
    ("laptop_mode", 0o644, "0"),
    ("legacy_va_layout", 0o644, "0"),
    ("lowmem_reserve_ratio", 0o644, "256\t256\t32\t0\t0"),
    ("max_map_count", 0o644, "65530"),
    ("memfd_noexec", 0o644, ""),
    ("memory_failure_early_kill", 0o644, "0"),
    ("memory_failure_recovery", 0o644, "1"),
    ("min_free_kbytes", 0o644, "45056"),
    ("min_slab_ratio", 0o644, "5"),
    ("min_unmapped_ratio", 0o644, "1"),
    ("mmap_min_addr", 0o644, "65536"),
    ("mmap_rnd_bits", 0o600, "32"),
    ("mmap_rnd_compat_bits", 0o600, "16"),
    ("movable_gigantic_pages", 0o644, "0"),
    ("nr_hugepages", 0o644, "0"),
    ("nr_hugepages_mempolicy", 0o644, "0"),
    ("nr_overcommit_hugepages", 0o644, "0"),
    ("numa_stat", 0o644, "1"),
    ("numa_zonelist_order", 0o644, "Node"),
    ("oom_dump_tasks", 0o644, "1"),
    ("oom_kill_allocating_task", 0o644, "0"),
    ("overcommit_kbytes", 0o644, "0"),
    ("overcommit_memory", 0o644, "0"),
    ("overcommit_ratio", 0o644, "50"),
    ("page-cluster", 0o644, "3"),
    ("page_lock_unfairness", 0o644, "5"),
    ("panic_on_oom", 0o644, "0"),
    ("percpu_pagelist_high_fraction", 0o644, "0"),
    ("stat_interval", 0o644, "1"),
    ("stat_refresh", 0o600, ""),
    ("swappiness", 0o644, "60"),
    ("unprivileged_userfaultfd", 0o644, "0"),
    ("user_reserve_kbytes", 0o644, "49959"),
    ("vfs_cache_pressure", 0o644, "100"),
    ("vfs_cache_pressure_denom", 0o644, "100"),
    ("watermark_boost_factor", 0o644, "15000"),
    ("watermark_scale_factor", 0o644, "10"),
    ("zone_reclaim_mode", 0o644, "0"),
];

/// Values written to /proc/sys/vm entries (else the default).
static VM_VALUES: crate::sync::SpinLock<alloc::collections::BTreeMap<usize, String>> =
    crate::sync::SpinLock::new(alloc::collections::BTreeMap::new());

/// A /proc/sys entry: permission by its mode alone (sysctl_perm).
/// What a write of `buf` at position `off` stores in a /proc/sys entry,
/// as Linux with sysctl_writes_strict=1 (the default): at 0, `buf`. Past
/// 0, a number entry ignores the write; a string entry (proc_dostring) is
/// written from that position, kept up to it, unless the position is past
/// its end (ignored). An ignored write still takes all of `buf`.
fn sysctl_pos(
    off: u64,
    buf: &[u8],
    string: bool,
    get: &dyn Fn() -> KResult<Vec<u8>>,
) -> KResult<Option<Vec<u8>>> {
    if off == 0 {
        return Ok(Some(buf.to_vec()));
    }
    if !string {
        return Ok(None);
    }
    let mut cur = get()?;
    while cur.last() == Some(&b'\n') {
        cur.pop();
    }
    if off as usize > cur.len() {
        return Ok(None);
    }
    cur.truncate(off as usize);
    cur.extend_from_slice(buf);
    Ok(Some(cur))
}

/// Linux proc_get_long: one number at the start of `s` (strtoul base 0,
/// with a '-' allowed), which a space, tab or newline must end. The value
/// and whether it had a '-', and its length; None where Linux says EINVAL.
fn sysctl_num(s: &[u8]) -> Option<(i128, bool, usize)> {
    const TMPBUFLEN: usize = 22;
    let t = &s[..s.len().min(TMPBUFLEN - 1)];
    let neg = t.first() == Some(&b'-') && s.len() > 1;
    let mut p = neg as usize;
    if !t.get(p).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let hex = t[p] == b'0'
        && matches!(t.get(p + 1), Some(b'x' | b'X'))
        && t.get(p + 2).is_some_and(u8::is_ascii_hexdigit);
    let base = if hex {
        p += 2;
        16
    } else if t[p] == b'0' {
        8
    } else {
        10
    };
    let mut v: u128 = 0;
    while let Some(d) = t.get(p).and_then(|&c| (c as char).to_digit(base)) {
        v = v * base as u128 + d as u128;
        if v > u64::MAX as u128 {
            return None;
        }
        p += 1;
    }
    // A number filling the buffer may go on past it.
    if p == TMPBUFLEN - 1 {
        return None;
    }
    if p < s.len() && !matches!(s[p], b' ' | b'\t' | b'\n') {
        return None;
    }
    let v = v as i128;
    Some((if neg { -v } else { v }, neg, p))
}

/// The values a GENERIC_SYSCTL number entry takes, as Linux 7.0's handlers
/// check them: (lowest, highest, unsigned type). An unsigned entry
/// (douintvec, doulongvec) refuses a '-' even on 0.
fn sysctl_range(name: &str) -> (i128, i128, bool) {
    const I: i128 = i32::MAX as i128;
    const U: i128 = u32::MAX as i128;
    const L: i128 = i64::MAX as i128;
    const UL: i128 = u64::MAX as i128;
    // LONG_MAX / HZ (1000), proc_dointvec_jiffies's INT_MAX / HZ.
    const SECS: i128 = L / 1000;
    const JIFFY_SECS: i128 = I / 1000;
    match name {
        "abi/vsyscall32"
        | "debug/kprobes-optimization"
        | "dev/tty/ldisc_autoload"
        | "fs/dentry-negative"
        | "fs/verity/require_signatures"
        | "kernel/auto_msgmni"
        | "kernel/bpf_stats_enabled"
        | "kernel/core_sort_vma"
        | "kernel/dmesg_restrict"
        | "kernel/firmware_config/force_sysfs_fallback"
        | "kernel/firmware_config/ignore_sysfs_fallback"
        | "kernel/hardlockup_all_cpu_backtrace"
        | "kernel/hardlockup_panic"
        | "kernel/hung_task_all_cpu_backtrace"
        | "kernel/nmi_watchdog"
        | "kernel/oops_all_cpu_backtrace"
        | "kernel/panic_on_rcu_stall"
        | "kernel/panic_on_warn"
        | "kernel/sched_autogroup_enabled"
        | "kernel/sched_schedstats"
        | "kernel/soft_watchdog"
        | "kernel/softlockup_all_cpu_backtrace"
        | "kernel/split_lock_mitigate"
        | "kernel/task_delayacct"
        | "kernel/timer_migration"
        | "kernel/watchdog" => (0, 1, false),
        // Can only be turned on.
        "kernel/modules_disabled" | "kernel/kexec_load_disabled" => (1, 1, false),
        "fs/suid_dumpable" | "kernel/io_uring_disabled" | "kernel/kptr_restrict" => (0, 2, false),
        "kernel/numa_balancing" => (0, 4, false),
        "kernel/watchdog_thresh" => (0, 60, false),
        "kernel/printk_delay" => (0, 10000, false),
        "kernel/sched_util_clamp_min"
        | "kernel/sched_util_clamp_max"
        | "kernel/sched_util_clamp_min_rt_default" => (0, 1024, false),
        "fs/overflowgid" | "fs/overflowuid" | "kernel/overflowgid" | "kernel/overflowuid" => {
            (0, 65535, false)
        }
        "kernel/core_file_note_size_limit" => (4 << 20, 16 << 20, false),
        "kernel/sysctl_writes_strict" => (-1, 1, false),
        "kernel/hung_task_warnings" => (-1, I, false),
        "kernel/printk_ratelimit" => (-JIFFY_SECS, JIFFY_SECS, false),
        "fs/mount-max"
        | "kernel/max_rcu_stall_to_panic"
        | "kernel/sched_cfs_bandwidth_slice_us"
        | "kernel/sched_rt_period_us"
        | "kernel/keys/maxbytes"
        | "kernel/keys/maxkeys"
        | "kernel/keys/root_maxbytes"
        | "kernel/keys/root_maxkeys" => (1, I, false),
        "dev/scsi/logging_level"
        | "fs/inotify/max_queued_events"
        | "fs/inotify/max_user_instances"
        | "fs/inotify/max_user_watches"
        | "fs/fanotify/max_queued_events"
        | "fs/fanotify/max_user_groups"
        | "fs/fanotify/max_user_marks"
        | "fs/fanotify/watchdog_timeout"
        | "kernel/core_pipe_limit"
        | "kernel/hung_task_check_count"
        | "kernel/hung_task_panic"
        | "kernel/kexec_load_limit_panic"
        | "kernel/kexec_load_limit_reboot"
        | "kernel/softlockup_panic"
        | "kernel/keys/gc_delay"
        | "kernel/keys/persistent_keyring_expiry"
        | "kernel/pty/max"
        | "kernel/pty/reserve" => (0, I, false),
        n if n.starts_with("user/max_") => (0, I, false),
        "kernel/oops_limit" | "kernel/user_events_max" | "kernel/warn_limit" => (0, U, true),
        "kernel/sched_deadline_period_max_us" => (100, U, true),
        "kernel/sched_deadline_period_min_us" => (0, 4 << 20, true),
        "fs/file-max" | "fs/epoll/max_user_watches" => (0, L, true),
        "kernel/hung_task_check_interval_secs" | "kernel/hung_task_timeout_secs" => (0, SECS, true),
        "fs/aio-max-nr" | "kernel/acpi_video_flags" | "kernel/panic_print" => (0, UL, true),
        _ => (-I - 1, I, false),
    }
}

/// Linux __do_proc_dointvec (and its uint and ulong kin) on a write: up
/// to `n` numbers separated by whitespace, each within `range`. The
/// numbers read before any bad one, which Linux stores (EINVAL if there
/// are none), the bytes taken (through the last number and the whitespace
/// after it), and whether a bad number followed: Linux then stores the
/// numbers before it and still fails the write with EINVAL.
fn sysctl_nums(b: &[u8], n: usize, range: (i128, i128, bool)) -> KResult<(Vec<i128>, usize, bool)> {
    let space = |c: u8| c.is_ascii_whitespace() || c == 0x0b;
    let (lo, hi, unsigned) = range;
    let mut p = 0;
    let mut out = Vec::new();
    let mut bad = false;
    while out.len() < n {
        while p < b.len() && space(b[p]) {
            p += 1;
        }
        if p == b.len() {
            break;
        }
        let Some((v, neg, len)) = sysctl_num(&b[p..]) else {
            bad = true;
            break;
        };
        p += len;
        if v < lo || v > hi || (neg && unsigned) {
            bad = true;
            break;
        }
        out.push(v);
    }
    if !bad {
        while p < b.len() && space(b[p]) {
            p += 1;
        }
    }
    if out.is_empty() {
        return Err(EINVAL);
    }
    Ok((out, p, bad))
}

/// Whether a /proc/sys default is a number entry's (numbers separated by
/// spaces or tabs), which decides its write positions.
fn numeric_default(d: &str) -> bool {
    d.split_whitespace().count() > 0 && d.split_whitespace().all(|x| x.parse::<i128>().is_ok())
}

type PutLen = Box<dyn Fn(u64, &[u8]) -> KResult<usize> + Send + Sync>;

struct Sysctl {
    ino: u64,
    /// A string entry (proc_dostring), else a number entry.
    string: bool,
    /// Its writer is given empty writes too, which it may refuse.
    empty: bool,
    mode: u32,
    get: Arc<dyn Fn() -> KResult<Vec<u8>> + Send + Sync>,
    put: Box<dyn Fn(&[u8]) -> KResult<()> + Send + Sync>,
    /// A writer, given the position, that says how many bytes it took
    /// (Linux's number handlers stop after their last value), in place of
    /// `put`.
    put_len: Option<PutLen>,
}

impl Node for Sysctl {
    fn can_poll(&self) -> bool {
        true
    }
    fn stat(&self) -> Stat {
        stat_of(self.ino, S_IFREG | self.mode, 0)
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        Ok(copy_out(&(self.get)()?, off, buf))
    }
    fn write_at(&self, off: u64, buf: &[u8], _nb: bool) -> KResult<usize> {
        if buf.is_empty() && !self.empty {
            return Ok(0);
        }
        if let Some(f) = &self.put_len {
            return f(off, buf);
        }
        if let Some(b) = sysctl_pos(off, buf, self.string, &*self.get)? {
            (self.put)(&b)?;
        }
        Ok(buf.len())
    }
    fn truncate(&self, _len: u64) -> KResult<()> {
        Ok(())
    }
    fn sysctl_perm(&self) -> bool {
        true
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// Whether a vm entry holds numbers (Linux's int and ulong handlers),
/// which decides both its parse and its write positions: those with a
/// number default, and the three whose defaults read as nothing.
fn vm_numeric(name: &str, def: &str) -> bool {
    numeric_default(def) || matches!(name, "memfd_noexec" | "drop_caches" | "compact_memory")
}

fn vm_sysctl(i: usize) -> Arc<dyn Node> {
    let (name, mode, def) = VM_SYSCTL[i];
    Arc::new(Sysctl {
        ino: 201 + i as u64,
        string: !vm_numeric(name, def),
        empty: false,
        mode,
        get: Arc::new(move || {
            let v = match name {
                "memfd_noexec" => format!(
                    "{}",
                    crate::syscall::fs::MEMFD_NOEXEC.load(core::sync::atomic::Ordering::Relaxed)
                ),
                "stat_refresh" => return Ok(Vec::new()),
                _ => VM_VALUES
                    .lock()
                    .get(&i)
                    .cloned()
                    .unwrap_or_else(|| def.to_string()),
            };
            Ok(format!("{v}\n").into_bytes())
        }),
        // The text entries; vm_numbers writes the number ones.
        put: Box::new(move |b| {
            let t = core::str::from_utf8(b).map_err(|_| EINVAL)?.trim();
            if name == "numa_zonelist_order" {
                VM_VALUES.lock().insert(i, t.to_string());
            }
            Ok(())
        }),
        put_len: vm_numbers(i),
    })
}

/// The values a vm number entry takes, as Linux 7.0's handlers check them
/// (as sysctl_range).
fn vm_range(name: &str) -> (i128, i128, bool) {
    const I: i128 = i32::MAX as i128;
    const UL: i128 = u64::MAX as i128;
    const JIFFY_SECS: i128 = I / 1000;
    match name {
        "compact_unevictable_allowed"
        | "defrag_mode"
        | "enable_soft_offline"
        | "memory_failure_early_kill"
        | "memory_failure_recovery"
        | "numa_stat"
        | "unprivileged_userfaultfd" => (0, 1, false),
        "overcommit_memory" | "panic_on_oom" | "memfd_noexec" => (0, 2, false),
        "drop_caches" => (1, 4, false),
        "page-cluster" => (0, 31, false),
        "compaction_proactiveness"
        | "dirty_background_ratio"
        | "dirty_ratio"
        | "min_slab_ratio"
        | "min_unmapped_ratio" => (0, 100, false),
        "swappiness" => (0, 200, false),
        "extfrag_threshold" => (0, 1000, false),
        "watermark_scale_factor" => (1, 3000, false),
        "mmap_rnd_bits" => (28, 32, false),
        "mmap_rnd_compat_bits" => (8, 16, false),
        "vfs_cache_pressure_denom" => (100, I, false),
        "dirty_expire_centisecs"
        | "dirtytime_expire_seconds"
        | "legacy_va_layout"
        | "max_map_count"
        | "min_free_kbytes"
        | "page_lock_unfairness"
        | "percpu_pagelist_high_fraction"
        | "vfs_cache_pressure"
        | "watermark_boost_factor"
        | "zone_reclaim_mode" => (0, I, false),
        "laptop_mode" | "stat_interval" => (-JIFFY_SECS, JIFFY_SECS, false),
        // Two pages at least (dirty_bytes_min).
        "dirty_bytes" => (8192, UL, true),
        "dirty_background_bytes" => (1, UL, true),
        "admin_reserve_kbytes"
        | "mmap_min_addr"
        | "nr_hugepages"
        | "nr_hugepages_mempolicy"
        | "nr_overcommit_hugepages"
        | "overcommit_kbytes"
        | "user_reserve_kbytes" => (0, UL, true),
        _ => (-I - 1, I, false),
    }
}

/// The writer of a vm number entry: Linux's parse and range (sysctl_nums),
/// and the entries Linux's handlers move along. A dirty limit is set in
/// bytes or as a ratio, and setting one zeroes the other: dirty_bytes and
/// dirty_ratio when the value changes, the background pair on any write.
fn vm_numbers(i: usize) -> Option<PutLen> {
    let (name, mode, def) = VM_SYSCTL[i];
    if mode & 0o222 == 0 || !vm_numeric(name, def) {
        return None;
    }
    let idx = |n: &str| VM_SYSCTL.iter().position(|e| e.0 == n);
    Some(Box::new(move |off, b| {
        if off != 0 {
            // Ignored, but compact_memory's handler still checks its
            // stored value.
            if name == "compact_memory" && VM_VALUES.lock().get(&i).map(|v| v.as_str()) != Some("1")
            {
                return Err(EINVAL);
            }
            return Ok(b.len());
        }
        let cur_of = |m: &alloc::collections::BTreeMap<usize, String>| -> Vec<i128> {
            let v = match name {
                "memfd_noexec" => format!(
                    "{}",
                    crate::syscall::fs::MEMFD_NOEXEC.load(core::sync::atomic::Ordering::Relaxed)
                ),
                "drop_caches" => "0".into(),
                "compact_memory" => m.get(&i).cloned().unwrap_or_else(|| "0".into()),
                _ => m.get(&i).cloned().unwrap_or_else(|| def.to_string()),
            };
            v.split_whitespace()
                .map(|x| x.parse().unwrap_or(0))
                .collect()
        };
        let mut m = VM_VALUES.lock();
        let mut cur = cur_of(&m);
        let old = cur.clone();
        let (vals, used, bad) = sysctl_nums(b, cur.len(), vm_range(name))?;
        if bad && name != "lowmem_reserve_ratio" {
            return Err(EINVAL);
        }
        for (k, v) in vals.into_iter().enumerate() {
            // lowmem_reserve_ratio_sysctl_handler: below 1 is 0. A bad
            // value after good ones ends its write without an error.
            cur[k] = if name == "lowmem_reserve_ratio" {
                v.max(0) * (v >= 1) as i128
            } else {
                v
            };
        }
        match name {
            "memfd_noexec" => {
                crate::syscall::fs::MEMFD_NOEXEC
                    .store(cur[0] as u32, core::sync::atomic::Ordering::Relaxed);
                return Ok(used);
            }
            "drop_caches" => return Ok(used),
            // Stored, then all but 1 refused (sysctl_compaction_handler).
            "compact_memory" => {
                m.insert(i, format!("{}", cur[0]));
                return if cur[0] == 1 { Ok(used) } else { Err(EINVAL) };
            }
            _ => {}
        }
        let partner = match name {
            "dirty_bytes" if cur != old => idx("dirty_ratio"),
            "dirty_ratio" if cur != old => idx("dirty_bytes"),
            "dirty_background_bytes" => idx("dirty_background_ratio"),
            "dirty_background_ratio" => idx("dirty_background_bytes"),
            _ => None,
        };
        if let Some(j) = partner {
            m.insert(j, "0".into());
        }
        use crate::mm::vm::{MAX_MAP_COUNT, MMAP_MIN_ADDR};
        let relaxed = core::sync::atomic::Ordering::Relaxed;
        match name {
            "max_map_count" => MAX_MAP_COUNT.store(cur[0] as u64, relaxed),
            "mmap_min_addr" => {
                if !crate::task::cred::capable(crate::task::cred::CAP_SYS_RAWIO) {
                    return Err(EPERM);
                }
                MMAP_MIN_ADDR.store(cur[0] as u64, relaxed);
            }
            _ => {}
        }
        let s: Vec<String> = cur.iter().map(|v| format!("{v}")).collect();
        m.insert(i, s.join("\t"));
        Ok(used)
    }))
}

/// /proc/sys entries kept as stored values, with Linux 7.0's paths, modes
/// and defaults (from Ubuntu's 7.0.0-44 kernel). A default starting with
/// @ is computed (see sysctl_default). Entries with their own handlers
/// elsewhere in this file are not listed.
const GENERIC_SYSCTL: [(&str, u32, &str); 166] = [
    ("abi/vsyscall32", 0o644, "1"),
    ("debug/exception-trace", 0o644, "1"),
    ("debug/kprobes-optimization", 0o644, "1"),
    // dev: Linux's for the devices Lynux has (the HPET, md, SCSI core and
    // ttys; no CD-ROM drive, so no dev/cdrom).
    ("dev/hpet/max-user-freq", 0o644, "64"),
    ("dev/raid/speed_limit_max", 0o644, "200000"),
    ("dev/raid/speed_limit_min", 0o644, "1000"),
    ("dev/raid/sync_io_depth", 0o644, "32"),
    ("dev/scsi/logging_level", 0o644, "0"),
    ("dev/tty/ldisc_autoload", 0o644, "0"),
    ("dev/tty/legacy_tiocsti", 0o644, "0"),
    ("fs/aio-max-nr", 0o644, "65536"),
    ("fs/aio-nr", 0o444, "0"),
    ("fs/dentry-negative", 0o644, "0"),
    ("fs/dentry-state", 0o444, "@dentry-state"),
    ("fs/file-max", 0o644, "@file-max"),
    ("fs/file-nr", 0o444, "@file-nr"),
    ("fs/inode-nr", 0o444, "@inode-nr"),
    ("fs/inode-state", 0o444, "@inode-state"),
    ("fs/mount-max", 0o644, "100000"),
    ("fs/overflowgid", 0o644, "65534"),
    ("fs/overflowuid", 0o644, "65534"),
    ("fs/suid_dumpable", 0o644, "0"),
    ("fs/epoll/max_user_watches", 0o644, "@epoll-watches"),
    ("fs/inotify/max_queued_events", 0o644, "16384"),
    ("fs/inotify/max_user_instances", 0o644, "128"),
    ("fs/inotify/max_user_watches", 0o644, "@inotify-watches"),
    ("fs/fanotify/max_queued_events", 0o644, "16384"),
    ("fs/fanotify/max_user_groups", 0o644, "128"),
    ("fs/fanotify/max_user_marks", 0o644, "@fanotify-marks"),
    ("fs/fanotify/watchdog_timeout", 0o644, "0"),
    ("fs/quota/allocated_dquots", 0o444, "0"),
    ("fs/quota/cache_hits", 0o444, "0"),
    ("fs/quota/drops", 0o444, "0"),
    ("fs/quota/free_dquots", 0o444, "0"),
    ("fs/quota/lookups", 0o444, "0"),
    ("fs/quota/reads", 0o444, "0"),
    ("fs/quota/syncs", 0o444, "0"),
    ("fs/quota/writes", 0o444, "0"),
    ("fs/verity/require_signatures", 0o644, "0"),
    ("kernel/acpi_video_flags", 0o644, "0"),
    ("kernel/arch", 0o444, "x86_64"),
    ("kernel/auto_msgmni", 0o644, "0"),
    ("kernel/bootloader_type", 0o444, "0"),
    ("kernel/bootloader_version", 0o444, "0"),
    ("kernel/bpf_stats_enabled", 0o644, "0"),
    ("kernel/cad_pid", 0o600, "1"),
    ("kernel/core_file_note_size_limit", 0o644, "4194304"),
    ("kernel/core_modes", 0o444, "file pipe socket"),
    ("kernel/core_pipe_limit", 0o644, "0"),
    ("kernel/core_sort_vma", 0o644, "0"),
    ("kernel/ctrl-alt-del", 0o644, "1"),
    ("kernel/dmesg_restrict", 0o644, "1"),
    ("kernel/firmware_config/force_sysfs_fallback", 0o644, "0"),
    ("kernel/firmware_config/ignore_sysfs_fallback", 0o644, "0"),
    ("kernel/ftrace_dump_on_oops", 0o644, "0"),
    ("kernel/ftrace_enabled", 0o644, "1"),
    ("kernel/hardlockup_all_cpu_backtrace", 0o644, "0"),
    ("kernel/hardlockup_panic", 0o644, "0"),
    ("kernel/hardlockup_sys_info", 0o644, ""),
    ("kernel/hotplug", 0o644, ""),
    ("kernel/hung_task_all_cpu_backtrace", 0o644, "0"),
    ("kernel/hung_task_check_count", 0o644, "4194304"),
    ("kernel/hung_task_check_interval_secs", 0o644, "0"),
    ("kernel/hung_task_detect_count", 0o444, "0"),
    ("kernel/hung_task_panic", 0o644, "0"),
    ("kernel/hung_task_sys_info", 0o644, ""),
    ("kernel/hung_task_timeout_secs", 0o644, "120"),
    ("kernel/hung_task_warnings", 0o644, "10"),
    ("kernel/io_delay_type", 0o644, "1"),
    ("kernel/io_uring_disabled", 0o644, "0"),
    ("kernel/io_uring_group", 0o644, "-1"),
    ("kernel/kernel_sys_info", 0o644, ""),
    ("kernel/kexec_load_disabled", 0o644, "0"),
    ("kernel/kexec_load_limit_panic", 0o644, "-1"),
    ("kernel/kexec_load_limit_reboot", 0o644, "-1"),
    ("kernel/kptr_restrict", 0o644, "0"),
    ("kernel/latencytop", 0o644, "0"),
    ("kernel/max_lock_depth", 0o644, "1024"),
    ("kernel/max_rcu_stall_to_panic", 0o644, "0"),
    ("kernel/modprobe", 0o644, "/sbin/modprobe"),
    ("kernel/modules_disabled", 0o644, "0"),
    ("kernel/msg_next_id", 0o444, "-1"),
    ("kernel/nmi_watchdog", 0o644, "0"),
    ("kernel/ns_last_pid", 0o666, "@ns_last_pid"),
    ("kernel/numa_balancing", 0o644, "0"),
    (
        "kernel/numa_balancing_promote_rate_limit_MBps",
        0o644,
        "65536",
    ),
    ("kernel/oops_all_cpu_backtrace", 0o644, "0"),
    ("kernel/oops_limit", 0o644, "10000"),
    ("kernel/overflowgid", 0o644, "65534"),
    ("kernel/overflowuid", 0o644, "65534"),
    ("kernel/panic", 0o644, "-1"),
    ("kernel/panic_on_io_nmi", 0o644, "0"),
    ("kernel/panic_on_oops", 0o644, "0"),
    ("kernel/panic_on_rcu_stall", 0o644, "0"),
    ("kernel/panic_on_unrecovered_nmi", 0o644, "0"),
    ("kernel/panic_on_warn", 0o644, "0"),
    ("kernel/panic_print", 0o644, "0"),
    ("kernel/panic_sys_info", 0o644, ""),
    ("kernel/poweroff_cmd", 0o644, "/sbin/poweroff"),
    ("kernel/print-fatal-signals", 0o644, "0"),
    ("kernel/printk", 0o644, "@printk"),
    ("kernel/printk_delay", 0o644, "0"),
    ("kernel/printk_devkmsg", 0o644, "ratelimit"),
    ("kernel/printk_ratelimit", 0o644, "5"),
    ("kernel/printk_ratelimit_burst", 0o644, "10"),
    ("kernel/sched_autogroup_enabled", 0o644, "1"),
    ("kernel/sched_cfs_bandwidth_slice_us", 0o644, "5000"),
    ("kernel/sched_deadline_period_max_us", 0o644, "4194304"),
    ("kernel/sched_deadline_period_min_us", 0o644, "100"),
    ("kernel/sched_energy_aware", 0o644, "@empty"),
    ("kernel/sched_rr_timeslice_ms", 0o644, "100"),
    ("kernel/sched_rt_period_us", 0o644, "1000000"),
    ("kernel/sched_rt_runtime_us", 0o644, "950000"),
    ("kernel/sched_schedstats", 0o644, "0"),
    ("kernel/sched_util_clamp_max", 0o644, "1024"),
    ("kernel/sched_util_clamp_min", 0o644, "1024"),
    ("kernel/sched_util_clamp_min_rt_default", 0o644, "1024"),
    ("kernel/sem_next_id", 0o444, "-1"),
    ("kernel/sg-big-buff", 0o444, "32768"),
    ("kernel/shm_next_id", 0o444, "-1"),
    ("kernel/soft_watchdog", 0o644, "1"),
    ("kernel/softlockup_all_cpu_backtrace", 0o644, "0"),
    ("kernel/softlockup_panic", 0o644, "0"),
    ("kernel/softlockup_sys_info", 0o644, ""),
    ("kernel/split_lock_mitigate", 0o644, "1"),
    ("kernel/stack_tracer_enabled", 0o644, "0"),
    ("kernel/sysctl_writes_strict", 0o644, "1"),
    ("kernel/sysrq", 0o644, "438"),
    ("kernel/tainted", 0o644, "0"),
    ("kernel/task_delayacct", 0o644, "0"),
    ("kernel/timer_migration", 0o644, "1"),
    ("kernel/traceoff_on_warning", 0o644, "0"),
    ("kernel/tracepoint_printk", 0o644, "0"),
    ("kernel/unknown_nmi_panic", 0o644, "0"),
    ("kernel/unprivileged_userns_clone", 0o644, "1"),
    ("kernel/user_events_max", 0o644, "32768"),
    ("kernel/usermodehelper/bset", 0o600, "4294967295\t511"),
    (
        "kernel/usermodehelper/inheritable",
        0o600,
        "4294967295\t511",
    ),
    ("kernel/version", 0o444, "#1 SMP Lynux"),
    ("kernel/warn_limit", 0o644, "0"),
    ("kernel/watchdog", 0o644, "1"),
    ("kernel/watchdog_cpumask", 0o644, "@cpus"),
    ("kernel/watchdog_thresh", 0o644, "10"),
    ("kernel/keys/gc_delay", 0o644, "300"),
    ("kernel/keys/maxbytes", 0o644, "20000"),
    ("kernel/keys/maxkeys", 0o644, "200"),
    ("kernel/keys/persistent_keyring_expiry", 0o644, "259200"),
    ("kernel/keys/root_maxbytes", 0o644, "25000000"),
    ("kernel/keys/root_maxkeys", 0o644, "1000000"),
    ("kernel/pty/max", 0o644, "4096"),
    ("kernel/pty/nr", 0o444, "0"),
    ("kernel/pty/reserve", 0o644, "1024"),
    (
        "kernel/seccomp/actions_avail",
        0o444,
        "kill_process kill_thread trap errno user_notif trace log allow",
    ),
    (
        "kernel/seccomp/actions_logged",
        0o644,
        "kill_process kill_thread trap errno user_notif trace log",
    ),
    ("user/max_cgroup_namespaces", 0o644, "@ns-max"),
    ("user/max_fanotify_groups", 0o644, "128"),
    ("user/max_fanotify_marks", 0o644, "@fanotify-marks"),
    ("user/max_inotify_instances", 0o644, "128"),
    ("user/max_inotify_watches", 0o644, "@inotify-watches"),
    ("user/max_ipc_namespaces", 0o644, "@ns-max"),
    ("user/max_mnt_namespaces", 0o644, "@ns-max"),
    ("user/max_net_namespaces", 0o644, "@ns-max"),
    ("user/max_pid_namespaces", 0o644, "@ns-max"),
    ("user/max_time_namespaces", 0o644, "@ns-max"),
    ("user/max_user_namespaces", 0o644, "@ns-max"),
    ("user/max_uts_namespaces", 0o644, "@ns-max"),
];

/// dev.tty.legacy_tiocsti: whether TIOCSTI is open to callers without
/// CAP_SYS_ADMIN, on their controlling tty (CAP_SYS_ADMIN always may).
pub fn legacy_tiocsti() -> bool {
    let i = GENERIC_SYSCTL
        .iter()
        .position(|e| e.0 == "dev/tty/legacy_tiocsti");
    i.and_then(|i| GENERIC_VALUES.lock().get(&i).cloned())
        .is_some_and(|v| v != "0")
}

static GENERIC_VALUES: crate::sync::SpinLock<alloc::collections::BTreeMap<usize, String>> =
    crate::sync::SpinLock::new(alloc::collections::BTreeMap::new());

/// A computed default (memory-sized limits and live counters, using
/// Linux's formulas with Lynux's page counts).
fn sysctl_default(def: &str) -> String {
    let pages = crate::mm::frame::stats().1 as u64;
    let file_max = (pages * 2 / 5).max(8192);
    // Linux: 1% of RAM per inotify watch (about 420 bytes) or fanotify
    // mark (about 390), 4% for epoll items (about 60), within limits.
    let watches = |cost: u64| (pages * 4096 / 100 / cost).clamp(8192, 1 << 20);
    let inodes = crate::fs::tmpfs::node_count();
    match def {
        "@file-max" => format!("{file_max}"),
        "@file-nr" => format!(
            "{}\t0\t{file_max}",
            crate::fd::NR_FILES.load(core::sync::atomic::Ordering::Relaxed)
        ),
        "@printk" => crate::console::LEVELS
            .each_ref()
            .map(|l| format!("{}", l.load(core::sync::atomic::Ordering::Relaxed)))
            .join("\t"),
        "@inode-nr" => format!("{inodes}\t0"),
        "@inode-state" => format!("{inodes}\t0\t0\t0\t0\t0\t0"),
        "@dentry-state" => format!("{inodes}\t0\t45\t0\t0\t0"),
        "@inotify-watches" => format!("{}", watches(420)),
        "@fanotify-marks" => format!("{}", watches(390)),
        "@epoll-watches" => format!("{}", pages * 4096 * 4 / 100 / 60),
        "@ns-max" => format!("{}", task::threads_max() / 2),
        "@ns_last_pid" => format!("{}", task::current().process.ns.lock().pid.last()),
        // Every possible CPU, as Linux watchdog_cpumask defaults.
        "@cpus" => crate::smp::cpu_list(),
        d => d.to_string(),
    }
}

fn generic_sysctl(i: usize) -> Arc<dyn Node> {
    let (name, mode, mut def) = GENERIC_SYSCTL[i];
    if name == "kernel/printk_devkmsg" {
        def = crate::kmsg::mode_name();
    }
    Arc::new(Sysctl {
        ino: 0x0100_0000 + i as u64,
        // By the entry's default, as its writes are parsed.
        string: !numeric_default(&sysctl_default(def)),
        empty: matches!(
            name,
            "kernel/printk_devkmsg" | "kernel/dmesg_restrict" | "kernel/kptr_restrict"
        ),
        mode,
        get: Arc::new(move || {
            // Reads as nothing at all where the feature is missing.
            if def == "@empty" {
                return Ok(Vec::new());
            }
            let v = match GENERIC_VALUES.lock().get(&i) {
                Some(v) if !matches!(def, "@ns_last_pid" | "@printk") => v.clone(),
                _ => sysctl_default(def),
            };
            Ok(format!("{v}\n").into_bytes())
        }),
        put: Box::new(move |b| {
            if mode & 0o222 == 0 {
                return Err(EACCES);
            }
            if def == "@empty" {
                return Err(EOPNOTSUPP);
            }
            let t = core::str::from_utf8(b).map_err(|_| EINVAL)?.trim();
            // Numbers stay numbers, as many as the default has (proc_dointvec
            // and friends); text entries keep the text.
            let cur = sysctl_default(def);
            let n = cur.split_whitespace().count();
            let numeric = numeric_default(&cur);
            if numeric {
                let vals: Vec<&str> = t.split_whitespace().collect();
                if vals.is_empty()
                    || vals.len() > n
                    || vals.iter().any(|x| x.parse::<i128>().is_err())
                {
                    return Err(EINVAL);
                }
            }
            if name == "kernel/ns_last_pid" {
                // Linux pid_ns_ctl_handler: CAP_CHECKPOINT_RESTORE or
                // CAP_SYS_ADMIN over the pid namespace; the 0666 mode only
                // lets a non-root holder of those open it. 0 to pid_max.
                use crate::task::cred::{CAP_CHECKPOINT_RESTORE, CAP_SYS_ADMIN, ns_capable};
                let pidns = task::current().process.ns.lock().pid.clone();
                if !ns_capable(&pidns.owner, CAP_CHECKPOINT_RESTORE)
                    && !ns_capable(&pidns.owner, CAP_SYS_ADMIN)
                {
                    return Err(EPERM);
                }
                let v: i64 = t.parse().map_err(|_| EINVAL)?;
                if !(0..=task::PID_MAX.load(core::sync::atomic::Ordering::Relaxed) as i64)
                    .contains(&v)
                {
                    return Err(EINVAL);
                }
                pidns.set_last(v as u32);
                return Ok(());
            }
            GENERIC_VALUES
                .lock()
                .insert(i, t.replace(char::is_whitespace, "\t"));
            Ok(())
        }),
        put_len: match name {
            "kernel/printk_devkmsg" => Some(Box::new(move |off, b| {
                // proc_dostring: a write within the text goes on from there,
                // up to a newline; one past it changes nothing.
                let mut all = GENERIC_VALUES.lock();
                let mut v = all.get(&i).map_or(def, |v| v).as_bytes().to_vec();
                if !b.is_empty() && off <= v.len() as u64 {
                    v.truncate(off as usize);
                    v.extend(b.iter().take_while(|&&c| c != b'\n' && c != 0));
                    v.truncate(9);
                }
                crate::kmsg::set_writes(&v, b.len())?;
                all.insert(i, String::from_utf8_lossy(&v).into_owned());
                Ok(b.len())
            })),
            _ => generic_numbers(i),
        },
    })
}

/// The writer of a GENERIC_SYSCTL entry Linux keeps as plain numbers:
/// Linux's parse and range, and values not written left as they were
/// (kernel/printk). None for text entries and those with handlers of
/// their own.
fn generic_numbers(i: usize) -> Option<PutLen> {
    let (name, mode, def) = GENERIC_SYSCTL[i];
    let own = matches!(
        name,
        "kernel/ns_last_pid"
            | "kernel/cad_pid"
            | "kernel/ftrace_dump_on_oops"
            | "kernel/tainted"
            | "kernel/tracepoint_printk"
            | "kernel/usermodehelper/bset"
            | "kernel/watchdog_cpumask"
    );
    if own || mode & 0o222 == 0 || def == "@empty" || !numeric_default(&sysctl_default(def)) {
        return None;
    }
    Some(Box::new(move |off, b| {
        // proc_dointvec_minmax_sysadmin.
        if matches!(name, "kernel/dmesg_restrict" | "kernel/kptr_restrict")
            && !crate::task::cred::ns_capable(
                &crate::userns::init(),
                crate::task::cred::CAP_SYS_ADMIN,
            )
        {
            return Err(EPERM);
        }
        // Past position 0 a number entry ignores the write
        // (sysctl_writes_strict 1).
        if off != 0 || b.is_empty() {
            return Ok(b.len());
        }
        // A pair is read, checked and stored as one (Linux's
        // rt_constraints_mutex, uclamp_mutex), so two writes can't both
        // pass against the old pair.
        let rt = name == "kernel/sched_rt_period_us" || name == "kernel/sched_rt_runtime_us";
        let uclamp = name == "kernel/sched_util_clamp_min" || name == "kernel/sched_util_clamp_max";
        let paired = rt
            || name == "kernel/sched_rr_timeslice_ms"
            || uclamp
            || name.starts_with("kernel/sched_deadline_period_")
            || name.starts_with("kernel/kexec_load_limit_");
        let _rt = paired.then(|| RT_LOCK.lock());
        let mut cur: Vec<i128> = match GENERIC_VALUES.lock().get(&i) {
            Some(v) if def != "@printk" => v.clone(),
            _ => sysctl_default(def),
        }
        .split_whitespace()
        .map(|x| x.parse().unwrap_or(0))
        .collect();
        // Bounds that are another entry's value (Linux's extra1/extra2):
        // the RT runtime up to the period, the deadline period minimum up
        // to the maximum and the maximum from the minimum.
        let range = match name {
            "kernel/sched_rt_runtime_us" => {
                (-1, rt_value("kernel/sched_rt_period_us", 1_000_000), false)
            }
            "kernel/sched_deadline_period_min_us" => (
                0,
                rt_value("kernel/sched_deadline_period_max_us", 4 << 20),
                true,
            ),
            "kernel/sched_deadline_period_max_us" => (
                rt_value("kernel/sched_deadline_period_min_us", 100),
                u32::MAX as i128,
                true,
            ),
            _ => sysctl_range(name),
        };
        let (vals, used, bad) = sysctl_nums(b, cur.len(), range)?;
        // Linux kexec_limit_handler: once set, a kexec load limit only
        // goes down (-1, the default, is no limit).
        if name.starts_with("kernel/kexec_load_limit_")
            && let Some(&v) = vals.first()
            && cur[0] != -1
            && v >= cur[0]
        {
            return Err(EINVAL);
        }
        if rt && let Some(&v) = vals.first() {
            let (period, runtime) = if name == "kernel/sched_rt_period_us" {
                (v, rt_value("kernel/sched_rt_runtime_us", 950_000))
            } else {
                (rt_value("kernel/sched_rt_period_us", 1_000_000), v)
            };
            rt_validate(period, runtime)?;
            task::rt::set_limits(period as u32, runtime as i32);
        }
        // Linux sysctl_sched_uclamp_handler: the minimum stays at or
        // under the maximum, else EINVAL.
        if uclamp && let Some(&v) = vals.first() {
            let (min, max) = if name == "kernel/sched_util_clamp_min" {
                (v, rt_value("kernel/sched_util_clamp_max", 1024))
            } else {
                (rt_value("kernel/sched_util_clamp_min", 1024), v)
            };
            if min > max {
                return Err(EINVAL);
            }
        }
        for (k, v) in vals.into_iter().enumerate() {
            // proc_dobool: any number but 0 is true.
            cur[k] = if name == "dev/tty/legacy_tiocsti" {
                (v != 0) as i128
            } else {
                v
            };
        }
        if name == "kernel/sched_rr_timeslice_ms" {
            if cur[0] <= 0 {
                cur[0] = i128::from(task::rt::DEFAULT_SLICE);
            }
            task::rt::SLICE_MS.store(cur[0] as u32, core::sync::atomic::Ordering::Relaxed);
        }
        if def == "@printk" {
            for (l, v) in crate::console::LEVELS.iter().zip(&cur) {
                l.store(*v as i32, core::sync::atomic::Ordering::Relaxed);
            }
        }
        let s: Vec<String> = cur.iter().map(|v| format!("{v}")).collect();
        GENERIC_VALUES.lock().insert(i, s.join("\t"));
        if bad { Err(EINVAL) } else { Ok(used) }
    }))
}

/// Held over a write of an entry checked against another value: the RT
/// period and runtime, the util_clamp and deadline period minimum and
/// maximum, the kexec load limits (against their own).
static RT_LOCK: crate::sync::SpinLock<()> = crate::sync::SpinLock::new(());

/// kernel.dmesg_restrict: reading the log takes CAP_SYSLOG (Ubuntu's default).
pub fn dmesg_restrict() -> bool {
    rt_value("kernel/dmesg_restrict", 1) != 0
}

/// A single-number GENERIC_SYSCTL entry's current value.
fn rt_value(name: &str, def: i128) -> i128 {
    let Some(i) = GENERIC_SYSCTL.iter().position(|e| e.0 == name) else {
        return def;
    };
    GENERIC_VALUES
        .lock()
        .get(&i)
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(def)
}

/// Linux sched_rt_handler's checks of a new RT period and runtime (µs):
/// the runtime fits in the period unless unlimited (-1), else EINVAL; and
/// the RT bandwidth, as a fraction of 2^20 (to_ratio), still covers the
/// deadline servers' reservations (sched_dl_global_validate), else EBUSY.
/// Each CPU has two, the fair and sched_ext servers, of 50 ms a second.
fn rt_validate(period: i128, runtime: i128) -> KResult<()> {
    if period <= 0 || (runtime != -1 && runtime > period) {
        return Err(EINVAL);
    }
    const SERVER_BW: i128 = (50_000_000 << 20) / 1_000_000_000;
    if runtime != -1 && (runtime << 20) / period < 2 * SERVER_BW {
        return Err(EBUSY);
    }
    Ok(())
}

/// The files and subdirectories GENERIC_SYSCTL puts in /proc/sys/`dir`.
fn generic_children(dir: &str) -> Vec<(String, Kind)> {
    let mut v: Vec<(String, Kind)> = Vec::new();
    for (path, _, _) in GENERIC_SYSCTL.iter() {
        let Some(rest) = path.strip_prefix(dir).and_then(|r| r.strip_prefix('/')) else {
            continue;
        };
        let (name, kind) = match rest.split_once('/') {
            Some((d, _)) => (d, Kind::Dir),
            None => (rest, Kind::File),
        };
        if !v.iter().any(|(n, _)| n == name) {
            v.push((name.to_string(), kind));
        }
    }
    v
}

/// /proc/sys/`dir`/`name` from GENERIC_SYSCTL.
fn generic_get(dir: &str, name: &str) -> Option<Arc<dyn Node>> {
    let full = format!("{dir}/{name}");
    if let Some(i) = GENERIC_SYSCTL.iter().position(|(p, _, _)| *p == full) {
        return Some(generic_sysctl(i));
    }
    let i = GENERIC_SYSCTL
        .iter()
        .position(|(p, _, _)| p.starts_with(&full) && p[full.len()..].starts_with('/'))?;
    Some(generic_dir(full, 0x0101_0000 + i as u64))
}

fn generic_dir(path: String, ino: u64) -> Arc<dyn Node> {
    let p2 = path.clone();
    Arc::new(Dir {
        order: DirOrder::Name,
        ino,
        mode: 0o555,
        owner: None,
        count_subdirs: false,
        self_access: false,
        sized: false,
        parent: None,
        own: None,
        of: None,
        root: None,
        list: Arc::new(move || generic_children(&path)),
        get: Arc::new(move |n| generic_get(&p2, n).ok_or(ENOENT)),
    })
}

fn sys_dir() -> Arc<dyn Node> {
    Arc::new(Dir {
        order: DirOrder::Name,
        ino: 100,
        mode: 0o555,
        owner: None,

        count_subdirs: false,
        self_access: false,
        sized: false,
        parent: None,
        own: None,
        of: None,
        root: None,
        list: Arc::new(|| {
            alloc::vec![
                ("abi".to_string(), Kind::Dir),
                ("debug".to_string(), Kind::Dir),
                ("dev".to_string(), Kind::Dir),
                ("fs".to_string(), Kind::Dir),
                ("kernel".to_string(), Kind::Dir),
                ("net".to_string(), Kind::Dir),
                ("user".to_string(), Kind::Dir),
                ("vm".to_string(), Kind::Dir)
            ]
        }),
        get: Arc::new(|name| match name {
            "user" => Ok(generic_dir("user".into(), 0x0100_ff00)),
            "abi" => Ok(generic_dir("abi".into(), 0x0100_ff01)),
            "debug" => Ok(generic_dir("debug".into(), 0x0100_ff02)),
            "dev" => Ok(generic_dir("dev".into(), 0x0100_ff03)),
            "net" => Ok(net_sysctl::dir(String::new())),
            "vm" => Ok(Arc::new(Dir {
                order: DirOrder::Name,
                ino: 200,
                mode: 0o555,
                owner: None,
                count_subdirs: false,
                self_access: false,
                sized: false,
                parent: None,
                own: None,
                of: None,
                root: None,
                list: Arc::new(|| {
                    VM_SYSCTL
                        .iter()
                        .map(|(n, _, _)| (n.to_string(), Kind::File))
                        .collect()
                }),
                get: Arc::new(|n| {
                    let i = VM_SYSCTL
                        .iter()
                        .position(|(x, _, _)| *x == n)
                        .ok_or(ENOENT)?;
                    Ok(vm_sysctl(i))
                }),
            }) as Arc<dyn Node>),
            // Link protections (see fs::perm), on as in distributions.
            "fs" => Ok(Arc::new(Dir {
                order: DirOrder::Name,
                ino: 130,
                mode: 0o555,
                owner: None,

                count_subdirs: false,
                self_access: false,
                sized: false,
                parent: None,
                own: None,
                of: None,
                root: None,
                list: Arc::new(|| {
                    let mut v: Vec<(String, Kind)> = FS_SYSCTL
                        .iter()
                        .map(|(n, _)| (n.to_string(), Kind::File))
                        .collect();
                    for n in PIPE_SYSCTL.iter().chain(FS_CTL.iter()) {
                        v.push((n.to_string(), Kind::File));
                    }
                    v.push(("nr_open".to_string(), Kind::File));
                    v.extend(generic_children("fs"));
                    v.push(("mqueue".to_string(), Kind::Dir));
                    v.push(("binfmt_misc".to_string(), Kind::Dir));
                    v
                }),
                get: Arc::new(|n| {
                    // register_sysctl_mount_point: an empty directory for
                    // binfmt_misc to be mounted on.
                    if n == "binfmt_misc" {
                        return Ok(Arc::new(Dir {
                            order: DirOrder::Name,
                            ino: 171,
                            mode: 0o555,
                            owner: None,

                            count_subdirs: false,
                            self_access: false,
                            sized: false,
                            parent: None,
                            own: None,
                            of: None,
                            root: None,
                            list: Arc::new(Vec::new),
                            get: Arc::new(|_| Err(ENOENT)),
                        }) as Arc<dyn Node>);
                    }
                    if n == "mqueue" {
                        use crate::mqueue::SYSCTLS;
                        return Ok(Arc::new(Dir {
                            order: DirOrder::Name,
                            ino: 170,
                            mode: 0o555,
                            owner: None,

                            count_subdirs: false,
                            self_access: false,
                            sized: false,
                            parent: None,
                            own: None,
                            of: None,
                            root: None,
                            list: Arc::new(|| {
                                SYSCTLS
                                    .iter()
                                    .map(|(n, _)| (n.to_string(), Kind::File))
                                    .collect()
                            }),
                            get: Arc::new(|n| {
                                let i = SYSCTLS.iter().position(|(x, _)| *x == n).ok_or(ENOENT)?;
                                // proc_dointvec(_minmax), bound to the
                                // looker's IPC namespace: an open file keeps
                                // it across unshare (Linux's per-namespace
                                // ctl_table data).
                                let fs = crate::mqueue::current_fs();
                                let fs2 = fs.clone();
                                Ok(Arc::new(CtlFile {
                                    ino: 171 + i as u64,
                                    pos: CtlPos::SysNum,
                                    mode: 0o644,
                                    owner: Box::new(|| (0, 0)),
                                    get: Arc::new(move || {
                                        Ok(format!("{}\n", crate::mqueue::sysctl_get(&fs, i))
                                            .into_bytes())
                                    }),
                                    put: Box::new(move |_, b| {
                                        crate::mqueue::sysctl_set(&fs2, i, dointvec(b)?)?;
                                        Ok(b.len())
                                    }),
                                }) as Arc<dyn Node>)
                            }),
                        }) as Arc<dyn Node>);
                    }
                    if let Some(i) = PIPE_SYSCTL.iter().position(|x| *x == n) {
                        return Ok(pipe_sysctl(i));
                    }
                    if let Some(i) = FS_CTL.iter().position(|x| *x == n) {
                        return Ok(fs_ctl(i));
                    }
                    if n == "nr_open" {
                        // Linux: BITS_PER_LONG to INT_MAX rounded down to it.
                        return Ok(perf_ctl(133, |v| u64_ctl(&NR_OPEN, v, 64, 0x7fff_ffc0)));
                    }
                    if let Some(g) = generic_get("fs", n) {
                        return Ok(g);
                    }
                    let i = FS_SYSCTL.iter().position(|(x, _)| *x == n).ok_or(ENOENT)?;
                    // protected_fifos and protected_regular go to 2, the
                    // link ones to 1 (Linux).
                    let max = if i == 0 || i == 2 { 2 } else { 1 };
                    Ok(perf_ctl_dyn(131 + i as u64, move |v| {
                        u64_ctl(&crate::fs::perm::PROTECTED[i], v, 0, max)
                    }))
                }),
            }) as Arc<dyn Node>),
            "kernel" => Ok(Arc::new(Dir {
                order: DirOrder::Name,
                ino: 110,
                mode: 0o555,
                owner: None,

                count_subdirs: false,
                self_access: false,
                sized: false,
                parent: None,
                own: None,
                of: None,
                root: None,
                list: Arc::new(|| {
                    [
                        "osrelease",
                        "ostype",
                        "hostname",
                        "domainname",
                        "ngroups_max",
                        "pid_max",
                        "threads-max",
                        "cap_last_cap",
                        "core_pattern",
                        "core_uses_pid",
                        "acct",
                        "random",
                        "perf_event_paranoid",
                        "perf_event_max_sample_rate",
                        "perf_event_max_stack",
                        "perf_event_mlock_kb",
                        "perf_event_max_contexts_per_stack",
                        "perf_cpu_time_max_percent",
                        "randomize_va_space",
                        "unprivileged_bpf_disabled",
                    ]
                    .iter()
                    .chain(crate::ipc::SYSCTLS.iter())
                    .map(|n| {
                        (
                            n.to_string(),
                            if *n == "random" {
                                Kind::Dir
                            } else {
                                Kind::File
                            },
                        )
                    })
                    .chain(generic_children("kernel"))
                    .collect()
                }),
                get: Arc::new(|n| {
                    Ok(match n {
                        "osrelease" => sys_readonly(111, || b"6.8.0-lynux\n".to_vec()),
                        "ostype" => sys_readonly(112, || b"Linux\n".to_vec()),
                        "hostname" => name_file(
                            false,
                            CtlFile {
                                ino: 113,
                                pos: CtlPos::SysStr,
                                mode: 0o644,
                                owner: Box::new(|| (0, 0)),
                                get: Arc::new(ok(|| {
                                    let mut v = crate::ns::current().uts.names.lock().0.clone();
                                    v.push(b'\n');
                                    v
                                })),
                                // proc_dostring: up to the first newline, at most 64 bytes.
                                put: Box::new(|_, b| {
                                    let end = b.iter().position(|&c| c == b'\n').unwrap_or(b.len());
                                    crate::ns::set_name(&b[..end.min(64)], false)?;
                                    Ok(b.len())
                                }),
                            },
                        ),
                        "domainname" => name_file(
                            true,
                            CtlFile {
                                ino: 117,
                                pos: CtlPos::SysStr,
                                mode: 0o644,
                                owner: Box::new(|| (0, 0)),
                                get: Arc::new(ok(|| {
                                    let mut v = crate::ns::current().uts.names.lock().1.clone();
                                    v.push(b'\n');
                                    v
                                })),
                                // proc_dostring: up to the first newline, at most 64 bytes.
                                put: Box::new(|_, b| {
                                    let end = b.iter().position(|&c| c == b'\n').unwrap_or(b.len());
                                    crate::ns::set_name(&b[..end.min(64)], true)?;
                                    Ok(b.len())
                                }),
                            },
                        ),
                        "ngroups_max" => sys_readonly(114, || b"65536\n".to_vec()),
                        "pid_max" => perf_ctl(115, |v| {
                            use core::sync::atomic::Ordering::Relaxed;
                            // Linux: RESERVED_PIDS + 1 to PID_MAX_LIMIT.
                            if let Some(v) = v {
                                if !(301..=4_194_304).contains(&v) {
                                    return Err(EINVAL);
                                }
                                task::PID_MAX.store(v as u32, Relaxed);
                            }
                            Ok(task::PID_MAX.load(Relaxed) as i64)
                        }),
                        "threads-max" => perf_ctl(132, |v| {
                            use core::sync::atomic::Ordering::Relaxed;
                            // 1 to MAX_THREADS (FUTEX_TID_MASK), as
                            // sysctl_max_threads.
                            if let Some(v) = v {
                                if !(1..=0x3fff_ffff).contains(&v) {
                                    return Err(EINVAL);
                                }
                                task::THREADS_MAX.store(v as u32, Relaxed);
                            }
                            Ok(task::threads_max() as i64)
                        }),
                        "cap_last_cap" => sys_readonly(116, || b"40\n".to_vec()),
                        "acct" => stored_ctl(120, "kernel/acct", "4\t2\t30", 3),
                        "perf_event_paranoid" => perf_ctl(122, |v| {
                            if let Some(v) = v {
                                let v = i32::try_from(v).map_err(|_| EINVAL)?;
                                crate::perf::PARANOID
                                    .store(v, core::sync::atomic::Ordering::Relaxed);
                            }
                            Ok(
                                crate::perf::PARANOID.load(core::sync::atomic::Ordering::Relaxed)
                                    as i64,
                            )
                        }),
                        "perf_event_max_sample_rate" => perf_ctl(123, |v| {
                            u64_ctl(&crate::perf::MAX_SAMPLE_RATE, v, 1, i32::MAX as i64)
                        }),
                        "perf_event_max_stack" => {
                            perf_ctl(124, |v| u64_ctl(&crate::perf::MAX_STACK, v, 0, 1024))
                        }
                        "perf_event_mlock_kb" => perf_ctl(125, |v| {
                            u64_ctl(&crate::perf::MLOCK_KB, v, 0, i32::MAX as i64)
                        }),
                        "perf_event_max_contexts_per_stack" => {
                            stored_ctl(126, "kernel/perf_event_max_contexts_per_stack", "8", 1)
                        }
                        "unprivileged_bpf_disabled" => perf_ctl(129, |v| {
                            if let Some(v) = v {
                                crate::bpf::set_unpriv(v)?;
                            }
                            Ok(crate::bpf::UNPRIV_DISABLED
                                .load(core::sync::atomic::Ordering::Relaxed)
                                as i64)
                        }),
                        "perf_cpu_time_max_percent" => {
                            stored_ctl(127, "kernel/perf_cpu_time_max_percent", "25", 1)
                        }
                        "randomize_va_space" => perf_ctl(128, |v| {
                            use core::sync::atomic::Ordering::Relaxed;
                            let r = &crate::mm::vm::RANDOMIZE_VA_SPACE;
                            // proc_dointvec: any int; nonzero randomizes,
                            // above 1 also brk.
                            if let Some(v) = v {
                                let v = i32::try_from(v).map_err(|_| EINVAL)?;
                                r.store(v as u32, Relaxed);
                            }
                            Ok(r.load(Relaxed) as i32 as i64)
                        }),
                        "core_pattern" => Arc::new(CtlFile {
                            ino: 118,
                            pos: CtlPos::SysStr,
                            mode: 0o644,
                            owner: Box::new(|| (0, 0)),
                            get: Arc::new(ok(|| {
                                format!("{}\n", task::coredump::pattern()).into_bytes()
                            })),
                            put: Box::new(|_, b| task::coredump::set_pattern(b)),
                        }),
                        "core_uses_pid" => Arc::new(CtlFile {
                            ino: 119,
                            pos: CtlPos::SysNum,
                            mode: 0o644,
                            owner: Box::new(|| (0, 0)),
                            get: Arc::new(ok(|| {
                                let on = task::coredump::USES_PID
                                    .load(core::sync::atomic::Ordering::Relaxed);
                                format!("{}\n", on as u8).into_bytes()
                            })),
                            put: Box::new(|_, b| {
                                let s = core::str::from_utf8(b).map_err(|_| EINVAL)?;
                                let v: u32 = s.trim().parse().map_err(|_| EINVAL)?;
                                task::coredump::USES_PID
                                    .store(v != 0, core::sync::atomic::Ordering::Relaxed);
                                Ok(b.len())
                            }),
                        }),
                        n if crate::ipc::sysctl(n).is_some() => {
                            let i = crate::ipc::SYSCTLS.iter().position(|x| *x == n).unwrap();
                            let key = crate::ipc::SYSCTLS[i];
                            Arc::new(CtlFile {
                                ino: 150 + i as u64,
                                pos: CtlPos::SysNum,
                                mode: 0o644,
                                owner: Box::new(|| (0, 0)),
                                get: Arc::new(ok(move || {
                                    crate::ipc::sysctl(key).unwrap_or_default().into_bytes()
                                })),
                                put: Box::new(move |_, b| {
                                    let t = core::str::from_utf8(b).map_err(|_| EINVAL)?;
                                    crate::ipc::set_sysctl(key, t)?;
                                    Ok(b.len())
                                }),
                            })
                        }
                        "random" => {
                            let d: Arc<dyn Node> = Arc::new(Dir {
                                order: DirOrder::Name,
                                ino: 120,
                                mode: 0o555,
                                owner: None,

                                count_subdirs: false,
                                self_access: false,
                                sized: false,
                                parent: None,
                                own: None,
                                of: None,
                                root: None,
                                list: Arc::new(|| {
                                    RANDOM_SYSCTL
                                        .iter()
                                        .map(|n| (n.to_string(), Kind::File))
                                        .collect()
                                }),
                                get: Arc::new(|n| match n {
                                    "uuid" => Ok(sys_readonly(121, || {
                                        let mut b = [0u8; 16];
                                        crate::dev::fill_random(&mut b);
                                        uuid_text(b)
                                    })),
                                    // One id for the whole boot.
                                    "boot_id" => Ok(sys_readonly(134, || uuid_text(boot_id()))),
                                    // Linux 5.18+: the pool is always 256 bits.
                                    "entropy_avail" | "poolsize" => Ok(sys_readonly(
                                        if n == "poolsize" { 135 } else { 136 },
                                        || b"256\n".to_vec(),
                                    )),
                                    "urandom_min_reseed_secs" => Ok(perf_ctl(137, |v| {
                                        u64_ctl(&RESEED_SECS, v, i32::MIN as i64, i32::MAX as i64)
                                    })),
                                    "write_wakeup_threshold" => Ok(perf_ctl(138, |v| {
                                        u64_ctl(
                                            &WAKEUP_THRESHOLD,
                                            v,
                                            i32::MIN as i64,
                                            i32::MAX as i64,
                                        )
                                    })),
                                    _ => Err(ENOENT),
                                }),
                            });
                            d
                        }
                        n => return generic_get("kernel", n).ok_or(ENOENT),
                    })
                }),
            }) as Arc<dyn Node>),
            _ => Err(ENOENT),
        }),
    })
}

/// "." lookups are handled by the path walker, but readdir-based tools may stat it.
pub fn mount_proc() {
    let r = super::path::root();
    if let Ok(dir) = r.lookup("proc") {
        let (fs, dev) = new_instance(ProcOpts::default());
        super::path::mount(
            dir,
            fs,
            super::path::MountInfo {
                root: "/".into(),
                source: "proc".into(),
                target: "/proc".into(),
                fstype: "proc".into(),
                ro: false,
                attrs: 0,
                dev,
            },
        );
    }
}

pub fn simple_stat(ino: u64) -> Stat {
    stat_of(ino, S_IFDIR | 0o555, 0)
}

fn ns_of(pid: u32) -> Option<crate::ns::Namespaces> {
    task::find_process(pid).map(|p| p.ns.lock().clone())
}

/// As ns_of, None for a dead process or thread, which has only a user and a PID
/// namespace.
fn live_ns(sel: Sel) -> Option<crate::ns::Namespaces> {
    ns_of(sel.pid).filter(|n| !n.gone && sel.thread().is_ok())
}

/// /proc/<pid>/ns: one magic link per namespace type.
fn ns_dir(sel: Sel) -> Arc<dyn Node> {
    let pid = sel.pid;
    Arc::new(Dir {
        order: DirOrder::List,
        ino: ino_for(pid, 5, 0),
        mode: 0o511,
        owner: Some(pid),

        count_subdirs: false,
        self_access: false,
        sized: false,
        parent: None,
        own: None,
        of: Some((sel, Held::Empty)),
        root: None,
        list: Arc::new(|| {
            // Linux's ns_entries order.
            [
                "net",
                "uts",
                "ipc",
                "pid",
                "pid_for_children",
                "user",
                "mnt",
                "cgroup",
                "time",
                "time_for_children",
            ]
            .iter()
            .filter(|n| crate::ns::KINDS.contains(n))
            .map(|n| (n.to_string(), Kind::Symlink))
            .collect()
        }),
        get: Arc::new(move |name| {
            let i = crate::ns::KINDS
                .iter()
                .position(|k| *k == name)
                .ok_or(ENOENT)?;
            let kind = crate::ns::KINDS[i];
            Ok(Arc::new(Link {
                of: Some((
                    sel,
                    Owner::look(sel, ino_for(pid, 5, 1 + i as u32), S_IFLNK),
                )),
                ino: ino_for(pid, 5, 1 + i as u32),
                target: Box::new(move || {
                    let p = sel.process().ok_or(EACCES)?;
                    let n = p.ns.lock().clone();
                    let n = Some(n)
                        .filter(|n| {
                            !n.gone && sel.thread().is_ok() || matches!(kind, "user" | "pid")
                        })
                        .ok_or(ENOENT)?;
                    Ok(crate::ns::NsFile::name(kind, &n))
                }),
                magic: Some(Box::new(move || {
                    let n = sel.process().map(|p| p.ns.lock().clone()).filter(|n| {
                        !n.gone && sel.thread().is_ok() || matches!(kind, "user" | "pid")
                    })?;
                    let name = crate::ns::NsFile::name(kind, &n);
                    Some((
                        crate::ns::NsFile::node(kind, n),
                        name,
                        super::path::MntFlags::internal(),
                    ))
                })),
            }) as Arc<dyn Node>)
        }),
    })
}

/// A /proc position that stays put while entries come and go (descriptors
/// closed, processes exiting, mappings removed during a listing): a
/// number's own value, a mapping's start page, else the table index.
fn list_cookie(name: &str, i: usize) -> u64 {
    const BASE: u64 = 1 << 12;
    if let Ok(n) = name.parse::<u64>() {
        return BASE + n;
    }
    if let Some((a, _)) = name.split_once('-')
        && let Ok(start) = u64::from_str_radix(a, 16)
    {
        return BASE + (start >> 12);
    }
    i as u64 + 1
}

/// proc_dointvec's parse of one value: optional sign, decimal digits,
/// surrounding whitespace; out of int range is EINVAL.
fn dointvec(b: &[u8]) -> KResult<i32> {
    let t = core::str::from_utf8(b).map_err(|_| EINVAL)?.trim();
    let (neg, d) = match t.strip_prefix('-') {
        Some(d) => (true, d),
        None => (false, t),
    };
    if d.is_empty() || !d.bytes().all(|c| c.is_ascii_digit()) {
        return Err(EINVAL);
    }
    let n: i64 = d.parse().map_err(|_| EINVAL)?;
    let n = if neg { -n } else { n };
    i32::try_from(n).map_err(|_| EINVAL)
}
