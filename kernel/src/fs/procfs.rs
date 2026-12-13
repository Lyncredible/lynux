//! /proc: process and system information.
use super::*;
use crate::task::{self, Process};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::ToString;

const PROC_DEV: u64 = 3;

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

/// A read-only file whose content is generated when opened.
struct GenFile {
    ino: u64,
    genf: Box<dyn Fn() -> Vec<u8> + Send + Sync>,
}

/// A generated file for one open: content is produced at open and again
/// on each read from offset 0 (seq_file semantics, for pread/lseek readers like top).
struct Snapshot {
    src: Arc<GenFile>,
    data: crate::sync::SpinLock<Vec<u8>>,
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
        stat_of(self.ino, S_IFREG | 0o444, 0)
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        let data = (self.genf)();
        Ok(Arc::new(Snapshot {
            src: self,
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
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

fn genf(ino: u64, f: impl Fn() -> Vec<u8> + Send + Sync + 'static) -> Arc<dyn Node> {
    Arc::new(GenFile {
        ino,
        genf: Box::new(f),
    })
}

/// A writable control file (/proc/<pid>/uid_map, ...): reads generate the
/// content, writes go to `put(offset, bytes)`. Owned by `owner()`.
/// A root-writable integer sysctl: `f(Some(v))` sets, `f(None)` reads.
fn perf_ctl(ino: u64, f: fn(Option<i64>) -> KResult<i64>) -> Arc<dyn Node> {
    Arc::new(CtlFile {
        ino,
        owner: Box::new(|| (0, 0)),
        get: Box::new(move || format!("{}\n", f(None).unwrap_or(0)).into_bytes()),
        put: Box::new(move |_, b| {
            let s = core::str::from_utf8(b).map_err(|_| EINVAL)?;
            let v: i64 = s.trim().parse().map_err(|_| EINVAL)?;
            f(Some(v))?;
            Ok(b.len())
        }),
    })
}

fn u64_ctl(a: &core::sync::atomic::AtomicU64, v: Option<i64>, lo: i64, hi: i64) -> KResult<i64> {
    if let Some(v) = v {
        if v < lo || v > hi {
            return Err(EINVAL);
        }
        a.store(v as u64, core::sync::atomic::Ordering::Relaxed);
    }
    Ok(a.load(core::sync::atomic::Ordering::Relaxed) as i64)
}

struct CtlFile {
    ino: u64,
    owner: Box<dyn Fn() -> (u32, u32) + Send + Sync>,
    get: Box<dyn Fn() -> Vec<u8> + Send + Sync>,
    put: Box<dyn Fn(u64, &[u8]) -> KResult<usize> + Send + Sync>,
}

impl Node for CtlFile {
    fn stat(&self) -> Stat {
        let (uid, gid) = (self.owner)();
        Stat {
            uid,
            gid,
            ..stat_of(self.ino, S_IFREG | 0o644, 0)
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        Ok(copy_out(&(self.get)(), off, buf))
    }
    fn write_at(&self, off: u64, buf: &[u8], _nb: bool) -> KResult<usize> {
        (self.put)(off, buf)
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

/// /proc/<pid>/{uid_map,gid_map,setgroups} for `pid`'s user namespace.
fn userns_file(pid: u32, ino: u64, name: &'static str) -> Arc<dyn Node> {
    let ns_of = move || {
        task::find_process(pid)
            .map(|p| p.ns.lock().user.clone())
            .ok_or(ESRCH)
    };
    Arc::new(CtlFile {
        ino,
        owner: Box::new(move || dump_owner(pid)),
        get: Box::new(move || {
            let Ok(ns) = ns_of() else {
                return Vec::new();
            };
            match name {
                "setgroups" => ns.show_setgroups().as_bytes().to_vec(),
                _ => ns
                    .show_map(name == "gid_map", &crate::userns::current())
                    .into_bytes(),
            }
        }),
        put: Box::new(move |off, buf| match name {
            "setgroups" => ns_of()?.write_setgroups(off, buf),
            _ => ns_of()?.write_map(name == "gid_map", off, buf),
        }),
    })
}

/// Owner of a process's sensitive files: its effective ids, or root while it
/// is not dumpable (Linux task_dump_owner).
fn dump_owner(pid: u32) -> (u32, u32) {
    task::find_process(pid)
        .filter(|p| p.dumpable.load(core::sync::atomic::Ordering::Relaxed))
        .map(|p| {
            let c = *p.cred.lock();
            (c.euid, c.egid)
        })
        .unwrap_or((0, 0))
}

/// /proc/<pid>/mem: the address space as a file; /proc/<pid>/auxv: its
/// auxiliary vector. Both need ptrace read access, checked at open; the
/// address space is the one at open time.
struct MemFile {
    ino: u64,
    pid: u32,
    auxv: bool,
    mm: Option<Arc<crate::mm::vm::Mm>>,
}

impl Node for MemFile {
    fn stat(&self) -> Stat {
        let (uid, gid) = dump_owner(self.pid);
        Stat {
            uid,
            gid,
            ..stat_of(self.ino, S_IFREG | if self.auxv { 0o400 } else { 0o600 }, 0)
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        let p = task::find_process(self.pid).ok_or(ESRCH)?;
        if !task::cred::may_access(&task::current().process, &p) {
            return Err(EACCES);
        }
        Ok(Arc::new(MemFile {
            ino: self.ino,
            pid: self.pid,
            auxv: self.auxv,
            mm: Some(thread_of(self.pid)?.mm()),
        }))
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        if self.auxv {
            let mm = self.mm.as_ref().ok_or(EIO)?;
            let v = mm.inner.lock().auxv.clone();
            let s = (off as usize).min(v.len());
            let n = buf.len().min(v.len() - s);
            buf[..n].copy_from_slice(&v[s..s + n]);
            return Ok(n);
        }
        self.access(off, buf, task::ptrace::Access::ForceRead)
    }
    fn write_at(&self, off: u64, buf: &[u8], _nb: bool) -> KResult<usize> {
        if self.auxv {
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
        let mm = self.mm.as_ref().ok_or(EIO)?;
        if buf.is_empty() {
            return Ok(0);
        }
        task::ptrace::access_mm(mm, off, buf, how).map_err(|_| EIO)
    }
}

/// /proc/<pid>/timens_offsets: the process's time namespace for children.
fn timens_file(pid: u32, ino: u64) -> Arc<dyn Node> {
    let ns_of = move || {
        task::find_process(pid)
            .map(|p| p.ns.lock().time_children.clone())
            .ok_or(ESRCH)
    };
    Arc::new(CtlFile {
        ino,
        owner: Box::new(move || dump_owner(pid)),
        get: Box::new(move || {
            ns_of()
                .map(|n| n.show_offsets().into_bytes())
                .unwrap_or_default()
        }),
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
        owner: Box::new(move || dump_owner(pid)),
        get: Box::new(move || {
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
        }),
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
            if v < p.oom_score_adj_min.load(Relaxed) && !privileged {
                return Err(EACCES);
            }
            p.oom_score_adj.store(v, Relaxed);
            if privileged && !legacy {
                p.oom_score_adj_min.store(v, Relaxed);
            }
            Ok(buf.len())
        }),
    })
}

/// Symlink with computed target; optionally a magic link to an object.
struct Link {
    ino: u64,
    target: Box<dyn Fn() -> KResult<String> + Send + Sync>,
    magic: Option<Box<dyn Fn() -> Option<(Arc<dyn Node>, String)> + Send + Sync>>,
}

impl Node for Link {
    fn stat(&self) -> Stat {
        stat_of(self.ino, S_IFLNK | 0o777, 0)
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn readlink(&self) -> KResult<String> {
        (self.target)()
    }
    fn magic_link(&self) -> Option<(Arc<dyn Node>, String)> {
        self.magic.as_ref().and_then(|m| m())
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// Directory with a fixed set of child constructors.
struct Dir {
    ino: u64,
    parent: Option<Box<dyn Fn() -> Arc<dyn Node> + Send + Sync>>,
    list: Box<dyn Fn() -> Vec<(String, Kind)> + Send + Sync>,
    get: Box<dyn Fn(&str) -> KResult<Arc<dyn Node>> + Send + Sync>,
}

impl Node for Dir {
    fn stat(&self) -> Stat {
        Stat {
            nlink: 2,
            ..stat_of(self.ino, S_IFDIR | 0o555, 0)
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn lookup(&self, name: &str) -> KResult<Arc<dyn Node>> {
        match name {
            "." | "" => Err(ENOENT), // handled by path walk
            ".." => Ok(match &self.parent {
                Some(p) => p(),
                None => root(),
            }),
            _ => (self.get)(name),
        }
    }
    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        let mut l = (self.list)();
        // getdents resumes by name, so entries must be sorted.
        l.sort_by(|a, b| a.0.cmp(&b.0));
        l.dedup_by(|a, b| a.0 == b.0);
        Ok(l.into_iter()
            .enumerate()
            .map(|(i, (name, kind))| DirEntry {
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
        return path::display_path(&f.path);
    }
    let st = f.node.stat();
    match f.node.kind() {
        Kind::Fifo => format!("pipe:[{}]", st.ino),
        Kind::Socket => format!("socket:[{}]", st.ino),
        _ => format!("anon_inode:[{}]", st.ino),
    }
}

fn thread_of(pid: u32) -> KResult<Arc<task::Task>> {
    task::find_process(pid)
        .and_then(|p| p.main_thread())
        .ok_or(ENOENT)
}

fn fd_dir(pid: u32) -> Arc<dyn Node> {
    Arc::new(Dir {
        ino: ino_for(pid, 1, 0),
        parent: Some(Box::new(move || pid_dir(pid))),
        list: Box::new(move || {
            let Ok(t) = thread_of(pid) else {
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
        get: Box::new(move |name| {
            let fd: i32 = name.parse().map_err(|_| ENOENT)?;
            let t = thread_of(pid)?;
            let f = t.files().lock().get(fd).map_err(|_| ENOENT)?;
            let f2 = f.clone();
            Ok(Arc::new(Link {
                ino: ino_for(pid, 2, fd as u32),
                target: Box::new(move || Ok(file_desc(&f))),
                magic: Some(Box::new(move || Some((f2.node.clone(), f2.path.clone())))),
            }) as Arc<dyn Node>)
        }),
    })
}

/// /proc/PID/fdinfo: per descriptor, its position, open flags (with
/// O_CLOEXEC from the descriptor), mount, inode and type-specific lines.
fn fdinfo_dir(pid: u32) -> Arc<dyn Node> {
    Arc::new(Dir {
        ino: ino_for(pid, 1, 1),
        parent: Some(Box::new(move || pid_dir(pid))),
        list: Box::new(move || {
            let Ok(t) = thread_of(pid) else {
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
        get: Box::new(move |name| {
            let fd: usize = name.parse().map_err(|_| ENOENT)?;
            // Exists while the descriptor does (looked up again on read).
            let t = thread_of(pid)?;
            let present = t.files().lock().fds.get(fd).is_some_and(|e| e.is_some());
            if !present {
                return Err(ENOENT);
            }
            Ok(genf(ino_for(pid, 7, fd as u32), move || {
                let Ok(t) = thread_of(pid) else {
                    return Vec::new();
                };
                let entry = t.files().lock().fds.get(fd).cloned().flatten();
                let Some(e) = entry else {
                    return Vec::new();
                };
                fdinfo_text(&e.file, e.cloexec).into_bytes()
            }))
        }),
    })
}

fn fdinfo_text(f: &crate::fd::File, cloexec: bool) -> String {
    let flags = f.flags() | if cloexec { crate::fd::O_CLOEXEC } else { 0 };
    let m = crate::fs::path::file_mount(&f.path, &f.node);
    alloc::format!(
        "pos:\t{}\nflags:\t0{:o}\nmnt_id:\t{}\nino:\t{}\n{}",
        *f.pos.lock(),
        flags,
        m.id,
        f.node.stat().ino,
        f.node.fdinfo()
    )
}

fn cmdline_of(t: &task::Task, env: bool) -> Vec<u8> {
    let mm = t.mm();
    let (s, e, root) = {
        let m = mm.inner.lock();
        if env {
            (m.env_start, m.env_end, m.root)
        } else {
            (m.arg_start, m.arg_end, m.root)
        }
    };
    let mut out = Vec::new();
    let mut a = s;
    while a < e && out.len() < 65536 {
        match crate::mm::paging::translate(root, a) {
            Some(pa) => out.push(unsafe { *crate::phys_to_virt(pa) }),
            None => break,
        }
        a += 1;
    }
    out
}

fn state_char(p: &Process) -> char {
    if p.zombie.lock().is_some() {
        'Z'
    } else if p.stopped.load(core::sync::atomic::Ordering::Relaxed) {
        'T'
    } else {
        match p.main_thread() {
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

/// Memory figures of a process: (vsize bytes, rss pages, mm layout).
fn mem_of(p: &Process) -> (u64, u64, [u64; 7]) {
    match p.main_thread() {
        Some(t) => {
            let mm = t.mm();
            let (vs, rss) = (task::acct::vsize(&mm), task::acct::rss_pages(&mm));
            let i = mm.inner.lock();
            let (code_start, code_end) = i
                .vmas
                .values()
                .find(|v| v.prot & 4 != 0 && v.file.is_some())
                .map(|v| (v.start, v.end))
                .unwrap_or((0, 0));
            (
                vs,
                rss,
                [
                    code_start,
                    code_end,
                    i.brk_start,
                    i.arg_start,
                    i.arg_end,
                    i.env_start,
                    i.env_end,
                ],
            )
        }
        None => (0, 0, [0; 7]),
    }
}

fn pid_stat(p: &Arc<Process>) -> String {
    use task::acct::{clock_t, process_times};
    let t = p.main_thread();
    let comm = t
        .as_ref()
        .map(|t| t.inner.lock().comm.clone())
        .unwrap_or_default();
    let ppid = vnr(p.parent().map(|x| x.pid).unwrap_or(0));
    let tty = crate::tty::ctty_nr(p.sid());
    let tpgid = crate::tty::ctty_pgrp(p.sid());
    let tpgid = if tpgid > 0 {
        vnr(tpgid as u32) as i32
    } else {
        tpgid
    };
    let (u, st) = process_times(p);
    let (cu, cs) = p.child_times.get();
    let ctr = task::acct::process_counters(p);
    let cctr = p.child_ctr.get();
    let nice = p.nice.load(core::sync::atomic::Ordering::Relaxed);
    let (vsize, rss, l) = mem_of(p);
    let (mask, pend) = t
        .as_ref()
        .map(|t| {
            let i = t.inner.lock();
            (i.sigmask, i.pending)
        })
        .unwrap_or((0, 0));
    let (ign, caught) = sig_sets(p);
    let code = p.zombie.lock().unwrap_or(0);
    format!(
        "{} ({}) {} {} {} {} {} {} 4194560 {} {} {} {} {} {} {} {} {} {} {} 0 {} {} {} {} {} {} {} 0 0 {} {} {} {} 0 0 0 17 0 0 0 0 0 0 {} {} {} {} {} {} {} {}\n",
        vnr(p.pid),
        comm,
        state_char(p),
        ppid,
        vnr(p.pgid()),
        vnr(p.sid()),
        tty,
        tpgid,
        ctr[task::acct::MINFLT],
        cctr[task::acct::MINFLT],
        ctr[task::acct::MAJFLT],
        cctr[task::acct::MAJFLT],
        clock_t(u),
        clock_t(st),
        clock_t(cu),
        clock_t(cs),
        20 + nice,
        nice,
        p.threads.lock().len(),
        clock_t(crate::ns::clock_to_ns(7, p.start_ns)),
        vsize,
        rss,
        u64::MAX,
        l[0],
        l[1],
        l[3], // startstack (approx.: argv)
        pend | p.sig.lock().shared_pending,
        mask,
        ign,
        caught,
        0, // start_data
        0, // end_data
        l[2],
        l[3],
        l[4],
        l[5],
        l[6],
        code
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

fn pid_statm(p: &Process) -> String {
    let (vsize, rss, l) = mem_of(p);
    let text = (l[1] - l[0]) / 4096;
    format!(
        "{} {} 0 {} 0 {} 0\n",
        vsize / 4096,
        rss,
        text,
        (vsize / 4096).saturating_sub(text)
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

fn pid_status(p: &Arc<Process>) -> String {
    let t = p.main_thread();
    let csw = t.as_ref().map(|t| t.ctr.get()).unwrap_or_default();
    let comm = t
        .as_ref()
        .map(|t| t.inner.lock().comm.clone())
        .unwrap_or_default();
    let (mask, pend) = t
        .as_ref()
        .map(|t| {
            let i = t.inner.lock();
            (i.sigmask, i.pending)
        })
        .unwrap_or((0, 0));
    let (ign, caught) = sig_sets(p);
    // Not held across the rest: the lock order is task inner, then sig.
    let shd = p.sig.lock().shared_pending;
    let tracer = t
        .as_ref()
        .and_then(|t| t.ptrace.st.lock().tracer.upgrade())
        .map(|x| vnr(x.pid))
        .unwrap_or(0);
    let (vsize, rss, _) = mem_of(p);
    let cr = *p.cred.lock();
    let sc = p
        .threads
        .lock()
        .first()
        .map(|t| t.inner.lock().seccomp.clone())
        .unwrap_or_default();
    // Ids as the reader's user namespace sees them.
    let ns = crate::userns::current();
    let (u, g) = (|v| ns.munge(v, false), |v| ns.munge(v, true));
    let groups = p
        .groups
        .lock()
        .iter()
        .map(|&x| format!("{} ", g(x)))
        .collect::<String>();
    let peak = p
        .maxrss_kb
        .load(core::sync::atomic::Ordering::Relaxed)
        .max(rss * 4);
    format!(
        "Name:\t{}\nUmask:\t0022\nState:\t{}\nTgid:\t{}\nNgid:\t0\nPid:\t{}\nPPid:\t{}\nTracerPid:\t{}\nUid:\t{}\t{}\t{}\t{}\nGid:\t{}\t{}\t{}\t{}\nFDSize:\t64\nGroups:\t{}\nVmPeak:\t{:8} kB\nVmSize:\t{:8} kB\nVmHWM:\t{:8} kB\nVmRSS:\t{:8} kB\nRssAnon:\t{:8} kB\nThreads:\t{}\nSigQ:\t0/63000\nSigPnd:\t{:016x}\nShdPnd:\t{:016x}\nSigBlk:\t{:016x}\nSigIgn:\t{:016x}\nSigCgt:\t{:016x}\nCapInh:\t{:016x}\nCapPrm:\t{:016x}\nCapEff:\t{:016x}\nCapBnd:\t{:016x}\nCapAmb:\t0000000000000000\nNoNewPrivs:\t{}\nSeccomp:\t{}\nSeccomp_filters:\t{}\nCpus_allowed_list:\t{}\nNStgid:\t{}\nNSpid:\t{}\nNSpgid:\t{}\nNSsid:\t{}\nvoluntary_ctxt_switches:\t{}\nnonvoluntary_ctxt_switches:\t{}\n",
        comm,
        state_char(p),
        vnr(p.pid),
        vnr(p.pid),
        vnr(p.parent().map(|x| x.pid).unwrap_or(0)),
        tracer,
        u(cr.uid),
        u(cr.euid),
        u(cr.suid),
        u(cr.fsuid),
        g(cr.gid),
        g(cr.egid),
        g(cr.sgid),
        g(cr.fsgid),
        groups,
        vsize / 1024,
        vsize / 1024,
        peak,
        rss * 4,
        rss * 4,
        p.threads.lock().len(),
        pend,
        shd,
        mask,
        ign,
        caught,
        cr.inh,
        cr.prm,
        cr.eff,
        cr.bset,
        cr.no_new_privs as u8,
        sc.mode,
        sc.count(),
        cpus_allowed(t.as_ref()),
        ns_ids(p, p.pid),
        ns_ids(p, p.pid),
        ns_ids(p, p.pgid()),
        ns_ids(p, p.sid()),
        csw[task::acct::NVCSW],
        csw[task::acct::NIVCSW]
    )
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
    let mut name = match (&v.file, v.name.is_empty()) {
        (Some(_), true) => "/dev/zero".into(),
        _ => v.name.replace('\n', "\\012"),
    };
    if st.is_some_and(|s| s.nlink == 0) && !name.ends_with(" (deleted)") {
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

fn pid_maps(t: &task::Task) -> String {
    let mm = t.mm();
    let m = mm.inner.lock();
    let mut s = String::new();
    for v in m.vmas.values() {
        s += &format_vma_line(v);
    }
    s
}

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
    crate::mm::paging::for_each_present(root, v.start, v.end, &mut |_, e| {
        let fp = *e & crate::mm::paging::ADDR_MASK;
        let rc = crate::mm::frame::refcount(fp).max(1) as u64;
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
        } else if *e & crate::mm::paging::W != 0 {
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

fn vma_flags_str(v: &crate::mm::vm::Vma) -> String {
    let mut f = String::new();
    let mut add = |s: &str| {
        f.push_str(s);
        f.push(' ');
    };
    if v.prot & crate::mm::vm::PROT_READ != 0 {
        add("rd");
    }
    if v.prot & crate::mm::vm::PROT_WRITE != 0 {
        add("wr");
    }
    if v.prot & crate::mm::vm::PROT_EXEC != 0 {
        add("ex");
    }
    if v.shared() {
        add("sh");
    }
    add("mr");
    add("mw");
    add("me");
    if v.shared() {
        add("ms");
    }
    if v.flags & crate::mm::vm::MAP_GROWSDOWN != 0 {
        add("gd");
    }
    if v.sealed {
        add("sl");
    }
    f
}

fn pid_smaps(t: &task::Task) -> String {
    let mm = t.mm();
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
            0,
            0,
            flags,
        );
    }
    s
}

fn pid_smaps_rollup(t: &task::Task) -> String {
    let mm = t.mm();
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

fn pid_numa_maps(t: &task::Task) -> String {
    let mm = t.mm();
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

fn pid_dir(pid: u32) -> Arc<dyn Node> {
    const NAMES: [(&str, Kind); 32] = [
        ("fd", Kind::Dir),
        ("fdinfo", Kind::Dir),
        ("exe", Kind::Symlink),
        ("cwd", Kind::Symlink),
        ("root", Kind::Symlink),
        ("cmdline", Kind::File),
        ("environ", Kind::File),
        ("stat", Kind::File),
        ("status", Kind::File),
        ("comm", Kind::File),
        ("maps", Kind::File),
        ("smaps", Kind::File),
        ("smaps_rollup", Kind::File),
        ("numa_maps", Kind::File),
        ("mounts", Kind::File),
        ("mountinfo", Kind::File),
        ("statm", Kind::File),
        ("schedstat", Kind::File),
        ("task", Kind::Dir),
        ("limits", Kind::File),
        ("ns", Kind::Dir),
        ("uid_map", Kind::File),
        ("gid_map", Kind::File),
        ("setgroups", Kind::File),
        ("net", Kind::Dir),
        ("mem", Kind::File),
        ("auxv", Kind::File),
        ("cgroup", Kind::File),
        ("timens_offsets", Kind::File),
        ("oom_score", Kind::File),
        ("oom_score_adj", Kind::File),
        ("oom_adj", Kind::File),
    ];
    Arc::new(Dir {
        ino: ino_for(pid, 0, 0),
        parent: None,
        list: Box::new(|| NAMES.iter().map(|(n, k)| (n.to_string(), *k)).collect()),
        get: Box::new(move |name| {
            let p = task::find_process(pid).ok_or(ENOENT)?;
            let ino = ino_for(
                pid,
                3,
                NAMES.iter().position(|(n, _)| *n == name).unwrap_or(99) as u32,
            );
            Ok(match name {
                "fd" => fd_dir(pid),
                "fdinfo" => fdinfo_dir(pid),
                "exe" => Arc::new(Link {
                    ino,
                    target: Box::new(move || {
                        let p = task::find_process(pid).ok_or(ENOENT)?;
                        Ok(p.exe.lock().clone())
                    }),
                    magic: None,
                }),
                "cwd" | "root" => {
                    let is_cwd = name == "cwd";
                    Arc::new(Link {
                        ino,
                        target: Box::new(move || {
                            let t = thread_of(pid)?;
                            Ok(if is_cwd {
                                t.fs().lock().cwd.path.clone()
                            } else {
                                "/".into()
                            })
                        }),
                        magic: None,
                    })
                }
                "cmdline" | "environ" => {
                    let env = name == "environ";
                    genf(ino, move || {
                        thread_of(pid)
                            .map(|t| cmdline_of(&t, env))
                            .unwrap_or_default()
                    })
                }
                "stat" => genf(ino, move || {
                    task::find_process(pid)
                        .map(|p| pid_stat(&p).into_bytes())
                        .unwrap_or_default()
                }),
                "schedstat" => genf(ino, move || {
                    thread_of(pid)
                        .map(|t| {
                            let s = &t.sched_stat;
                            let r = |a: &core::sync::atomic::AtomicU64| {
                                a.load(core::sync::atomic::Ordering::Relaxed)
                            };
                            format!("{} {} {}\n", t.runtime_ns(), r(&s.run_delay), r(&s.pcount))
                                .into_bytes()
                        })
                        .unwrap_or_default()
                }),
                "status" => genf(ino, move || {
                    task::find_process(pid)
                        .map(|p| pid_status(&p).into_bytes())
                        .unwrap_or_default()
                }),
                "comm" => genf(ino, move || {
                    thread_of(pid)
                        .map(|t| format!("{}\n", t.inner.lock().comm).into_bytes())
                        .unwrap_or_default()
                }),
                "maps" => genf(ino, move || {
                    thread_of(pid)
                        .map(|t| pid_maps(&t).into_bytes())
                        .unwrap_or_default()
                }),
                "smaps" => genf(ino, move || {
                    thread_of(pid)
                        .map(|t| pid_smaps(&t).into_bytes())
                        .unwrap_or_default()
                }),
                "smaps_rollup" => genf(ino, move || {
                    thread_of(pid)
                        .map(|t| pid_smaps_rollup(&t).into_bytes())
                        .unwrap_or_default()
                }),
                "numa_maps" => genf(ino, move || {
                    thread_of(pid)
                        .map(|t| pid_numa_maps(&t).into_bytes())
                        .unwrap_or_default()
                }),
                "mounts" => genf(ino, move || mounts(pid).into_bytes()),
                "mountinfo" => genf(ino, move || mountinfo(pid).into_bytes()),
                "ns" => ns_dir(pid),
                "net" => net_dir(pid),
                "mem" => Arc::new(MemFile {
                    ino,
                    pid,
                    auxv: false,
                    mm: None,
                }),
                "cgroup" => genf(ino, move || {
                    task::find_process(pid)
                        .map(|p| crate::cgroup::proc_cgroup(&p).into_bytes())
                        .unwrap_or_default()
                }),
                "auxv" => Arc::new(MemFile {
                    ino,
                    pid,
                    auxv: true,
                    mm: None,
                }),
                "uid_map" => userns_file(pid, ino, "uid_map"),
                "gid_map" => userns_file(pid, ino, "gid_map"),
                "setgroups" => userns_file(pid, ino, "setgroups"),
                "timens_offsets" => timens_file(pid, ino),
                "oom_score_adj" | "oom_adj" => oom_adj_file(pid, ino, name == "oom_adj"),
                "oom_score" => genf(ino, move || {
                    task::find_process(pid)
                        .map(|p| format!("{}\n", crate::oom::score(&p)).into_bytes())
                        .unwrap_or_default()
                }),
                "statm" => genf(ino, move || {
                    task::find_process(pid)
                        .map(|p| pid_statm(&p).into_bytes())
                        .unwrap_or_default()
                }),
                "limits" => genf(ino, || {
                    b"Limit                     Soft Limit           Hard Limit           Units\nMax open files            1024                 4096                 files\n".to_vec()
                }),
                "task" => {
                    let _ = &p;
                    Arc::new(Dir {
                        ino: ino_for(pid, 4, 0),
                        parent: Some(Box::new(move || pid_dir(pid))),
                        list: Box::new(move || {
                            task::find_process(pid)
                                .map(|p| {
                                    p.threads
                                        .lock()
                                        .iter()
                                        .map(|t| (vnr(t.tid).to_string(), Kind::Dir))
                                        .collect()
                                })
                                .unwrap_or_default()
                        }),
                        get: Box::new(move |n| {
                            let tid: u32 = n.parse().map_err(|_| ENOENT)?;
                            crate::pidns::find_task(tid)
                                .filter(|t| t.pid() == pid)
                                .ok_or(ENOENT)?;
                            Ok(pid_dir(pid))
                        }),
                    })
                }
                _ => return Err(ENOENT),
            })
        }),
    })
}

/// The mounts of `pid`'s mount namespace that `pid` can reach from its
/// root, relative to it (its root entry first).
fn ns_mounts(pid: u32) -> Vec<super::path::MountInfo> {
    let p = task::find_process(pid).unwrap_or_else(|| task::current().process.clone());
    let ns = p.ns.lock().mnt.clone();
    let rp = p
        .threads
        .lock()
        .first()
        .map(|t| t.fs().lock().root_path.clone())
        .unwrap_or_else(|| "/".into());
    super::path::visible_mounts(&ns, &rp)
}

fn mounts(pid: u32) -> String {
    let mut s = String::new();
    for m in ns_mounts(pid) {
        if m.target == "/" && m.fstype == "rootfs" {
            s += "rootfs / rootfs rw 0 0\n";
            continue;
        }
        s += &format!(
            "{} {} {} {}{},relatime 0 0\n",
            m.source,
            m.target,
            m.fstype,
            if m.ro || path::sb_ro(m.dev) {
                "ro"
            } else {
                "rw"
            },
            if m.nosuid { ",nosuid" } else { "" }
        );
    }
    s
}

fn mountinfo(pid: u32) -> String {
    let p = task::find_process(pid).unwrap_or_else(|| task::current().process.clone());
    let ns = p.ns.lock().mnt.clone();
    let rp = p
        .threads
        .lock()
        .first()
        .map(|t| t.fs().lock().root_path.clone())
        .unwrap_or_else(|| "/".into());
    let mut s = String::new();
    for m in super::path::mount_entries_in(&ns) {
        let Some(target) = super::path::beneath(&m.info.target, &rp) else {
            continue;
        };
        // Mount options: the mount's or its superblock's read-only flag;
        // superblock options: the superblock's.
        let sb = path::sb_ro(m.info.dev);
        let o = if m.info.ro || sb { "ro" } else { "rw" };
        let so = if sb { "ro" } else { "rw" };
        s += &format!(
            "{} {} {}:{} / {} {}{},relatime - {} {} {}\n",
            m.id,
            m.parent_id,
            m.info.dev >> 8,
            m.info.dev & 0xff,
            target,
            o,
            if m.info.nosuid { ",nosuid" } else { "" },
            m.info.fstype,
            m.info.source,
            so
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
    let (f, t) = (free * 4, total * 4);
    format!(
        "MemTotal:       {:8} kB\nMemFree:        {:8} kB\nMemAvailable:   {:8} kB\nBuffers:               0 kB\nCached:                0 kB\nSwapCached:            0 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n",
        t, f, f
    )
}

/// /proc/vmstat: free pages from the frame allocator; the other counters
/// (paging, swap, reclaim) are not kept and read 0.
fn vmstat() -> String {
    let (free, _) = crate::mm::frame::stats();
    let mut out = format!("nr_free_pages {}\n", free);
    for k in [
        "nr_zone_inactive_anon",
        "nr_zone_active_anon",
        "nr_zone_inactive_file",
        "nr_zone_active_file",
        "nr_zone_unevictable",
        "nr_zone_write_pending",
        "nr_mlock",
        "nr_inactive_anon",
        "nr_active_anon",
        "nr_inactive_file",
        "nr_active_file",
        "nr_unevictable",
        "nr_slab_reclaimable",
        "nr_slab_unreclaimable",
        "nr_anon_pages",
        "nr_mapped",
        "nr_file_pages",
        "nr_dirty",
        "nr_writeback",
        "nr_shmem",
        "nr_kernel_stack",
        "nr_page_table_pages",
        "pgpgin",
        "pgpgout",
        "pswpin",
        "pswpout",
        "pgalloc_normal",
        "pgfree",
        "pgactivate",
        "pgdeactivate",
        "pgfault",
        "pgmajfault",
        "pgsteal_kswapd",
        "pgsteal_direct",
        "pgscan_kswapd",
        "pgscan_direct",
        "pginodesteal",
        "slabs_scanned",
        "kswapd_inodesteal",
        "pageoutrun",
        "allocstall_normal",
    ] {
        out.push_str(k);
        out.push_str(" 0\n");
    }
    out += &format!(
        "oom_kill {}\n",
        crate::oom::KILLS.load(core::sync::atomic::Ordering::Relaxed)
    );
    out
}

/// /proc/cpuinfo flags from CPUID: (leaf, subleaf, register (0-3 =
/// eax..edx), bit, name). Vector extensions need their XSAVE state enabled.
const CPU_FLAGS: &[(u32, u32, u8, u8, &str)] = &[
    (1, 0, 3, 0, "fpu"),
    (1, 0, 3, 1, "vme"),
    (1, 0, 3, 2, "de"),
    (1, 0, 3, 3, "pse"),
    (1, 0, 3, 4, "tsc"),
    (1, 0, 3, 5, "msr"),
    (1, 0, 3, 6, "pae"),
    (1, 0, 3, 7, "mce"),
    (1, 0, 3, 8, "cx8"),
    (1, 0, 3, 9, "apic"),
    (1, 0, 3, 11, "sep"),
    (1, 0, 3, 12, "mtrr"),
    (1, 0, 3, 13, "pge"),
    (1, 0, 3, 14, "mca"),
    (1, 0, 3, 15, "cmov"),
    (1, 0, 3, 16, "pat"),
    (1, 0, 3, 17, "pse36"),
    (1, 0, 3, 19, "clflush"),
    (1, 0, 3, 23, "mmx"),
    (1, 0, 3, 24, "fxsr"),
    (1, 0, 3, 25, "sse"),
    (1, 0, 3, 26, "sse2"),
    (0x8000_0001, 0, 3, 11, "syscall"),
    (0x8000_0001, 0, 3, 20, "nx"),
    (0x8000_0001, 0, 3, 26, "pdpe1gb"),
    (0x8000_0001, 0, 3, 27, "rdtscp"),
    (0x8000_0001, 0, 3, 29, "lm"),
    (1, 0, 2, 0, "pni"),
    (1, 0, 2, 1, "pclmulqdq"),
    (1, 0, 2, 9, "ssse3"),
    (1, 0, 2, 12, "fma"),
    (1, 0, 2, 13, "cx16"),
    (1, 0, 2, 19, "sse4_1"),
    (1, 0, 2, 20, "sse4_2"),
    (1, 0, 2, 22, "movbe"),
    (1, 0, 2, 23, "popcnt"),
    (1, 0, 2, 25, "aes"),
    (1, 0, 2, 26, "xsave"),
    (1, 0, 2, 28, "avx"),
    (1, 0, 2, 29, "f16c"),
    (1, 0, 2, 30, "rdrand"),
    (1, 0, 2, 31, "hypervisor"),
    (0x8000_0001, 0, 2, 0, "lahf_lm"),
    (0x8000_0001, 0, 2, 5, "abm"),
    (7, 0, 1, 3, "bmi1"),
    (7, 0, 1, 5, "avx2"),
    (7, 0, 1, 8, "bmi2"),
    (7, 0, 1, 9, "erms"),
    (7, 0, 1, 16, "avx512f"),
    (7, 0, 1, 17, "avx512dq"),
    (7, 0, 1, 18, "rdseed"),
    (7, 0, 1, 19, "adx"),
    (7, 0, 1, 28, "avx512cd"),
    (7, 0, 1, 29, "sha_ni"),
    (7, 0, 1, 30, "avx512bw"),
    (7, 0, 1, 31, "avx512vl"),
    (0xd, 1, 0, 0, "xsaveopt"),
    (0xd, 1, 0, 1, "xsavec"),
];

fn cpu_flags() -> String {
    let xcr0 = crate::task::switch::xcr0();
    let max = crate::arch::cpuid(0, 0).0;
    let ext = crate::arch::cpuid(0x8000_0000, 0).0;
    let mut out = String::new();
    for &(leaf, sub, reg, bit, name) in CPU_FLAGS {
        if (leaf < 0x8000_0000 && leaf > max) || (leaf >= 0x8000_0000 && leaf > ext) {
            continue;
        }
        let r = crate::arch::cpuid(leaf, sub);
        let v = [r.0, r.1, r.2, r.3][reg as usize];
        let needs = if name.starts_with("avx512") {
            0xe0
        } else if matches!(name, "avx" | "avx2" | "fma" | "f16c") {
            4
        } else if name.starts_with("xsave") {
            1
        } else {
            0
        };
        if v & (1 << bit) != 0 && xcr0 & needs == needs {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(name);
        }
    }
    out
}

fn cpuinfo() -> String {
    let mhz = crate::arch::time::tsc_hz() / 1_000_000;
    let n = crate::smp::ncpus();
    let flags = cpu_flags();
    let mut out = String::new();
    for c in 0..n {
        let apic = crate::smp::cpu(c)
            .apic_id
            .load(core::sync::atomic::Ordering::Relaxed);
        out += &format!(
            "processor\t: {c}\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 0\nmodel name\t: Lynux virtual CPU\ncpu MHz\t\t: {mhz}.000\ncache size\t: 4096 KB\nphysical id\t: 0\nsiblings\t: {n}\ncore id\t\t: {c}\ncpu cores\t: {n}\napicid\t\t: {apic}\nflags\t\t: {flags}\nbogomips\t: {}\n\n",
            mhz * 2
        );
    }
    out
}

/// A /proc/<pid>/net file. Opening it pins the process's network namespace
/// for that open file (Linux seq_open_net); rereads refresh from it.
struct NetFile {
    ino: u64,
    pid: u32,
    name: &'static str,
}

impl NetFile {
    fn pinned(&self) -> KResult<Arc<GenFile>> {
        let p = task::find_process(self.pid).ok_or(ENOENT)?;
        let ns = p.ns.lock().net.clone();
        let name = self.name;
        Ok(Arc::new(GenFile {
            ino: self.ino,
            genf: Box::new(move || {
                crate::net::procnet::file(&ns, name)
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
fn net_dir(pid: u32) -> Arc<dyn Node> {
    use crate::net::procnet::FILES;
    Arc::new(Dir {
        ino: ino_for(pid, 6, 0),
        parent: Some(Box::new(move || pid_dir(pid))),
        list: Box::new(|| FILES.iter().map(|n| (n.to_string(), Kind::File)).collect()),
        get: Box::new(move |name| {
            let i = FILES.iter().position(|n| *n == name).ok_or(ENOENT)?;
            task::find_process(pid).ok_or(ENOENT)?;
            Ok(Arc::new(NetFile {
                ino: ino_for(pid, 6, 1 + i as u32),
                pid,
                name: FILES[i],
            }))
        }),
    })
}

pub fn root() -> Arc<dyn Node> {
    const STATIC: [&str; 18] = [
        "self",
        "thread-self",
        "version",
        "cpuinfo",
        "meminfo",
        "uptime",
        "mounts",
        "cgroups",
        "filesystems",
        "loadavg",
        "stat",
        "sys",
        "cmdline",
        "net",
        "vmstat",
        "sysvipc",
        "swaps",
        "modules",
    ];
    Arc::new(Dir {
        ino: 1,
        parent: None,
        list: Box::new(|| {
            let mut v: Vec<(String, Kind)> = STATIC
                .iter()
                .map(|n| {
                    let k = match *n {
                        "sys" | "sysvipc" => Kind::Dir,
                        "self" | "thread-self" | "net" => Kind::Symlink,
                        _ => Kind::File,
                    };
                    (n.to_string(), k)
                })
                .collect();
            // Processes as numbered in the reader's PID namespace (Linux
            // uses the mounter's; they agree for `unshare -pf --mount-proc`).
            v.extend(
                crate::pidns::visible_processes()
                    .iter()
                    .filter(|p| p.pid > 0)
                    .map(|p| (vnr(p.pid).to_string(), Kind::Dir)),
            );
            v
        }),
        get: Box::new(|name| {
            if let Ok(nr) = name.parse::<u32>() {
                let p = crate::pidns::find_process(nr)
                    .filter(|p| p.pid > 0)
                    .ok_or(ENOENT)?;
                return Ok(pid_dir(p.pid));
            }
            let ino = 2 + STATIC.iter().position(|n| *n == name).unwrap_or(50) as u64;
            Ok(match name {
                "self" => Arc::new(Link {
                    ino,
                    target: Box::new(|| Ok(vnr(task::current().pid()).to_string())),
                    magic: None,
                }),
                "thread-self" => Arc::new(Link {
                    ino,
                    target: Box::new(|| {
                        let t = task::current();
                        Ok(format!("{}/task/{}", vnr(t.pid()), vnr(t.tid)))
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
                    ino,
                    parent: None,
                    list: Box::new(|| {
                        ["msg", "sem", "shm"]
                            .iter()
                            .map(|n| (n.to_string(), Kind::File))
                            .collect()
                    }),
                    get: Box::new(|n| {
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
                "mounts" => genf(ino, || mounts(task::current().pid()).into_bytes()),
                "cgroups" => genf(ino, || crate::cgroup::proc_cgroups().into_bytes()),
                "filesystems" => genf(ino, || {
                    // The same order as sysfs(2) indexes.
                    let mut out = String::new();
                    for t in crate::syscall::misc::FS_TYPES {
                        let dev = if t.starts_with("ext") { "" } else { "nodev" };
                        out.push_str(&alloc::format!("{dev}\t{t}\n"));
                    }
                    out.into_bytes()
                }),
                "loadavg" => genf(ino, || loadavg().into_bytes()),
                "stat" => genf(ino, || proc_stat().into_bytes()),
                "cmdline" => genf(ino, || b"lynux\n".to_vec()),
                "swaps" => genf(ino, || {
                    b"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n".to_vec()
                }),
                "modules" => genf(ino, Vec::new),
                "sys" => sys_dir(),
                "net" => Arc::new(Link {
                    ino,
                    target: Box::new(|| Ok("self/net".into())),
                    magic: None,
                }),
                _ => return Err(ENOENT),
            })
        }),
    })
}

const FS_SYSCTL: [(&str, &str); 4] = [
    ("protected_fifos", "0\n"),
    ("protected_hardlinks", "1\n"),
    ("protected_regular", "0\n"),
    ("protected_symlinks", "1\n"),
];

fn sys_dir() -> Arc<dyn Node> {
    Arc::new(Dir {
        ino: 100,
        parent: None,
        list: Box::new(|| {
            alloc::vec![
                ("fs".to_string(), Kind::Dir),
                ("kernel".to_string(), Kind::Dir)
            ]
        }),
        get: Box::new(|name| match name {
            // Link protections (see fs::perm), on as in distributions.
            "fs" => Ok(Arc::new(Dir {
                ino: 130,
                parent: None,
                list: Box::new(|| {
                    let mut v: Vec<(String, Kind)> = FS_SYSCTL
                        .iter()
                        .map(|(n, _)| (n.to_string(), Kind::File))
                        .collect();
                    v.push(("mqueue".to_string(), Kind::Dir));
                    v
                }),
                get: Box::new(|n| {
                    if n == "mqueue" {
                        use crate::mqueue::SYSCTLS;
                        return Ok(Arc::new(Dir {
                            ino: 170,
                            parent: None,
                            list: Box::new(|| {
                                SYSCTLS
                                    .iter()
                                    .map(|(n, _)| (n.to_string(), Kind::File))
                                    .collect()
                            }),
                            get: Box::new(|n| {
                                let i = SYSCTLS.iter().position(|(x, _)| *x == n).ok_or(ENOENT)?;
                                Ok(genf(171 + i as u64, move || {
                                    format!("{}\n", SYSCTLS[i].1).into_bytes()
                                }))
                            }),
                        }) as Arc<dyn Node>);
                    }
                    let i = FS_SYSCTL.iter().position(|(x, _)| *x == n).ok_or(ENOENT)?;
                    Ok(genf(131 + i as u64, move || {
                        FS_SYSCTL[i].1.as_bytes().to_vec()
                    }))
                }),
            }) as Arc<dyn Node>),
            "kernel" => Ok(Arc::new(Dir {
                ino: 110,
                parent: None,
                list: Box::new(|| {
                    [
                        "osrelease",
                        "ostype",
                        "hostname",
                        "domainname",
                        "ngroups_max",
                        "pid_max",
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
                    .collect()
                }),
                get: Box::new(|n| {
                    Ok(match n {
                        "osrelease" => genf(111, || b"6.8.0-lynux\n".to_vec()),
                        "ostype" => genf(112, || b"Linux\n".to_vec()),
                        "hostname" => genf(113, || {
                            let mut v = crate::ns::current().uts.names.lock().0.clone();
                            v.push(b'\n');
                            v
                        }),
                        "domainname" => genf(117, || {
                            let mut v = crate::ns::current().uts.names.lock().1.clone();
                            v.push(b'\n');
                            v
                        }),
                        "ngroups_max" => genf(114, || b"65536\n".to_vec()),
                        "pid_max" => genf(115, || b"4194304\n".to_vec()),
                        "cap_last_cap" => genf(116, || b"40\n".to_vec()),
                        "acct" => genf(120, || b"4\t2\t30\n".to_vec()),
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
                        "perf_event_max_contexts_per_stack" => genf(126, || b"8\n".to_vec()),
                        "perf_cpu_time_max_percent" => genf(127, || b"25\n".to_vec()),
                        "core_pattern" => Arc::new(CtlFile {
                            ino: 118,
                            owner: Box::new(|| (0, 0)),
                            get: Box::new(|| {
                                format!("{}\n", task::coredump::pattern()).into_bytes()
                            }),
                            put: Box::new(|_, b| task::coredump::set_pattern(b)),
                        }),
                        "core_uses_pid" => Arc::new(CtlFile {
                            ino: 119,
                            owner: Box::new(|| (0, 0)),
                            get: Box::new(|| {
                                let on = task::coredump::USES_PID
                                    .load(core::sync::atomic::Ordering::Relaxed);
                                format!("{}\n", on as u8).into_bytes()
                            }),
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
                            genf(150 + i as u64, move || {
                                crate::ipc::sysctl(crate::ipc::SYSCTLS[i])
                                    .unwrap_or_default()
                                    .into_bytes()
                            })
                        }
                        "random" => {
                            let d: Arc<dyn Node> = Arc::new(Dir {
                                ino: 120,
                                parent: None,
                                list: Box::new(|| {
                                    alloc::vec![
                                        ("uuid".to_string(), Kind::File),
                                        ("boot_id".to_string(), Kind::File)
                                    ]
                                }),
                                get: Box::new(|n| match n {
                                    "uuid" | "boot_id" => Ok(genf(121, || {
                                        let mut b = [0u8; 16];
                                        crate::dev::fill_random(&mut b);
                                        b[6] = (b[6] & 0x0f) | 0x40;
                                        b[8] = (b[8] & 0x3f) | 0x80;
                                        let h: String =
                                            b.iter().map(|x| format!("{:02x}", x)).collect();
                                        format!(
                                            "{}-{}-{}-{}-{}\n",
                                            &h[0..8],
                                            &h[8..12],
                                            &h[12..16],
                                            &h[16..20],
                                            &h[20..32]
                                        )
                                        .into_bytes()
                                    })),
                                    _ => Err(ENOENT),
                                }),
                            });
                            d
                        }
                        _ => return Err(ENOENT),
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
        super::path::mount(
            dir,
            root(),
            super::path::MountInfo {
                source: "proc".into(),
                target: "/proc".into(),
                fstype: "proc".into(),
                ro: false,
                nosuid: false,
                dev: 0,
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

/// /proc/<pid>/ns: one magic link per namespace type.
fn ns_dir(pid: u32) -> Arc<dyn Node> {
    Arc::new(Dir {
        ino: ino_for(pid, 5, 0),
        parent: None,
        list: Box::new(|| {
            crate::ns::KINDS
                .iter()
                .map(|n| (n.to_string(), Kind::Symlink))
                .collect()
        }),
        get: Box::new(move |name| {
            let i = crate::ns::KINDS
                .iter()
                .position(|k| *k == name)
                .ok_or(ENOENT)?;
            let kind = crate::ns::KINDS[i];
            Ok(Arc::new(Link {
                ino: ino_for(pid, 5, 1 + i as u32),
                target: Box::new(move || {
                    let n = ns_of(pid).ok_or(ENOENT)?;
                    Ok(crate::ns::NsFile::name(kind, &n))
                }),
                magic: Some(Box::new(move || {
                    let n = ns_of(pid)?;
                    let name = crate::ns::NsFile::name(kind, &n);
                    Some((crate::ns::NsFile::node(kind, n), name))
                })),
            }) as Arc<dyn Node>)
        }),
    })
}
