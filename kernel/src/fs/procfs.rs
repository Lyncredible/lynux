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

/// Snapshot of a generated file for one open.
struct Snapshot {
    ino: u64,
    data: Vec<u8>,
}

impl Node for GenFile {
    fn stat(&self) -> Stat {
        stat_of(self.ino, S_IFREG | 0o444, 0)
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(Arc::new(Snapshot {
            ino: self.ino,
            data: (self.genf)(),
        }))
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        let d = (self.genf)();
        Snapshot { ino: 0, data: d }.read_at(off, buf, false)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

impl Node for Snapshot {
    fn stat(&self) -> Stat {
        stat_of(self.ino, S_IFREG | 0o444, 0)
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        if off as usize >= self.data.len() {
            return Ok(0);
        }
        let n = buf.len().min(self.data.len() - off as usize);
        buf[..n].copy_from_slice(&self.data[off as usize..off as usize + n]);
        Ok(n)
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
        return f.path.clone();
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
        match p.main_thread().map(|t| t.state()) {
            Some(task::State::Running) | Some(task::State::Runnable) => 'R',
            _ => 'S',
        }
    }
}

fn pid_stat(p: &Arc<Process>) -> String {
    let t = p.main_thread();
    let comm = t
        .as_ref()
        .map(|t| t.inner.lock().comm.clone())
        .unwrap_or_default();
    let ppid = p.parent().map(|x| x.pid).unwrap_or(0);
    let tty = if crate::tty::console_session() == p.sid() {
        0x501
    } else {
        0
    };
    format!(
        "{} ({}) {} {} {} {} {} -1 4194560 0 0 0 0 0 0 0 0 20 0 {} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
        p.pid,
        comm,
        state_char(p),
        ppid,
        p.pgid(),
        p.sid(),
        tty,
        p.threads.lock().len()
    )
}

fn pid_status(p: &Arc<Process>) -> String {
    let t = p.main_thread();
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
    let s = p.sig.lock();
    let (mut ign, mut caught) = (0u64, 0u64);
    for i in 1..65 {
        match s.actions[i].handler {
            0 => {}
            1 => ign |= 1 << (i - 1),
            _ => caught |= 1 << (i - 1),
        }
    }
    format!(
        "Name:\t{}\nUmask:\t0022\nState:\t{}\nTgid:\t{}\nNgid:\t0\nPid:\t{}\nPPid:\t{}\nTracerPid:\t0\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nFDSize:\t64\nGroups:\t\nThreads:\t{}\nSigQ:\t0/63000\nSigPnd:\t{:016x}\nShdPnd:\t{:016x}\nSigBlk:\t{:016x}\nSigIgn:\t{:016x}\nSigCgt:\t{:016x}\nCapInh:\t0000000000000000\nCapPrm:\t000001ffffffffff\nCapEff:\t000001ffffffffff\nCpus_allowed_list:\t0\n",
        comm,
        state_char(p),
        p.pid,
        p.pid,
        p.parent().map(|x| x.pid).unwrap_or(0),
        p.threads.lock().len(),
        pend,
        s.shared_pending,
        mask,
        ign,
        caught
    )
}

fn pid_maps(t: &task::Task) -> String {
    let mm = t.mm();
    let m = mm.inner.lock();
    let mut s = String::new();
    for v in m.vmas.values() {
        let p = |b: u32, c: char| if v.prot & b != 0 { c } else { '-' };
        let st = v.file.as_ref().map(|f| f.stat());
        s += &format!(
            "{:012x}-{:012x} {}{}{}{} {:08x} 00:{:02x} {} {}\n",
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
            v.offset,
            st.map(|s| s.dev).unwrap_or(0),
            st.map(|s| s.ino).unwrap_or(0),
            v.name
        );
    }
    s
}

fn pid_dir(pid: u32) -> Arc<dyn Node> {
    const NAMES: [(&str, Kind); 15] = [
        ("fd", Kind::Dir),
        ("exe", Kind::Symlink),
        ("cwd", Kind::Symlink),
        ("root", Kind::Symlink),
        ("cmdline", Kind::File),
        ("environ", Kind::File),
        ("stat", Kind::File),
        ("status", Kind::File),
        ("comm", Kind::File),
        ("maps", Kind::File),
        ("mounts", Kind::File),
        ("mountinfo", Kind::File),
        ("statm", Kind::File),
        ("task", Kind::Dir),
        ("limits", Kind::File),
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
                "mounts" => genf(ino, || mounts().into_bytes()),
                "mountinfo" => genf(ino, || mountinfo().into_bytes()),
                "statm" => genf(ino, || b"1000 500 100 100 0 500 0\n".to_vec()),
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
                                        .map(|t| (t.tid.to_string(), Kind::Dir))
                                        .collect()
                                })
                                .unwrap_or_default()
                        }),
                        get: Box::new(move |n| {
                            let tid: u32 = n.parse().map_err(|_| ENOENT)?;
                            task::find_task(tid)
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

fn root_entry() -> super::path::MountInfo {
    super::path::root_info().unwrap_or(super::path::MountInfo {
        source: "rootfs".into(),
        target: "/".into(),
        fstype: "rootfs".into(),
        ro: false,
        dev: 0,
    })
}

fn mounts() -> String {
    let mut s = String::new();
    for m in core::iter::once(root_entry()).chain(super::path::mounts()) {
        if m.target == "/" && m.fstype == "rootfs" {
            s += "rootfs / rootfs rw 0 0\n";
            continue;
        }
        s += &format!(
            "{} {} {} {},relatime 0 0\n",
            m.source,
            m.target,
            m.fstype,
            if m.ro { "ro" } else { "rw" }
        );
    }
    s
}

fn mountinfo() -> String {
    let mut s = String::new();
    for (i, m) in core::iter::once(root_entry())
        .chain(super::path::mounts())
        .enumerate()
    {
        let o = if m.ro { "ro" } else { "rw" };
        s += &format!(
            "{} 1 {}:{} / {} {},relatime - {} {} {}\n",
            i + 1,
            m.dev >> 8,
            m.dev & 0xff,
            m.target,
            o,
            m.fstype,
            m.source,
            o
        );
    }
    s
}

fn meminfo() -> String {
    let (free, total) = crate::mm::frame::stats();
    let (f, t) = (free * 4, total * 4);
    format!(
        "MemTotal:       {:8} kB\nMemFree:        {:8} kB\nMemAvailable:   {:8} kB\nBuffers:               0 kB\nCached:                0 kB\nSwapCached:            0 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n",
        t, f, f
    )
}

fn cpuinfo() -> String {
    let mhz = crate::arch::time::tsc_hz() / 1_000_000;
    format!(
        "processor\t: 0\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 0\nmodel name\t: Lynux virtual CPU\ncpu MHz\t\t: {}.000\ncache size\t: 4096 KB\nphysical id\t: 0\nsiblings\t: 1\ncore id\t\t: 0\ncpu cores\t: 1\nflags\t\t: fpu tsc cx8 cmov sse sse2 fxsr\nbogomips\t: {}\n\n",
        mhz,
        mhz * 2
    )
}

pub fn root() -> Arc<dyn Node> {
    const STATIC: [&str; 12] = [
        "self",
        "thread-self",
        "version",
        "cpuinfo",
        "meminfo",
        "uptime",
        "mounts",
        "filesystems",
        "loadavg",
        "stat",
        "sys",
        "cmdline",
    ];
    Arc::new(Dir {
        ino: 1,
        parent: None,
        list: Box::new(|| {
            let mut v: Vec<(String, Kind)> = STATIC
                .iter()
                .map(|n| {
                    (
                        n.to_string(),
                        if *n == "sys" { Kind::Dir } else { Kind::File },
                    )
                })
                .collect();
            v.extend(
                task::all_processes()
                    .iter()
                    .filter(|p| p.pid > 0)
                    .map(|p| (p.pid.to_string(), Kind::Dir)),
            );
            v
        }),
        get: Box::new(|name| {
            if let Ok(pid) = name.parse::<u32>() {
                task::find_process(pid)
                    .filter(|p| p.pid > 0)
                    .ok_or(ENOENT)?;
                return Ok(pid_dir(pid));
            }
            let ino = 2 + STATIC.iter().position(|n| *n == name).unwrap_or(50) as u64;
            Ok(match name {
                "self" => Arc::new(Link {
                    ino,
                    target: Box::new(|| Ok(task::current().pid().to_string())),
                    magic: None,
                }),
                "thread-self" => Arc::new(Link {
                    ino,
                    target: Box::new(|| {
                        let t = task::current();
                        Ok(format!("{}/task/{}", t.pid(), t.tid))
                    }),
                    magic: None,
                }),
                "version" => genf(ino, || {
                    b"Linux version 6.8.0-lynux (lynux@lynux) (rustc) #1 SMP Lynux\n".to_vec()
                }),
                "cpuinfo" => genf(ino, || cpuinfo().into_bytes()),
                "meminfo" => genf(ino, || meminfo().into_bytes()),
                "uptime" => genf(ino, || {
                    let ns = crate::arch::time::monotonic_ns();
                    format!(
                        "{}.{:02} {}.{:02}\n",
                        ns / 1_000_000_000,
                        (ns / 10_000_000) % 100,
                        ns / 1_000_000_000,
                        0
                    )
                    .into_bytes()
                }),
                "mounts" => genf(ino, || mounts().into_bytes()),
                "filesystems" => genf(ino, || {
                    b"nodev\ttmpfs\nnodev\tproc\n\text2\n\text3\n\text4\n".to_vec()
                }),
                "loadavg" => genf(ino, || {
                    format!("0.00 0.00 0.00 1/{} 1\n", task::all_processes().len()).into_bytes()
                }),
                "stat" => genf(ino, || {
                    b"cpu  0 0 0 0 0 0 0 0 0 0\ncpu0 0 0 0 0 0 0 0 0 0 0\nbtime 0\n".to_vec()
                }),
                "cmdline" => genf(ino, || b"lynux\n".to_vec()),
                "sys" => sys_dir(),
                _ => return Err(ENOENT),
            })
        }),
    })
}

fn sys_dir() -> Arc<dyn Node> {
    Arc::new(Dir {
        ino: 100,
        parent: None,
        list: Box::new(|| alloc::vec![("kernel".to_string(), Kind::Dir)]),
        get: Box::new(|name| match name {
            "kernel" => Ok(Arc::new(Dir {
                ino: 110,
                parent: None,
                list: Box::new(|| {
                    [
                        "osrelease",
                        "ostype",
                        "hostname",
                        "ngroups_max",
                        "pid_max",
                        "random",
                    ]
                    .iter()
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
                        "hostname" => genf(113, || b"lynux\n".to_vec()),
                        "ngroups_max" => genf(114, || b"65536\n".to_vec()),
                        "pid_max" => genf(115, || b"4194304\n".to_vec()),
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
                dev: 0,
            },
        );
    }
}

pub fn simple_stat(ino: u64) -> Stat {
    stat_of(ino, S_IFDIR | 0o555, 0)
}
