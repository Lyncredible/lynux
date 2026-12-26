//! Pseudo-terminals: /dev/ptmx masters and the devpts filesystem (/dev/pts).
use crate::errno::*;
use crate::fs::*;
use crate::sync::SpinLock;
use crate::task::signal::{SIGINT, SIGQUIT, SIGTSTP};
use crate::task::wait::{WaitError, wait_event};
use crate::tty::{Tty, TtyNode, TtyRef};
use crate::uaccess;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

/// st_dev of the initial devpts instance (mounted at /dev/pts at boot).
pub const DEVPTS_DEV: u64 = 0x1d;

/// Linux NR_UNIX98_PTY_MAX: the largest max= value.
const MAX_OPT: u32 = 1 << 20;

/// A devpts instance's mount options.
#[derive(Clone, Copy)]
pub struct Opts {
    /// Owner of new slaves (None: the ptmx opener's fsuid/fsgid).
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub mode: u32,
    pub ptmxmode: u32,
    pub max: u32,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            uid: None,
            gid: None,
            mode: 0o600,
            ptmxmode: 0,
            max: MAX_OPT,
        }
    }
}

/// Parse one devpts option into `o` (EINVAL: unknown key or bad value).
pub fn parse_opt(key: &str, val: Option<&str>, o: &mut Opts) -> KResult<()> {
    let octal = || {
        val.and_then(|v| u32::from_str_radix(v, 8).ok())
            .map(|m| m & 0o7777)
            .ok_or(EINVAL)
    };
    match key {
        "uid" | "gid" => {
            let gid = key == "gid";
            let id = val.ok_or(EINVAL)?.parse::<u32>().map_err(|_| EINVAL)?;
            let k = crate::userns::down(id, gid).ok_or(EINVAL)?;
            *(if gid { &mut o.gid } else { &mut o.uid }) = Some(k);
        }
        "mode" => o.mode = octal()?,
        "ptmxmode" => o.ptmxmode = octal()?,
        "max" => {
            o.max = val
                .ok_or(EINVAL)?
                .parse::<u32>()
                .ok()
                .filter(|&m| m <= MAX_OPT)
                .ok_or(EINVAL)?
        }
        // Every mount is a new instance since Linux 4.7.
        "newinstance" => {}
        _ => return Err(EINVAL),
    }
    Ok(())
}

/// One devpts filesystem: its own slave numbering and options.
pub struct Devpts {
    pub dev: u64,
    opts: SpinLock<Opts>,
}

static INSTANCES: SpinLock<Vec<Weak<Devpts>>> = SpinLock::new(Vec::new());
static INITIAL: SpinLock<Option<Arc<Devpts>>> = SpinLock::new(None);

/// A new devpts instance with st_dev `dev`.
pub fn new_instance(dev: u64, opts: Opts) -> Arc<Devpts> {
    let fs = Arc::new(Devpts {
        dev,
        opts: SpinLock::new(opts),
    });
    let mut v = INSTANCES.lock();
    v.retain(|w| w.strong_count() > 0);
    v.push(Arc::downgrade(&fs));
    fs
}

/// The instance mounted at /dev/pts at boot (used for a ptmx opened with
/// no path to look beside).
pub fn initial() -> Arc<Devpts> {
    INITIAL
        .lock()
        .get_or_insert_with(|| {
            new_instance(
                DEVPTS_DEV,
                Opts {
                    gid: Some(5),
                    mode: 0o620,
                    ptmxmode: 0o666,
                    ..Opts::default()
                },
            )
        })
        .clone()
}

fn instance(dev: u64) -> Option<Arc<Devpts>> {
    INSTANCES
        .lock()
        .iter()
        .filter_map(|w| w.upgrade())
        .find(|f| f.dev == dev)
}

/// `s` is of a devpts node: its root, ptmx or a terminal.
pub fn is_devpts(s: &Stat) -> bool {
    let looks = s.rdev == 0x502 || (136..144).contains(&(s.rdev >> 8)) || s.ino == 1 && s.rdev == 0;
    looks && (s.dev == DEVPTS_DEV || instance(s.dev).is_some())
}

/// Replace the options of the instance with st_dev `dev` (remount).
pub fn reconfigure(dev: u64, opts: Opts) {
    if let Some(f) = instance(dev) {
        *f.opts.lock() = opts;
    }
}

/// Options for /proc/mounts after the generic ones (",gid=5,mode=620,...").
pub fn show_options(dev: u64) -> String {
    let Some(f) = instance(dev) else {
        return String::new();
    };
    let o = *f.opts.lock();
    let mut s = String::new();
    if let Some(u) = o.uid {
        s += &format!(",uid={}", crate::userns::munge(u, false));
    }
    if let Some(g) = o.gid {
        s += &format!(",gid={}", crate::userns::munge(g, true));
    }
    s += &format!(",mode={:03o},ptmxmode={:03o}", o.mode, o.ptmxmode);
    if o.max < MAX_OPT {
        s += &format!(",max={}", o.max);
    }
    s
}

const TIOCGPTN: u32 = 0x8004_5430;
const TIOCSPTLCK: u32 = 0x4004_5431;
const TIOCGPTLCK: u32 = 0x8004_5439;
const TIOCPKT: u32 = 0x5420;
const TIOCGPKT: u32 = 0x8004_5438;
const TIOCSIG: u32 = 0x4004_5436;
const TIOCGPTPEER: u32 = 0x5441;
const FIONREAD: u32 = 0x541b;

pub fn slave_rdev(index: u32) -> u64 {
    crate::dev::mkdev(136 + (index as u64 >> 8), index as u64 & 0xff)
}

/// An open /dev/ptmx.
pub struct Master {
    tty: Arc<Tty>,
    inode: Arc<dyn Node>,
    fs: Arc<Devpts>,
}

/// Open a new master in instance `fs` (`inode`: the ptmx opened).
pub fn open_master(fs: &Arc<Devpts>, inode: Arc<dyn Node>) -> KResult<Arc<dyn Node>> {
    let o = *fs.opts.lock();
    let (u, g, _) = crate::fs::perm::fs_ids();
    let owner = (o.uid.unwrap_or(u), o.gid.unwrap_or(g), o.mode);
    Ok(Arc::new(Master {
        tty: crate::tty::new_pty(fs.dev, o.max, owner)?,
        inode,
        fs: fs.clone(),
    }))
}

/// The devpts instance a ptmx device node at `path` opens (Linux
/// devpts_acquire): its own when it is that instance's ptmx, else the
/// instance mounted at "pts" beside it (ENOENT: nothing there; ENODEV: not
/// a devpts root).
pub fn ptmx_instance(node: &Arc<dyn Node>, path: &str) -> KResult<Arc<Devpts>> {
    if let Some(p) = node.as_any().downcast_ref::<PtmxInode>() {
        return Ok(p.fs.clone());
    }
    let dir = path.rsplit_once('/').map_or("", |(d, _)| d);
    let pts =
        crate::syscall::fs::lookup_at(crate::syscall::fs::AT_FDCWD, &format!("{dir}/pts"), true)?;
    pts.node
        .as_any()
        .downcast_ref::<PtsDir>()
        .map(|d| d.fs.clone())
        .ok_or(ENODEV)
}

impl Master {
    /// Whether the slave takes input (and TCOOFF has not stopped ours).
    fn room(&self) -> bool {
        self.tty.input_room()
            && !self
                .tty
                .pty
                .as_ref()
                .unwrap()
                .master_stopped
                .load(Ordering::SeqCst)
    }
    fn other_closed(&self) -> bool {
        let p = self.tty.pty.as_ref().unwrap();
        p.slave_opened.load(Ordering::SeqCst) && p.slaves.load(Ordering::SeqCst) == 0
    }
}

impl Drop for Master {
    fn drop(&mut self) {
        self.tty
            .pty
            .as_ref()
            .unwrap()
            .master_open
            .store(false, Ordering::SeqCst);
        self.tty.hangup();
    }
}

impl Node for Master {
    crate::forward_inode_attrs!();
    fn fasync_keys(&self) -> Vec<usize> {
        alloc::vec![self.tty.key() + 1]
    }
    fn wchan(&self, w: crate::fs::Wait) -> Option<&'static str> {
        (w == crate::fs::Wait::Read).then_some("wait_woken")
    }
    fn stat(&self) -> Stat {
        self.inode.stat()
    }
    fn open(self: Arc<Self>, _flags: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn is_stream(&self) -> bool {
        true
    }
    fn read_at(&self, _off: u64, buf: &mut [u8], nb: bool) -> KResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let p = self.tty.pty.as_ref().unwrap();
        // Packet mode: a status byte alone, or a zero byte and then data.
        let packet = p.packet.load(Ordering::SeqCst);
        let r = wait_event(&[&self.tty.wq], None, true, || {
            if packet {
                let st = p.pktstatus.swap(0, Ordering::SeqCst);
                if st != 0 {
                    buf[0] = st;
                    return Some(Ok(1));
                }
            }
            let mut q = p.out.lock();
            if !q.is_empty() {
                let head = packet as usize;
                buf[..head].fill(0);
                let n = (buf.len() - head).min(q.len());
                for (d, s) in buf[head..].iter_mut().zip(q.drain(..n)) {
                    *d = s;
                }
                return Some(Ok(head + n));
            }
            if self.other_closed() {
                return Some(Err(EIO));
            }
            nb.then_some(Err(EAGAIN))
        });
        match r {
            Ok(v) => {
                // Room for blocked slave writers.
                self.tty.wq.wake_all();
                self.tty.head.wake(POLL_WRITE);
                v
            }
            Err(WaitError::TimedOut) => Err(EAGAIN),
            Err(WaitError::Interrupted) => Err(ERESTARTSYS),
        }
    }
    fn write_at(&self, _off: u64, buf: &[u8], nb: bool) -> KResult<usize> {
        let mut n = 0;
        let mut before = self.tty.input_level();
        let r = (|| -> KResult<()> {
            for &c in buf {
                if !self.room() {
                    if nb {
                        break;
                    }
                    // Who reads must hear of what is there.
                    self.tty.input_notify(before);
                    let r = wait_event(&[&self.tty.wq], None, true, || self.room().then_some(()));
                    before = self.tty.input_level();
                    if r.is_err() {
                        if n > 0 {
                            break;
                        }
                        return Err(ERESTARTSYS);
                    }
                }
                self.tty.input_quiet(c);
                n += 1;
            }
            Ok(())
        })();
        self.tty.input_notify(before);
        r?;
        if n == 0 && !buf.is_empty() {
            return Err(EAGAIN);
        }
        Ok(n)
    }
    fn poll_heads(&self, f: &mut dyn FnMut(&crate::epoll::PollHead)) {
        f(&self.tty.master_head)
    }
    fn poll(&self) -> u16 {
        let p = self.tty.pty.as_ref().unwrap();
        let mut m = 0;
        if !p.out.lock().is_empty() {
            m |= POLL_READ;
        }
        if p.packet.load(Ordering::SeqCst) && p.pktstatus.load(Ordering::SeqCst) != 0 {
            m |= POLL_READ | POLLPRI;
        }
        if self.other_closed() {
            m |= POLLHUP;
        }
        if self.room() {
            m |= POLL_WRITE;
        }
        m
    }
    fn ioctl(&self, cmd: u32, arg: u64) -> KResult<u64> {
        let p = self.tty.pty.as_ref().unwrap();
        match cmd {
            TIOCGPTN => {
                uaccess::write::<u32>(arg, p.index)?;
                Ok(0)
            }
            TIOCSPTLCK => {
                let v: i32 = uaccess::read(arg)?;
                p.locked.store(v != 0, Ordering::SeqCst);
                Ok(0)
            }
            TIOCGPTLCK => {
                uaccess::write::<i32>(arg, p.locked.load(Ordering::SeqCst) as i32)?;
                Ok(0)
            }
            TIOCPKT => {
                let v: i32 = uaccess::read(arg)?;
                if v == 0 {
                    p.packet.store(false, Ordering::SeqCst);
                } else if !p.packet.load(Ordering::SeqCst) {
                    p.pktstatus.store(0, Ordering::SeqCst);
                    p.packet.store(true, Ordering::SeqCst);
                }
                Ok(0)
            }
            TIOCGPKT => {
                uaccess::write::<i32>(arg, p.packet.load(Ordering::SeqCst) as i32)?;
                Ok(0)
            }
            TIOCSIG => {
                let sig = arg as u32;
                if ![SIGINT, SIGQUIT, SIGTSTP].contains(&sig) {
                    return Err(EINVAL);
                }
                crate::tty::signal_pgrp(self.tty.fg_pgrp(), sig);
                Ok(0)
            }
            FIONREAD => {
                uaccess::write::<i32>(arg, p.out.lock().len() as i32)?;
                Ok(0)
            }
            TIOCGPTPEER => {
                self.tty.check_excl()?;
                if p.locked.load(Ordering::SeqCst) {
                    return Err(EIO);
                }
                let flags = arg as u32;
                let inode: Arc<dyn Node> = Arc::new(PtsInode {
                    fs: self.fs.clone(),
                    index: p.index,
                });
                let node = TtyNode::new(TtyRef::Pty(self.tty.clone()), inode);
                let f = crate::fd::File::new(
                    node,
                    flags & !crate::fd::O_CLOEXEC,
                    format!("/dev/pts/{}", p.index),
                );
                crate::syscall::fs::install_fd(f, flags & crate::fd::O_CLOEXEC != 0)
            }
            // TIOCSTI on the master, which is no one's controlling tty:
            // CAP_SYS_ADMIN only, and the byte is the master's to read.
            0x5412 => {
                crate::tty::sti_check(false)?;
                let c: u8 = uaccess::read(arg)?;
                p.out.lock().push_back(c);
                self.tty.wq.wake_all();
                self.tty.master_head.wake(POLL_READ);
                Ok(0)
            }
            _ => self.tty.ioctl(cmd, arg, true),
        }
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// /dev/pts/N.
struct PtsInode {
    fs: Arc<Devpts>,
    index: u32,
}

impl PtsInode {
    fn tty(&self) -> Option<Arc<Tty>> {
        crate::tty::pty(self.fs.dev, self.index)
    }
    fn owner(&self) -> (u32, u32, u32) {
        self.tty()
            .map(|t| *t.pty.as_ref().unwrap().owner.lock())
            .unwrap_or((0, 0, 0o600))
    }
}

impl Node for PtsInode {
    fn wchan(&self, w: crate::fs::Wait) -> Option<&'static str> {
        (w == crate::fs::Wait::Read).then_some("wait_woken")
    }
    fn stat(&self) -> Stat {
        let (uid, gid, mode) = self.owner();
        Stat {
            dev: self.fs.dev,
            ino: self.index as u64 + 3,
            mode: Kind::CharDev.mode_bits() | mode,
            nlink: 1,
            uid,
            gid,
            rdev: slave_rdev(self.index),
            size: 0,
            blocks: 0,
            atime: Timespec::now(),
            mtime: Timespec::now(),
            ctime: Timespec::now(),
        }
    }
    fn open(self: Arc<Self>, flags: u32) -> KResult<Arc<dyn Node>> {
        let t = self.tty().ok_or(EIO)?;
        crate::tty::open_slave(self, t, flags)
    }
    fn set_mode(&self, mode: u32) -> KResult<()> {
        let t = self.tty().ok_or(EIO)?;
        t.pty.as_ref().unwrap().owner.lock().2 = mode & 0o7777;
        Ok(())
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> KResult<()> {
        let t = self.tty().ok_or(EIO)?;
        let mut o = t.pty.as_ref().unwrap().owner.lock();
        if let Some(u) = uid {
            o.0 = u;
        }
        if let Some(g) = gid {
            o.1 = g;
        }
        Ok(())
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// /dev/pts/ptmx.
struct PtmxInode {
    fs: Arc<Devpts>,
}

impl Node for PtmxInode {
    fn stat(&self) -> Stat {
        Stat {
            dev: self.fs.dev,
            ino: 2,
            mode: Kind::CharDev.mode_bits() | self.fs.opts.lock().ptmxmode,
            nlink: 1,
            uid: 0,
            gid: 0,
            rdev: 0x502,
            size: 0,
            blocks: 0,
            atime: Timespec::default(),
            mtime: Timespec::default(),
            ctime: Timespec::default(),
        }
    }
    fn open(self: Arc<Self>, _flags: u32) -> KResult<Arc<dyn Node>> {
        let fs = self.fs.clone();
        open_master(&fs, self)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// The devpts root directory.
pub struct PtsDir {
    fs: Arc<Devpts>,
}

/// The root of instance `fs`.
pub fn root(fs: Arc<Devpts>) -> Arc<dyn Node> {
    Arc::new(PtsDir { fs })
}

fn live(fs: u64) -> Vec<u32> {
    let mut v: Vec<u32> = crate::tty::ptys()
        .iter()
        .filter(|t| !t.hung_up())
        .filter_map(|t| t.pty.as_ref().filter(|p| p.fs == fs).map(|p| p.index))
        .collect();
    v.sort();
    v
}

impl Node for PtsDir {
    fn fsync(&self) -> KResult<()> {
        Ok(())
    }
    fn stat(&self) -> Stat {
        Stat {
            dev: self.fs.dev,
            ino: 1,
            mode: Kind::Dir.mode_bits() | 0o755,
            nlink: 2,
            uid: 0,
            gid: 0,
            rdev: 0,
            size: 0,
            blocks: 0,
            atime: Timespec::default(),
            mtime: Timespec::default(),
            ctime: Timespec::default(),
        }
    }
    fn open(self: Arc<Self>, _flags: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn lookup(&self, name: &str) -> KResult<Arc<dyn Node>> {
        match name {
            "." | ".." => Ok(root(self.fs.clone())),
            "ptmx" => Ok(Arc::new(PtmxInode {
                fs: self.fs.clone(),
            })),
            _ => {
                let i: u32 = name.parse().map_err(|_| ENOENT)?;
                if name != format!("{}", i) || !live(self.fs.dev).contains(&i) {
                    return Err(ENOENT);
                }
                Ok(Arc::new(PtsInode {
                    fs: self.fs.clone(),
                    index: i,
                }))
            }
        }
    }
    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        let mut v = alloc::vec![DirEntry {
            name: "ptmx".into(),
            ino: 2,
            kind: Kind::CharDev,
            cookie: 0,
        }];
        for i in live(self.fs.dev) {
            v.push(DirEntry {
                name: format!("{}", i),
                ino: i as u64 + 3,
                kind: Kind::CharDev,
                cookie: 0,
            });
        }
        Ok(v)
    }
    fn create(&self, _: &str, _: Kind, _: u32, _: u64) -> KResult<Arc<dyn Node>> {
        Err(EACCES)
    }
    fn statfs(&self) -> Option<StatFs> {
        Some(StatFs {
            magic: 0x1cd1,
            bsize: 4096,
            namelen: 255,
            ..Default::default()
        })
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

pub fn mount_devpts() {
    use crate::fs::path;
    let root = path::root();
    let base = path::Base::new(root.clone(), "/".into());
    if let Ok(pts) = path::resolve(&root, &base, "/dev/pts", true) {
        path::mount(
            pts.node,
            self::root(initial()),
            path::MountInfo {
                root: "/".into(),
                source: "devpts".into(),
                target: "/dev/pts".into(),
                fstype: "devpts".into(),
                ro: false,
                attrs: 0,
                dev: DEVPTS_DEV,
            },
        );
    }
}
