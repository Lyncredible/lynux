//! Pseudo-terminals: /dev/ptmx masters and the devpts filesystem (/dev/pts).
use crate::errno::*;
use crate::fs::*;
use crate::task::wait::{WaitError, poll_wake, wait_event};
use crate::tty::{Tty, TtyNode, TtyRef};
use crate::uaccess;
use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

/// st_dev of devpts.
pub const DEVPTS_DEV: u64 = 0x1d;

const TIOCGPTN: u32 = 0x8004_5430;
const TIOCSPTLCK: u32 = 0x4004_5431;
const TIOCGPTLCK: u32 = 0x8004_5439;
const TIOCPKT: u32 = 0x5420;
const TIOCGPKT: u32 = 0x8004_5438;
const TIOCGPTPEER: u32 = 0x5441;
const FIONREAD: u32 = 0x541b;

pub fn slave_rdev(index: u32) -> u64 {
    crate::dev::mkdev(136 + (index as u64 >> 8), index as u64 & 0xff)
}

/// An open /dev/ptmx.
pub struct Master {
    tty: Arc<Tty>,
    inode: Arc<dyn Node>,
}

pub fn open_master(inode: Arc<dyn Node>) -> KResult<Arc<dyn Node>> {
    Ok(Arc::new(Master {
        tty: crate::tty::new_pty()?,
        inode,
    }))
}

impl Master {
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
        let r = wait_event(&[&self.tty.wq], None, true, || {
            let mut q = p.out.lock();
            if !q.is_empty() {
                let n = buf.len().min(q.len());
                for (d, s) in buf.iter_mut().zip(q.drain(..n)) {
                    *d = s;
                }
                return Some(Ok(n));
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
                poll_wake();
                v
            }
            Err(WaitError::TimedOut) => Err(EAGAIN),
            Err(WaitError::Interrupted) => Err(ERESTARTSYS),
        }
    }
    fn write_at(&self, _off: u64, buf: &[u8], nb: bool) -> KResult<usize> {
        let mut n = 0;
        let before = self.tty.input_level();
        let r = (|| -> KResult<()> {
            for &c in buf {
                if !self.tty.input_room() {
                    if n > 0 || nb {
                        break;
                    }
                    let r = wait_event(&[&self.tty.wq], None, true, || {
                        self.tty.input_room().then_some(())
                    });
                    if r.is_err() {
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
    fn poll(&self) -> u16 {
        let p = self.tty.pty.as_ref().unwrap();
        let mut m = 0;
        if !p.out.lock().is_empty() {
            m |= POLLIN;
        }
        if self.other_closed() {
            m |= POLLHUP;
        }
        if self.tty.input_room() {
            m |= POLLOUT;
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
                if v != 0 { Err(EINVAL) } else { Ok(0) }
            }
            TIOCGPKT => {
                uaccess::write::<i32>(arg, 0)?;
                Ok(0)
            }
            FIONREAD => {
                uaccess::write::<i32>(arg, p.out.lock().len() as i32)?;
                Ok(0)
            }
            TIOCGPTPEER => {
                if p.locked.load(Ordering::SeqCst) {
                    return Err(EIO);
                }
                let flags = arg as u32;
                let inode: Arc<dyn Node> = Arc::new(PtsInode { index: p.index });
                let node = TtyNode::new(TtyRef::Pty(self.tty.clone()), inode);
                let f = crate::fd::File::new(
                    node,
                    flags & !crate::fd::O_CLOEXEC,
                    format!("/dev/pts/{}", p.index),
                );
                crate::syscall::fs::install_fd(f, flags & crate::fd::O_CLOEXEC != 0)
            }
            // TIOCSCTTY / TIOCNOTTY / job control belong to the slave side.
            0x540e | 0x5422 | 0x540f | 0x5410 | 0x5429 => Err(ENOTTY),
            _ => self.tty.ioctl(cmd, arg),
        }
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// /dev/pts/N.
struct PtsInode {
    index: u32,
}

impl PtsInode {
    fn owner(&self) -> (u32, u32, u32) {
        crate::tty::pty(self.index)
            .map(|t| *t.pty.as_ref().unwrap().owner.lock())
            .unwrap_or((0, 5, 0o620))
    }
}

impl Node for PtsInode {
    fn wchan(&self, w: crate::fs::Wait) -> Option<&'static str> {
        (w == crate::fs::Wait::Read).then_some("wait_woken")
    }
    fn stat(&self) -> Stat {
        let (uid, gid, mode) = self.owner();
        Stat {
            dev: DEVPTS_DEV,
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
        let rdev = slave_rdev(self.index);
        crate::tty::open(self, rdev, flags)
    }
    fn set_mode(&self, mode: u32) -> KResult<()> {
        let t = crate::tty::pty(self.index).ok_or(EIO)?;
        t.pty.as_ref().unwrap().owner.lock().2 = mode & 0o7777;
        Ok(())
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> KResult<()> {
        let t = crate::tty::pty(self.index).ok_or(EIO)?;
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
struct PtmxInode;

impl Node for PtmxInode {
    fn stat(&self) -> Stat {
        Stat {
            dev: DEVPTS_DEV,
            ino: 2,
            mode: Kind::CharDev.mode_bits() | 0o666,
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
        open_master(self)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// The devpts root directory.
pub struct PtsDir;

pub fn root() -> Arc<dyn Node> {
    Arc::new(PtsDir)
}

fn live() -> Vec<u32> {
    let mut v: Vec<u32> = crate::tty::ptys()
        .iter()
        .filter(|t| !t.hung_up())
        .map(|t| t.pty.as_ref().unwrap().index)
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
            dev: DEVPTS_DEV,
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
            "." => Ok(Arc::new(PtsDir)),
            ".." => crate::fs::path::root().lookup("dev"),
            "ptmx" => Ok(Arc::new(PtmxInode)),
            _ => {
                let i: u32 = name.parse().map_err(|_| ENOENT)?;
                if name != format!("{}", i) || !live().contains(&i) {
                    return Err(ENOENT);
                }
                Ok(Arc::new(PtsInode { index: i }))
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
        for i in live() {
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
            self::root(),
            path::MountInfo {
                root: "/".into(),
                source: "devpts".into(),
                target: "/dev/pts".into(),
                fstype: "devpts".into(),
                ro: false,
                nosuid: false,
                dev: DEVPTS_DEV,
            },
        );
    }
}
