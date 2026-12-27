//! POSIX message queues: mq_open & co., and the mqueue filesystem (one per
//! IPC namespace) that lists them.
use crate::errno::*;
use crate::fd::*;
use crate::fs::*;
use crate::sync::SpinLock;
use crate::task::wait::{WaitError, WaitQueue, wait_event};
use crate::task::{Process, current};
use crate::uaccess;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

const MQUEUE_MAGIC: u64 = 0x1980_0202;
const MQ_PRIO_MAX: u32 = 32768;
const NAME_MAX: usize = 255;
/// /proc/sys/fs/mqueue defaults (also the limits without CAP_SYS_RESOURCE).
pub const MSG_MAX: i64 = 10;
pub const MSGSIZE_MAX: i64 = 8192;
pub const QUEUES_MAX: usize = 256;
const HARD_MSGMAX: i64 = 65536;
const HARD_MSGSIZEMAX: i64 = 16 << 20;
/// Kernel overhead per message counted against RLIMIT_MSGQUEUE (as Linux:
/// sizeof(struct msg_msg) and sizeof(struct posix_msg_tree_node)).
const MSG_OVERHEAD: u64 = 48;
const TREE_NODE: u64 = 40;
const RLIMIT_MSGQUEUE: usize = 12;
const CAP_SYS_RESOURCE: u32 = 24;
const SIGEV_SIGNAL: i32 = 0;
const SIGEV_NONE: i32 = 1;
const SIGEV_THREAD: i32 = 2;
const SI_MESGQ: i32 = -3;

/// Bytes charged per uid (RLIMIT_MSGQUEUE).
static USAGE: SpinLock<BTreeMap<u32, u64>> = SpinLock::new(BTreeMap::new());

/// An IPC namespace's queues.
pub struct Fs {
    /// Its st_dev: each namespace has its own filesystem.
    pub dev: u64,
    /// As long as the namespace, mounted or not (Linux mq_mnt).
    _mnt: Arc<crate::fs::path::MntFlags>,
    dir: SpinLock<BTreeMap<String, Arc<Queue>>>,
    ino: u64,
    born: Timespec,
    /// This namespace's /proc/sys/fs/mqueue values, in SYSCTLS order.
    ctl: SpinLock<[i64; 5]>,
}

impl Fs {
    pub fn new() -> Arc<Fs> {
        let dev = crate::fs::tmpfs::new_dev();
        Arc::new(Fs {
            dev,
            _mnt: crate::fs::path::MntFlags::kernel(dev),
            dir: SpinLock::new(BTreeMap::new()),
            ino: procfs_ino(),
            born: Timespec::now(),
            ctl: SpinLock::new(SYSCTLS.map(|(_, v)| v)),
        })
    }
}

/// The current IPC namespace's queues and settings, for a
/// /proc/sys/fs/mqueue entry to bind to when it is looked up.
pub fn current_fs() -> Arc<Fs> {
    ns_fs()
}

/// `fs`'s sysctl `i` (SYSCTLS order).
pub fn sysctl_get(fs: &Fs, i: usize) -> i64 {
    fs.ctl.lock()[i]
}

/// Set `fs`'s sysctl `i`, in Linux's ranges (mq_sysctl.c): counts
/// 1..=HARD_MSGMAX, sizes 128..=HARD_MSGSIZEMAX, queues_max any int.
pub fn sysctl_set(fs: &Fs, i: usize, v: i32) -> KResult<()> {
    let v = v as i64;
    let ok = match i {
        0 | 3 => (1..=HARD_MSGMAX).contains(&v),
        1 | 4 => (128..=HARD_MSGSIZEMAX).contains(&v),
        _ => true,
    };
    if !ok {
        return Err(EINVAL);
    }
    fs.ctl.lock()[i] = v;
    Ok(())
}

/// The mounted root of `fs`.
pub fn root(fs: &Arc<Fs>) -> Arc<dyn Node> {
    Arc::new(Root(fs.clone()))
}

/// The current IPC namespace's queues.
fn ns_fs() -> Arc<Fs> {
    current().process.ns.lock().ipc.mq.clone()
}

struct Notify {
    owner: Weak<Process>,
    owner_pid: u32,
    how: i32,
    signo: u32,
    value: u64,
    /// SIGEV_THREAD: the cookie, charged to the netlink socket it goes to.
    thread: Option<(crate::net::netlink::Charged, [u8; NOTIFY_COOKIE_LEN])>,
}

const NOTIFY_COOKIE_LEN: usize = 32;
const NOTIFY_WOKENUP: u8 = 1;
const NOTIFY_REMOVED: u8 = 2;

impl Notify {
    /// SIGEV_THREAD: send the cookie, its last byte set to `state`.
    fn send_cookie(&mut self, state: u8) {
        if let Some((charged, mut c)) = self.thread.take() {
            c[NOTIFY_COOKIE_LEN - 1] = state;
            charged.send(c.to_vec());
        }
    }
}

struct Meta {
    mode: u32,
    uid: u32,
    gid: u32,
    atime: Timespec,
    mtime: Timespec,
    ctime: Timespec,
}

struct Msgs {
    /// Highest priority first; FIFO within a priority.
    q: Vec<(u32, Vec<u8>)>,
    bytes: u64,
    notify: Option<Notify>,
    receivers: usize,
}

pub struct Queue {
    dev: u64,
    ino: u64,
    maxmsg: i64,
    msgsize: i64,
    /// RLIMIT_MSGQUEUE charge and whose.
    charge: (u32, u64),
    msgs: SpinLock<Msgs>,
    meta: SpinLock<Meta>,
    wq: WaitQueue,
    head: crate::epoll::PollHead,
    linked: core::sync::atomic::AtomicBool,
}

impl Drop for Queue {
    fn drop(&mut self) {
        let mut u = USAGE.lock();
        if let Some(v) = u.get_mut(&self.charge.0) {
            *v = v.saturating_sub(self.charge.1);
        }
    }
}

fn wait_map<T>(r: Result<KResult<T>, WaitError>) -> KResult<T> {
    match r {
        Ok(r) => r,
        Err(WaitError::TimedOut) => Err(ETIMEDOUT),
        Err(_) => Err(ERESTARTSYS),
    }
}

impl Queue {
    fn changed(&self) {
        self.wq.wake_all();
        self.head.wake(0);
    }
    fn touch(&self) {
        let now = Timespec::now();
        let mut m = self.meta.lock();
        m.atime = now;
        m.mtime = now;
        m.ctime = now;
    }
    fn status(&self) -> String {
        let m = self.msgs.lock();
        let (how, sig, pid) = m.notify.as_ref().map_or((0, 0, 0), |n| {
            (
                n.how,
                if n.how == SIGEV_SIGNAL { n.signo } else { 0 },
                crate::pidns::vnr(n.owner_pid),
            )
        });
        format!(
            "QSIZE:{:<10} NOTIFY:{:<5} SIGNO:{:<5} NOTIFY_PID:{:<6}\n",
            m.bytes, how, sig, pid
        )
    }
}

impl Node for Queue {
    fn stat(&self) -> Stat {
        let m = self.meta.lock();
        Stat {
            dev: self.dev,
            ino: self.ino,
            mode: S_IFREG | m.mode,
            nlink: self.linked.load(core::sync::atomic::Ordering::Relaxed) as u32,
            uid: m.uid,
            gid: m.gid,
            size: 80,
            atime: m.atime,
            mtime: m.mtime,
            ctime: m.ctime,
            ..Default::default()
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        let s = self.status();
        let b = s.as_bytes();
        let o = (off as usize).min(b.len());
        let n = buf.len().min(b.len() - o);
        buf[..n].copy_from_slice(&b[o..o + n]);
        self.meta.lock().atime = Timespec::now();
        Ok(n)
    }
    fn write_at(&self, _off: u64, _buf: &[u8], _nb: bool) -> KResult<usize> {
        Err(EINVAL)
    }
    fn truncate(&self, _len: u64) -> KResult<()> {
        Ok(())
    }
    fn can_poll(&self) -> bool {
        true
    }
    fn poll_heads(&self, f: &mut dyn FnMut(&crate::epoll::PollHead)) {
        f(&self.head)
    }
    fn poll(&self) -> u16 {
        let m = self.msgs.lock();
        (if m.q.is_empty() {
            0
        } else {
            POLLIN | POLLRDNORM
        }) | if (m.q.len() as i64) < self.maxmsg {
            POLLOUT | POLLWRNORM
        } else {
            0
        }
    }
    fn flush(&self) {
        // Any close of a descriptor by the registering process drops its
        // registration (Linux mqueue_flush_file).
        if !crate::task::has_current() {
            return;
        }
        let me = current().process.pid;
        let removed = {
            let mut m = self.msgs.lock();
            if m.notify.as_ref().is_some_and(|n| n.owner_pid == me) {
                m.notify.take()
            } else {
                None
            }
        };
        // remove_notification, outside the queue's lock.
        if let Some(mut n) = removed {
            n.send_cookie(NOTIFY_REMOVED);
        }
    }
    fn set_mode(&self, mode: u32) -> KResult<()> {
        let mut m = self.meta.lock();
        m.mode = mode & 0o7777;
        m.ctime = Timespec::now();
        Ok(())
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> KResult<()> {
        let mut m = self.meta.lock();
        if let Some(u) = uid {
            m.uid = u;
        }
        if let Some(g) = gid {
            m.gid = g;
        }
        m.ctime = Timespec::now();
        Ok(())
    }
    fn set_times(&self, a: Option<Timespec>, t: Option<Timespec>) -> KResult<()> {
        let mut m = self.meta.lock();
        if let Some(a) = a {
            m.atime = a;
        }
        if let Some(t) = t {
            m.mtime = t;
        }
        m.ctime = Timespec::now();
        Ok(())
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

struct Root(Arc<Fs>);

impl Node for Root {
    fn fsync(&self) -> KResult<()> {
        Ok(())
    }
    fn stat(&self) -> Stat {
        Stat {
            dev: self.0.dev,
            ino: self.0.ino,
            mode: S_IFDIR | 0o1777,
            nlink: 2,
            size: (self.0.dir.lock().len() as u64 + 2) * 20,
            atime: self.0.born,
            mtime: self.0.born,
            ctime: self.0.born,
            ..Default::default()
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn statfs(&self) -> Option<StatFs> {
        Some(StatFs {
            magic: MQUEUE_MAGIC,
            bsize: 4096,
            namelen: NAME_MAX as u64,
            ..Default::default()
        })
    }
    fn lookup(&self, name: &str) -> KResult<Arc<dyn Node>> {
        Ok(self.0.dir.lock().get(name).ok_or(ENOENT)?.clone())
    }
    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        Ok(self
            .0
            .dir
            .lock()
            .iter()
            .map(|(n, q)| DirEntry {
                name: n.clone(),
                ino: q.ino,
                kind: Kind::File,
                cookie: 0,
            })
            .collect())
    }
    fn create(&self, name: &str, kind: Kind, mode: u32, _rdev: u64) -> KResult<Arc<dyn Node>> {
        if kind != Kind::File {
            return Err(EPERM);
        }
        Ok(create(&self.0, name, mode, None)?)
    }
    fn unlink(&self, name: &str, dir: bool) -> KResult<()> {
        if dir {
            return Err(ENOTDIR);
        }
        let q = self.0.dir.lock().remove(name).ok_or(ENOENT)?;
        q.linked.store(false, core::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
    fn rename(&self, _n: &str, _d: &Arc<dyn Node>, _nn: &str) -> KResult<()> {
        Err(EPERM)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// A new queue `name` in `fs` (attributes validated; None: the defaults).
fn create(fs: &Arc<Fs>, name: &str, mode: u32, attr: Option<(i64, i64)>) -> KResult<Arc<Queue>> {
    let privileged = crate::task::cred::capable(CAP_SYS_RESOURCE);
    let [
        msg_max,
        msgsize_max,
        queues_max,
        msg_default,
        msgsize_default,
    ] = *fs.ctl.lock();
    let (maxmsg, msgsize) = match attr {
        // The defaults, capped by the maxima (do_mq_open).
        None => (msg_default.min(msg_max), msgsize_default.min(msgsize_max)),
        Some((m, s)) => {
            if m <= 0 || s <= 0 {
                return Err(EINVAL);
            }
            if !privileged && (m > msg_max || s > msgsize_max) {
                return Err(EINVAL);
            }
            if m > HARD_MSGMAX || s > HARD_MSGSIZEMAX {
                return Err(EINVAL);
            }
            (m, s)
        }
    };
    let mut d = fs.dir.lock();
    if d.contains_key(name) {
        return Err(EEXIST);
    }
    // ipc_namespace's mq_queues_max is unsigned: a negative write is huge.
    if d.len() as u64 >= queues_max as i32 as u32 as u64 && !privileged {
        return Err(ENOSPC);
    }
    let (uid, gid, _) = crate::fs::perm::fs_ids();
    // RLIMIT_MSGQUEUE against the creator's real uid (no capability
    // exempts this, as Linux: a privileged caller raises its rlimit).
    let ruid = current().process.cred.lock().uid;
    let cost = maxmsg as u64 * MSG_OVERHEAD
        + (maxmsg.min(HARD_MSGMAX) as u64) * TREE_NODE
        + maxmsg as u64 * msgsize as u64;
    {
        let lim = current().process.rlimits.lock()[RLIMIT_MSGQUEUE].0;
        let mut u = USAGE.lock();
        let have = u.get(&ruid).copied().unwrap_or(0);
        if have + cost > lim {
            return Err(EMFILE);
        }
        u.insert(ruid, have + cost);
    }
    let umask = current().inner.lock().fs.lock().umask;
    let now = Timespec::now();
    let q = Arc::new(Queue {
        dev: fs.dev,
        ino: procfs_ino(),
        maxmsg,
        msgsize,
        charge: (ruid, cost),
        msgs: SpinLock::new(Msgs {
            q: Vec::new(),
            bytes: 0,
            notify: None,
            receivers: 0,
        }),
        meta: SpinLock::new(Meta {
            mode: mode & 0o777 & !umask,
            uid,
            gid,
            atime: now,
            mtime: now,
            ctime: now,
        }),
        wq: WaitQueue::new(),
        head: crate::epoll::PollHead::new(),
        linked: core::sync::atomic::AtomicBool::new(true),
    });
    d.insert(name.to_string(), q.clone());
    Ok(q)
}

/// The queue name as passed to the syscall (glibc strips the '/').
fn read_name(p: u64) -> KResult<String> {
    let n = uaccess::read_cstr(p, NAME_MAX + 2)?;
    if n.len() > NAME_MAX {
        return Err(ENAMETOOLONG);
    }
    if n.is_empty() {
        return Err(ENOENT);
    }
    if n.contains('/') || n == "." || n == ".." {
        return Err(EACCES);
    }
    Ok(n)
}

pub fn sys_mq_open(name: u64, oflag: u32, mode: u32, attr: u64) -> KResult<u64> {
    let name = read_name(name)?;
    let acc = oflag & O_ACCMODE;
    if acc == O_ACCMODE {
        return Err(EINVAL);
    }
    let fs = ns_fs();
    let existing = fs.dir.lock().get(&name).cloned();
    let q: Arc<Queue> = match existing {
        Some(q) => {
            if oflag & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL {
                return Err(EEXIST);
            }
            let mask = match acc {
                O_RDONLY => 4,
                O_WRONLY => 2,
                _ => 6,
            };
            crate::fs::perm::check(&*q, mask)?;
            q
        }
        None => {
            if oflag & O_CREAT == 0 {
                return Err(ENOENT);
            }
            let a = if attr != 0 {
                let v: [i64; 4] = uaccess::read(attr)?;
                Some((v[1], v[2]))
            } else {
                None
            };
            create(&fs, &name, mode, a)?
        }
    };
    let node: Arc<dyn Node> = q;
    // Always close-on-exec, as Linux.
    install_fd_q(node, acc | (oflag & O_NONBLOCK), &name, true)
}

fn install_fd_q(node: Arc<dyn Node>, flags: u32, name: &str, cloexec: bool) -> KResult<u64> {
    crate::syscall::fs::install_fd(File::new(node, flags, format!("/{name}")), cloexec)
}

pub fn sys_mq_unlink(name: u64) -> KResult<u64> {
    let name = read_name(name)?;
    let fs = ns_fs();
    let r = Root(fs.clone());
    let q = fs.dir.lock().get(&name).cloned().ok_or(ENOENT)?;
    crate::fs::perm::may_delete(&r, &*q)?;
    r.unlink(&name, false)?;
    Ok(0)
}

/// The queue behind descriptor `fd`.
fn queue(fd: i32) -> KResult<(Arc<File>, Arc<dyn Node>)> {
    let f = crate::syscall::fs::file(fd)?;
    if f.node.as_any().downcast_ref::<Queue>().is_none() {
        return Err(EBADF);
    }
    let n = f.node.clone();
    Ok((f, n))
}

/// An absolute CLOCK_REALTIME timeout as a monotonic deadline.
fn deadline(ts: u64) -> KResult<Option<u64>> {
    if ts == 0 {
        return Ok(None);
    }
    let [sec, nsec]: [i64; 2] = uaccess::read(ts)?;
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(EINVAL);
    }
    let abs = (sec as i128) * 1_000_000_000 + nsec as i128;
    let now_rt = crate::arch::time::realtime_ns() as i128;
    let now = crate::arch::time::monotonic_ns() as i128;
    Ok(Some((now + abs - now_rt).max(0) as u64))
}

pub fn sys_mq_timedsend(fd: i32, ptr: u64, len: u64, prio: u32, ts: u64) -> KResult<u64> {
    let dl = deadline(ts)?;
    if prio >= MQ_PRIO_MAX {
        return Err(EINVAL);
    }
    let (f, n) = queue(fd)?;
    let q = n.as_any().downcast_ref::<Queue>().unwrap();
    if f.flags() & O_ACCMODE == O_RDONLY {
        return Err(EBADF);
    }
    if len as i64 > q.msgsize {
        return Err(EMSGSIZE);
    }
    let data = uaccess::read_vec(ptr, len as usize)?;
    let nb = f.flags() & O_NONBLOCK != 0;
    let mut data = Some(data);
    let note = wait_map(wait_event(&[&q.wq], dl, true, || {
        let mut m = q.msgs.lock();
        if m.q.len() as i64 >= q.maxmsg {
            return if nb { Some(Err(EAGAIN)) } else { None };
        }
        let d = data.take().unwrap();
        let was_empty = m.q.is_empty();
        m.bytes += d.len() as u64;
        let at = m.q.iter().position(|(p, _)| *p < prio).unwrap_or(m.q.len());
        m.q.insert(at, (prio, d));
        // A message arriving on an empty queue with nobody waiting in
        // mq_receive: notify once, and drop the registration.
        let note = if was_empty && m.receivers == 0 {
            m.notify.take()
        } else {
            None
        };
        Some(Ok(note))
    }))?;
    q.touch();
    q.changed();
    if let Some(mut nt) = note {
        nt.send_cookie(NOTIFY_WOKENUP);
        if nt.how == SIGEV_SIGNAL {
            if let Some(p) = nt.owner.upgrade() {
                let mut s = crate::task::signal::sender(&p, SI_MESGQ);
                s.value = nt.value;
                // The message is queued: a signal that cannot be queued
                // (RLIMIT_SIGPENDING) is dropped, not a send failure.
                let _ = crate::task::signal::send_process_info(&p, nt.signo, Some(s));
            }
        }
    }
    Ok(0)
}

pub fn sys_mq_timedreceive(fd: i32, ptr: u64, len: u64, prio: u64, ts: u64) -> KResult<u64> {
    let dl = deadline(ts)?;
    let (f, n) = queue(fd)?;
    let q = n.as_any().downcast_ref::<Queue>().unwrap();
    if f.flags() & O_ACCMODE == O_WRONLY {
        return Err(EBADF);
    }
    if (len as i64) < q.msgsize {
        return Err(EMSGSIZE);
    }
    let nb = f.flags() & O_NONBLOCK != 0;
    let mut counted = false;
    let r = wait_map(wait_event(&[&q.wq], dl, true, || {
        let mut m = q.msgs.lock();
        if m.q.is_empty() {
            if nb {
                return Some(Err(EAGAIN));
            }
            if !counted {
                m.receivers += 1;
                counted = true;
            }
            return None;
        }
        if counted {
            m.receivers -= 1;
            counted = false;
        }
        let (p, d) = m.q.remove(0);
        m.bytes -= d.len() as u64;
        Some(Ok((p, d)))
    }));
    if counted {
        q.msgs.lock().receivers -= 1;
    }
    let (p, d) = r?;
    q.touch();
    q.changed();
    uaccess::write_bytes(ptr, &d)?;
    if prio != 0 {
        uaccess::write::<u32>(prio, p)?;
    }
    Ok(d.len() as u64)
}

pub fn sys_mq_notify(fd: i32, sevp: u64) -> KResult<u64> {
    let ev = if sevp != 0 {
        let b = uaccess::read_vec(sevp, 64)?;
        let value = u64::from_le_bytes(b[0..8].try_into().unwrap());
        let signo = i32::from_le_bytes(b[8..12].try_into().unwrap());
        let how = i32::from_le_bytes(b[12..16].try_into().unwrap());
        match how {
            SIGEV_NONE => {}
            SIGEV_SIGNAL => {
                if !(1..=64).contains(&signo) {
                    return Err(EINVAL);
                }
            }
            SIGEV_THREAD => {}
            _ => return Err(EINVAL),
        }
        // SIGEV_THREAD: the cookie (at sival_ptr), then the netlink socket
        // named by sigev_signo (netlink_getsockbyfd).
        let thread = if how == SIGEV_THREAD {
            let c: [u8; NOTIFY_COOKIE_LEN] = uaccess::read(value)?;
            let f = crate::syscall::fs::file(signo).map_err(|_| EBADF)?;
            let sock = f.node.clone();
            if sock.as_socket().is_none() {
                return Err(ENOTSOCK);
            }
            // netlink_attachskb: EINVAL for another family; waits while the
            // socket's receive buffer is full.
            Some((
                crate::net::netlink::Charged::new(sock, NOTIFY_COOKIE_LEN)?,
                c,
            ))
        } else {
            None
        };
        Some((how, signo as u32, value, thread))
    } else {
        None
    };
    let (_f, n) = queue(fd)?;
    let q = n.as_any().downcast_ref::<Queue>().unwrap();
    let me = current();
    let pid = me.process.pid;
    let mut m = q.msgs.lock();
    match ev {
        None => {
            if m.notify.as_ref().is_some_and(|x| x.owner_pid == pid)
                && let Some(mut n) = m.notify.take()
            {
                drop(m);
                n.send_cookie(NOTIFY_REMOVED);
            }
        }
        Some((how, signo, value, thread)) => {
            if let Some(x) = &m.notify {
                if x.owner.strong_count() > 0 {
                    return Err(EBUSY);
                }
            }
            let old = m.notify.replace(Notify {
                owner: Arc::downgrade(&me.process),
                owner_pid: pid,
                how,
                signo,
                value,
                thread,
            });
            // A dead owner's registration: its charge is released outside
            // the queue's lock.
            drop(m);
            drop(old);
        }
    }
    Ok(0)
}

pub fn sys_mq_getsetattr(fd: i32, new: u64, old: u64) -> KResult<u64> {
    let set = if new != 0 {
        let v: [i64; 8] = uaccess::read(new)?;
        if v[0] as u32 & !O_NONBLOCK != 0 {
            return Err(EINVAL);
        }
        Some(v[0] as u32)
    } else {
        None
    };
    let (f, n) = queue(fd)?;
    let q = n.as_any().downcast_ref::<Queue>().unwrap();
    if old != 0 {
        let cur = q.msgs.lock().q.len() as i64;
        let v: [i64; 8] = [
            (f.flags() & O_NONBLOCK) as i64,
            q.maxmsg,
            q.msgsize,
            cur,
            0,
            0,
            0,
            0,
        ];
        uaccess::write(old, v)?;
    }
    if let Some(fl) = set {
        let o = f.flags();
        f.flags.store(
            (o & !O_NONBLOCK) | fl,
            core::sync::atomic::Ordering::Relaxed,
        );
    }
    Ok(0)
}

/// /proc/sys/fs/mqueue.
pub const SYSCTLS: [(&str, i64); 5] = [
    ("msg_max", MSG_MAX),
    ("msgsize_max", MSGSIZE_MAX),
    ("queues_max", QUEUES_MAX as i64),
    ("msg_default", MSG_MAX),
    ("msgsize_default", MSGSIZE_MAX),
];
