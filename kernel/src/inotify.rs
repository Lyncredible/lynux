//! inotify(7). Watches are keyed by inode identity (dev, ino); VFS syscalls
//! report events through `self_event` / `dir_event` / `file_event`, which
//! return at once while no watch exists anywhere.
use crate::errno::*;
use crate::fs::*;
use crate::sync::SpinLock;
use crate::task::wait::{WaitQueue, wait_event};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

pub const IN_ACCESS: u32 = 0x1;
pub const IN_MODIFY: u32 = 0x2;
pub const IN_ATTRIB: u32 = 0x4;
pub const IN_CLOSE_WRITE: u32 = 0x8;
pub const IN_CLOSE_NOWRITE: u32 = 0x10;
pub const IN_OPEN: u32 = 0x20;
pub const IN_MOVED_FROM: u32 = 0x40;
pub const IN_MOVED_TO: u32 = 0x80;
pub const IN_CREATE: u32 = 0x100;
pub const IN_DELETE: u32 = 0x200;
pub const IN_DELETE_SELF: u32 = 0x400;
pub const IN_MOVE_SELF: u32 = 0x800;
pub const IN_Q_OVERFLOW: u32 = 0x4000;
pub const IN_IGNORED: u32 = 0x8000;
pub const IN_ONLYDIR: u32 = 0x0100_0000;
pub const IN_DONT_FOLLOW: u32 = 0x0200_0000;
pub const IN_EXCL_UNLINK: u32 = 0x0400_0000;
pub const IN_MASK_CREATE: u32 = 0x1000_0000;
pub const IN_MASK_ADD: u32 = 0x2000_0000;
pub const IN_ISDIR: u32 = 0x4000_0000;
pub const IN_ONESHOT: u32 = 0x8000_0000;
pub const IN_ALL_EVENTS: u32 = 0xfff;

const MAX_QUEUED: usize = 16384;
const FIONREAD: u32 = 0x541b;

type Key = (u64, u64);

fn key(n: &dyn Node) -> Key {
    let s = n.stat();
    (s.dev, s.ino)
}

/// Number of watches system-wide (fast path for the hooks).
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
/// Inode -> (instance, wd) watching it.
static WATCHES: SpinLock<BTreeMap<Key, Vec<(Weak<Inotify>, i32)>>> = SpinLock::new(BTreeMap::new());
static COOKIE: AtomicU32 = AtomicU32::new(1);

struct Watch {
    key: Key,
    mask: u32,
    /// The inode's file handle (type, bytes), for fdinfo.
    handle: Option<(i32, Vec<u8>)>,
}

#[derive(PartialEq, Eq)]
struct Event {
    wd: i32,
    mask: u32,
    cookie: u32,
    name: String,
}

impl Event {
    /// Record size: header plus the name NUL-padded to a 16-byte multiple.
    fn len(&self) -> usize {
        16 + if self.name.is_empty() {
            0
        } else {
            (self.name.len() + 1).next_multiple_of(16)
        }
    }
}

#[derive(Default)]
struct St {
    next_wd: i32,
    watches: BTreeMap<i32, Watch>,
    q: VecDeque<Event>,
    overflowed: bool,
}

pub struct Inotify {
    st: SpinLock<St>,
    wq: WaitQueue,
    head: crate::epoll::PollHead,
    ino: u64,
}

impl Inotify {
    pub fn new() -> Arc<Inotify> {
        Arc::new(Inotify {
            st: SpinLock::new(St {
                next_wd: 1,
                ..Default::default()
            }),
            wq: WaitQueue::new(),
            head: crate::epoll::PollHead::new(),
            ino: procfs_ino(),
        })
    }

    fn push(&self, st: &mut St, e: Event) {
        // Identical to the newest queued event: merged (as Linux does).
        if st.q.back() == Some(&e) {
            return;
        }
        if st.q.len() >= MAX_QUEUED {
            if !st.overflowed {
                st.overflowed = true;
                st.q.push_back(Event {
                    wd: -1,
                    mask: IN_Q_OVERFLOW,
                    cookie: 0,
                    name: String::new(),
                });
                self.changed();
            }
            return;
        }
        st.q.push_back(e);
        self.changed();
    }

    /// An event was queued.
    fn changed(&self) {
        self.wq.wake_all();
        self.head.wake(0);
        crate::fasync::kill(self as *const _ as usize, crate::fasync::POLL_IN);
    }

    pub fn add_watch(self: &Arc<Self>, node: &Arc<dyn Node>, mask: u32) -> KResult<i32> {
        if mask & IN_ALL_EVENTS == 0 || mask & IN_MASK_ADD != 0 && mask & IN_MASK_CREATE != 0 {
            return Err(EINVAL);
        }
        if mask & IN_ONLYDIR != 0 && node.kind() != Kind::Dir {
            return Err(ENOTDIR);
        }
        let k = key(&**node);
        let keep = IN_ALL_EVENTS | IN_ONESHOT | IN_EXCL_UNLINK;
        let mut w = WATCHES.lock();
        let mut st = self.st.lock();
        if let Some((&wd, x)) = st.watches.iter_mut().find(|(_, x)| x.key == k) {
            if mask & IN_MASK_CREATE != 0 {
                return Err(EEXIST);
            }
            x.mask = if mask & IN_MASK_ADD != 0 {
                x.mask | (mask & keep)
            } else {
                mask & keep
            };
            return Ok(wd);
        }
        let wd = st.next_wd;
        st.next_wd += 1;
        st.watches.insert(
            wd,
            Watch {
                key: k,
                mask: mask & keep,
                handle: node.file_handle(),
            },
        );
        w.entry(k).or_default().push((Arc::downgrade(self), wd));
        ACTIVE.fetch_add(1, Ordering::Relaxed);
        Ok(wd)
    }

    /// Remove watch `wd` and queue IN_IGNORED for it.
    pub fn rm_watch(&self, wd: i32) -> KResult<()> {
        let mut w = WATCHES.lock();
        let mut st = self.st.lock();
        let x = st.watches.remove(&wd).ok_or(EINVAL)?;
        unlink_global(&mut w, x.key, self, wd);
        self.push(
            &mut st,
            Event {
                wd,
                mask: IN_IGNORED,
                cookie: 0,
                name: String::new(),
            },
        );
        Ok(())
    }

    fn bytes(st: &St) -> usize {
        st.q.iter().map(Event::len).sum()
    }
}

fn unlink_global(
    w: &mut BTreeMap<Key, Vec<(Weak<Inotify>, i32)>>,
    k: Key,
    me: *const Inotify,
    wd: i32,
) {
    if let Some(v) = w.get_mut(&k) {
        let before = v.len();
        v.retain(|(i, d)| !(core::ptr::eq(i.as_ptr(), me) && *d == wd));
        ACTIVE.fetch_sub(before - v.len(), Ordering::Relaxed);
        if v.is_empty() {
            w.remove(&k);
        }
    }
}

impl Drop for Inotify {
    fn drop(&mut self) {
        let wds: Vec<(i32, Key)> = self
            .st
            .get_mut()
            .watches
            .iter()
            .map(|(&d, x)| (d, x.key))
            .collect();
        let mut w = WATCHES.lock();
        for (wd, k) in wds {
            unlink_global(&mut w, k, self, wd);
        }
    }
}

/// Deliver `mask` (an IN_* event, maybe | IN_ISDIR) for inode `k`.
/// `name` is set for events about a directory's child.
fn deliver(k: Key, mask: u32, cookie: u32, name: &str) {
    dn_deliver(k, mask);
    let mut w = WATCHES.lock();
    let Some(list) = w.get(&k) else {
        return;
    };
    let targets: Vec<(Arc<Inotify>, i32)> = list
        .iter()
        .filter_map(|(i, d)| Some((i.upgrade()?, *d)))
        .collect();
    let self_gone = name.is_empty() && mask & (IN_DELETE_SELF | IN_IGNORED) != 0;
    for (ino, wd) in targets {
        let mut st = ino.st.lock();
        let Some(x) = st.watches.get(&wd) else {
            continue;
        };
        let wmask = x.mask;
        let mut drop_watch = self_gone;
        if wmask & mask & IN_ALL_EVENTS != 0 {
            ino.push(
                &mut st,
                Event {
                    wd,
                    mask,
                    cookie,
                    name: name.into(),
                },
            );
            drop_watch |= wmask & IN_ONESHOT != 0;
        }
        if drop_watch {
            st.watches.remove(&wd);
            ino.push(
                &mut st,
                Event {
                    wd,
                    mask: IN_IGNORED,
                    cookie: 0,
                    name: String::new(),
                },
            );
            drop(st);
            unlink_global(&mut w, k, Arc::as_ptr(&ino), wd);
        }
    }
}

fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed) != 0
}

fn isdir(n: &dyn Node) -> u32 {
    if n.kind() == Kind::Dir { IN_ISDIR } else { 0 }
}

/// Event on `n` itself.
pub fn self_event(n: &dyn Node, mask: u32) {
    if active() {
        deliver(key(n), mask | isdir(n), 0, "");
    }
}

/// Event on `child` (named `name`) of directory `dir`: reported to watches
/// on `dir` with the name, and (except create/delete/move) on `child`.
pub fn dir_event(dir: &dyn Node, name: &str, child: Option<&dyn Node>, mask: u32, cookie: u32) {
    if !active() {
        return;
    }
    let d = child.map_or(0, isdir);
    deliver(key(dir), mask | d, cookie, name);
    if let Some(c) = child {
        if mask & (IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO) == 0 {
            deliver(key(c), mask | d, 0, "");
        }
    }
}

/// The directory entry an open file was opened through (Linux's dentry,
/// reduced to what inotify needs). Opens of the same entry share one;
/// rename moves it, so descriptors follow their own entry, and hard links
/// stay distinct.
pub struct Dentry {
    /// (directory, name, inode).
    at: SpinLock<(Key, String, Key)>,
}

impl Dentry {
    pub fn dir_key(&self) -> (u64, u64) {
        self.at.lock().0
    }
}

/// Live entries by (directory, name, inode).
static DENTRIES: SpinLock<BTreeMap<(Key, String, Key), Weak<Dentry>>> =
    SpinLock::new(BTreeMap::new());

fn last_comp(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or("")
}

/// File `n` opened through entry `path` of directory `dir`.
pub fn opened(n: &dyn Node, dir: Option<&dyn Node>, path: &str) -> Option<Arc<Dentry>> {
    let (dir, name) = (dir?, last_comp(path));
    if name.is_empty() || n.is_stream() {
        return None;
    }
    let k = (key(dir), String::from(name), key(n));
    let mut t = DENTRIES.lock();
    if let Some(d) = t.get(&k).and_then(Weak::upgrade) {
        return Some(d);
    }
    let d = Arc::new(Dentry {
        at: SpinLock::new(k.clone()),
    });
    t.insert(k, Arc::downgrade(&d));
    Some(d)
}

/// An open file's reference to `d` is going away.
pub fn release(d: Arc<Dentry>) {
    let mut t = DENTRIES.lock();
    if Arc::strong_count(&d) == 1 {
        let k = d.at.lock().clone();
        if t.get(&k)
            .is_some_and(|w| core::ptr::eq(w.as_ptr(), Arc::as_ptr(&d)))
        {
            t.remove(&k);
        }
    }
}

/// Entry `dir/name` (inode `n`) was removed (unlink, or replaced by a
/// rename): later opens of a new entry with that name get a fresh one;
/// descriptors already holding it keep it.
pub fn unhash(dir: &dyn Node, name: &str, n: &dyn Node) {
    DENTRIES
        .lock()
        .remove(&(key(dir), String::from(name), key(n)));
}

/// Entry `odir/oname` (inode `n`) was renamed to `ndir/nname`.
pub fn moved(n: &dyn Node, odir: &dyn Node, oname: &str, ndir: &dyn Node, nname: &str) {
    let ok = (key(odir), String::from(oname), key(n));
    let mut t = DENTRIES.lock();
    if let Some(d) = t.remove(&ok).and_then(|w| w.upgrade()) {
        let nk = (key(ndir), String::from(nname), key(n));
        *d.at.lock() = nk.clone();
        t.insert(nk, Arc::downgrade(&d));
    }
}

/// Event on an open file: its own watches and those of the directory it
/// was opened through (wherever that entry has moved since).
pub fn file_event(f: &crate::fd::File, mask: u32) {
    crate::fanotify::file_event(f, mask as u64);
    if !active() {
        return;
    }
    let n = &*f.node;
    let d = isdir(n);
    deliver(key(n), mask | d, 0, "");
    let entry = f.dentry.lock().as_ref().map(|e| e.at.lock().clone());
    if let Some((dir, name, _)) = entry {
        deliver(dir, mask | d, 0, &name);
    }
}

/// Event on `n`, reached as entry `path` of `dir` (path-based syscalls).
pub fn entry_event(dir: Option<&dyn Node>, path: &str, n: &dyn Node, mask: u32) {
    if !active() {
        return;
    }
    let d = isdir(n);
    deliver(key(n), mask | d, 0, "");
    let name = last_comp(path);
    if let Some(dir) = dir.filter(|_| !name.is_empty()) {
        deliver(key(dir), mask | d, 0, name);
    }
}

/// Inode `n` lost a link: IN_ATTRIB, then IN_DELETE_SELF if nothing holds
/// it any more (no links and only `refs` references).
pub fn unlinked(n: &Arc<dyn Node>, refs: usize) {
    if !active() {
        return;
    }
    let st = n.stat();
    if n.kind() != Kind::Dir {
        self_event(&**n, IN_ATTRIB); // link count changed
    }
    if (st.nlink == 0 || n.kind() == Kind::Dir) && Arc::strong_count(n) <= refs {
        self_event(&**n, IN_DELETE_SELF);
    }
}

pub fn cookie() -> u32 {
    COOKIE.fetch_add(1, Ordering::Relaxed)
}

impl Node for Inotify {
    fn fasync_keys(&self) -> Vec<usize> {
        alloc::vec![self as *const _ as usize]
    }
    fn wchan(&self, w: crate::fs::Wait) -> Option<&'static str> {
        (w == crate::fs::Wait::Read).then_some("wait_woken")
    }
    fn fdinfo(&self) -> String {
        let st = self.st.lock();
        let mut out = String::new();
        for (wd, w) in &st.watches {
            out += &alloc::format!(
                "inotify wd:{:x} ino:{:x} sdev:{:x} mask:{:x} ignored_mask:0",
                wd,
                w.key.1,
                crate::fs::kdev(w.key.0),
                w.mask & (IN_ALL_EVENTS | IN_EXCL_UNLINK | IN_ONESHOT)
            );
            if let Some((ty, h)) = &w.handle {
                out += &alloc::format!(
                    " fhandle-bytes:{:x} fhandle-type:{:x} f_handle:",
                    h.len(),
                    ty
                );
                for b in h {
                    out += &alloc::format!("{b:02x}");
                }
            }
            out.push('\n');
        }
        out
    }
    fn stat(&self) -> Stat {
        Stat {
            dev: 10,
            ino: self.ino,
            mode: 0o600,
            nlink: 1,
            ..Default::default()
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn is_stream(&self) -> bool {
        true
    }
    fn read_at(&self, _off: u64, buf: &mut [u8], nb: bool) -> KResult<usize> {
        let r = wait_event(&[&self.wq], None, true, || {
            let mut st = self.st.lock();
            let Some(first) = st.q.front().map(Event::len) else {
                return if nb { Some(Err(EAGAIN)) } else { None };
            };
            if first > buf.len() {
                return Some(Err(EINVAL));
            }
            let mut n = 0;
            while let Some(e) = st.q.front() {
                let l = e.len();
                if n + l > buf.len() {
                    break;
                }
                let r = &mut buf[n..n + l];
                r.fill(0);
                r[0..4].copy_from_slice(&e.wd.to_le_bytes());
                r[4..8].copy_from_slice(&e.mask.to_le_bytes());
                r[8..12].copy_from_slice(&e.cookie.to_le_bytes());
                r[12..16].copy_from_slice(&((l - 16) as u32).to_le_bytes());
                r[16..16 + e.name.len()].copy_from_slice(e.name.as_bytes());
                n += l;
                st.q.pop_front();
            }
            if st.q.is_empty() {
                st.overflowed = false;
            }
            Some(Ok(n))
        });
        r.unwrap_or(Err(ERESTARTSYS))
    }
    fn poll_heads(&self, f: &mut dyn FnMut(&crate::epoll::PollHead)) {
        f(&self.head)
    }
    fn poll(&self) -> u16 {
        if self.st.lock().q.is_empty() {
            0
        } else {
            POLL_READ
        }
    }
    fn ioctl(&self, cmd: u32, arg: u64) -> KResult<u64> {
        if cmd != FIONREAD {
            return Err(ENOTTY);
        }
        let n = Self::bytes(&self.st.lock()) as i32;
        crate::uaccess::write(arg, n)?;
        Ok(0)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

// dnotify (F_NOTIFY): directory watches that signal their descriptor's
// owner (POLL_MSG), as Linux fs/notify/dnotify.

/// /proc/sys/fs/dir-notify-enable.
pub static DIR_NOTIFY_ENABLE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

const DN_ACCESS: u32 = 0x1;
const DN_MODIFY: u32 = 0x2;
const DN_CREATE: u32 = 0x4;
const DN_DELETE: u32 = 0x8;
const DN_RENAME: u32 = 0x10;
const DN_ATTRIB: u32 = 0x20;
const DN_MULTISHOT: u32 = 0x8000_0000;
/// fsnotify's FS_RENAME (no inotify equivalent): see `renamed`.
const FS_RENAME: u32 = 0x1000_0000;

/// One descriptor's watch: by fd table and open file, as dnotify_struct.
struct Dn {
    table: usize,
    file: Weak<crate::fd::File>,
    fd: i32,
    /// fsnotify events, and DN_MULTISHOT.
    mask: u32,
}

static DNOTIFY: SpinLock<BTreeMap<Key, Vec<Dn>>> = SpinLock::new(BTreeMap::new());

/// convert_arg: DN_* to fsnotify events.
fn dn_mask(arg: u32) -> u32 {
    let mut m = arg & DN_MULTISHOT;
    let map = [
        (DN_ACCESS, IN_ACCESS),
        (DN_MODIFY, IN_MODIFY),
        (DN_CREATE, IN_CREATE | IN_MOVED_TO),
        (DN_DELETE, IN_DELETE | IN_MOVED_FROM),
        (DN_RENAME, FS_RENAME),
        (DN_ATTRIB, IN_ATTRIB),
    ];
    for (d, f) in map {
        if arg & d != 0 {
            m |= f;
        }
    }
    m
}

fn file_ptr(f: &crate::fd::File) -> *const crate::fd::File {
    f as *const _
}

/// F_NOTIFY on descriptor `fd` (of fd table `table`): add `arg`'s events
/// to its watch; no events removes it.
pub fn dnotify(f: &Arc<crate::fd::File>, fd: i32, table: usize, arg: u32) -> KResult<u64> {
    if DIR_NOTIFY_ENABLE.load(Ordering::Relaxed) == 0 {
        return Err(EINVAL);
    }
    if arg & !DN_MULTISHOT == 0 {
        dnotify_flush(table, f);
        return Ok(0);
    }
    if f.node.kind() != Kind::Dir {
        return Err(ENOTDIR);
    }
    let k = key(&*f.node);
    let mask = dn_mask(arg);
    {
        let mut d = DNOTIFY.lock();
        let list = d.entry(k).or_default();
        if let Some(x) = list
            .iter_mut()
            .find(|x| x.table == table && x.file.as_ptr() == file_ptr(f))
        {
            x.fd = fd;
            x.mask |= mask;
        } else {
            list.push(Dn {
                table,
                file: Arc::downgrade(f),
                fd,
                mask,
            });
            ACTIVE.fetch_add(1, Ordering::Relaxed);
        }
    }
    crate::fasync::own_default(f);
    Ok(0)
}

/// filp_close: a descriptor of `f` in fd table `table` was closed.
pub fn dnotify_flush(table: usize, f: &crate::fd::File) {
    let mut d = DNOTIFY.lock();
    if d.is_empty() || f.node.kind() != Kind::Dir {
        return;
    }
    let k = key(&*f.node);
    if let Some(list) = d.get_mut(&k) {
        let n = list.len();
        list.retain(|x| !(x.table == table && x.file.as_ptr() == file_ptr(f)));
        ACTIVE.fetch_sub(n - list.len(), Ordering::Relaxed);
        if list.is_empty() {
            d.remove(&k);
        }
    }
}

/// dnotify_handle_event: signal each watch of directory `k` wanting an
/// event in `mask`; one-shot watches go.
fn dn_deliver(k: Key, mask: u32) {
    let mut fire = Vec::new();
    {
        let mut d = DNOTIFY.lock();
        let Some(list) = d.get_mut(&k) else {
            return;
        };
        let n = list.len();
        list.retain(|x| {
            if x.mask & mask & !DN_MULTISHOT == 0 {
                return x.file.strong_count() > 0;
            }
            fire.push((x.file.clone(), x.fd));
            x.mask & DN_MULTISHOT != 0 && x.file.strong_count() > 0
        });
        ACTIVE.fetch_sub(n - list.len(), Ordering::Relaxed);
        if list.is_empty() {
            d.remove(&k);
        }
    }
    for (f, fd) in fire {
        if let Some(f) = f.upgrade() {
            crate::fasync::send_sigio(&f, fd, crate::fasync::POLL_MSG);
        }
    }
}

/// fsnotify_move's FS_RENAME: to the old directory, and the new one if
/// different (dnotify's DN_RENAME).
pub fn renamed(odir: &dyn Node, ndir: &dyn Node) {
    if !active() {
        return;
    }
    let (o, n) = (key(odir), key(ndir));
    dn_deliver(o, FS_RENAME);
    if n != o {
        dn_deliver(n, FS_RENAME);
    }
}
