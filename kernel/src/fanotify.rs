//! Linux fanotify(7): filesystem-wide and per-inode event notification
//! (fanotify_init(2), fanotify_mark(2)).
use crate::errno::*;
use crate::fd::{
    File, O_ACCMODE, O_APPEND, O_CLOEXEC, O_DSYNC, O_LARGEFILE, O_NOATIME, O_NONBLOCK, O_RDONLY,
};
use crate::fs::{Kind, Node, POLL_READ, Stat, procfs_ino};
use crate::sync::SpinLock;
use crate::task::current;
use crate::task::wait::{WaitError, WaitQueue, wait_event};
use crate::uaccess;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

const FAN_CLOEXEC: u32 = 0x0000_0001;
const FAN_NONBLOCK: u32 = 0x0000_0002;
const FAN_CLASS_CONTENT: u32 = 0x0000_0004;
const FAN_CLASS_PRE_CONTENT: u32 = 0x0000_0008;
const FAN_UNLIMITED_QUEUE: u32 = 0x0000_0010;
const FAN_UNLIMITED_MARKS: u32 = 0x0000_0020;
const FAN_ENABLE_AUDIT: u32 = 0x0000_0040;
const FAN_REPORT_PIDFD: u32 = 0x0000_0080;
const FAN_REPORT_TID: u32 = 0x0000_0100;
const FAN_REPORT_FID: u32 = 0x0000_0200;
const FAN_REPORT_DIR_FID: u32 = 0x0000_0400;
const FAN_REPORT_NAME: u32 = 0x0000_0800;
const FAN_REPORT_TARGET_FID: u32 = 0x0000_1000;
const FAN_REPORT_FD_ERROR: u32 = 0x0000_2000;
const FAN_REPORT_MNT: u32 = 0x0000_4000;
const FID_BITS: u32 = FAN_REPORT_FID | FAN_REPORT_DIR_FID | FAN_REPORT_NAME | FAN_REPORT_TARGET_FID;
const CLASS_BITS: u32 = FAN_CLASS_CONTENT | FAN_CLASS_PRE_CONTENT;
/// FANOTIFY_ADMIN_INIT_FLAGS: not available to unprivileged groups.
const ADMIN_INIT_FLAGS: u32 = CLASS_BITS
    | FAN_REPORT_TID
    | FAN_REPORT_PIDFD
    | FAN_REPORT_FD_ERROR
    | FAN_UNLIMITED_QUEUE
    | FAN_UNLIMITED_MARKS;
const VALID_INIT_FLAGS: u32 =
    ADMIN_INIT_FLAGS | FAN_CLOEXEC | FAN_NONBLOCK | FID_BITS | FAN_REPORT_MNT | FAN_ENABLE_AUDIT;

const FAN_MARK_ADD: u32 = 0x0000_0001;
const FAN_MARK_REMOVE: u32 = 0x0000_0002;
const FAN_MARK_DONT_FOLLOW: u32 = 0x0000_0004;
const FAN_MARK_ONLYDIR: u32 = 0x0000_0008;
const FAN_MARK_MOUNT: u32 = 0x0000_0010;
const FAN_MARK_IGNORED_MASK: u32 = 0x0000_0020;
const FAN_MARK_IGNORED_SURV_MODIFY: u32 = 0x0000_0040;
const FAN_MARK_FLUSH: u32 = 0x0000_0080;
const FAN_MARK_FILESYSTEM: u32 = 0x0000_0100;
const FAN_MARK_IGNORE: u32 = 0x0000_0400;
const VALID_MARK_FLAGS: u32 = FAN_MARK_ADD
    | FAN_MARK_REMOVE
    | FAN_MARK_DONT_FOLLOW
    | FAN_MARK_ONLYDIR
    | FAN_MARK_MOUNT
    | FAN_MARK_IGNORED_MASK
    | FAN_MARK_IGNORED_SURV_MODIFY
    | FAN_MARK_FLUSH
    | FAN_MARK_FILESYSTEM
    | FAN_MARK_IGNORE;

const FAN_MODIFY: u64 = 0x0000_0002;
const FAN_EVENT_ON_CHILD: u64 = 0x0800_0000;
const FAN_ONDIR: u64 = 0x4000_0000;
const FAN_FS_ERROR: u64 = 0x0000_8000;
/// FANOTIFY_PATH_EVENTS: access, modify, close, open, open_exec.
const PATH_EVENTS: u64 = 0x1 | 0x2 | 0x8 | 0x10 | 0x20 | 0x1000;
/// FANOTIFY_INODE_EVENTS: attrib, moves, create, delete, *_self, rename.
const INODE_EVENTS: u64 = 0x4 | 0x40 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800 | 0x1000_0000;
/// FANOTIFY_MOUNT_EVENTS: FAN_MNT_ATTACH, FAN_MNT_DETACH.
const MOUNT_EVENTS: u64 = 0x0100_0000 | 0x0200_0000;
/// FANOTIFY_PERM_EVENTS: open/access/open_exec permission, pre-access.
const PERM_EVENTS: u64 = 0x1_0000 | 0x2_0000 | 0x4_0000 | 0x10_0000;
const EVENT_FLAGS: u64 = FAN_EVENT_ON_CHILD | FAN_ONDIR;
const VALID_MASK: u64 =
    PATH_EVENTS | INODE_EVENTS | MOUNT_EVENTS | FAN_FS_ERROR | PERM_EVENTS | EVENT_FLAGS;
const FAN_Q_OVERFLOW: u64 = 0x0000_4000;
const FANOTIFY_METADATA_VERSION: u8 = 3;
const METADATA_LEN: usize = 24;
const MAX_QUEUED: usize = 16384;
const FIONREAD: u32 = 0x541b;

// O_SYNC (0o4010000) in Linux.
const O_SYNC: u32 = 0o4010000;
const VALID_EVENT_F_FLAGS: u32 =
    O_ACCMODE | O_LARGEFILE | O_CLOEXEC | O_APPEND | O_DSYNC | O_NOATIME | O_NONBLOCK | O_SYNC;

type InodeKey = (u64, u64);

#[derive(Clone, Default)]
struct Mark {
    mask: u64,
    ignored: u64,
    surv_modify: bool,
    /// Set with FAN_MARK_IGNORE (fdinfo's mflags).
    ignore_flags: bool,
    /// Creation order: fdinfo lists marks newest first, as Linux.
    seq: u64,
    /// Mount marks: the mount's id; inode marks: the inode's fid.
    mnt: u64,
    fid: Option<(i32, Vec<u8>)>,
}

static MARK_SEQ: AtomicU64 = AtomicU64::new(0);

impl Mark {
    fn mflags(&self) -> u32 {
        (if self.surv_modify {
            FAN_MARK_IGNORED_SURV_MODIFY
        } else {
            0
        }) | if self.ignore_flags {
            FAN_MARK_IGNORE
        } else {
            0
        }
    }
}

struct FanEvent {
    mask: u64,
    key: InodeKey,
    node: Option<Arc<dyn Node>>,
    path: String,
    pid: i32,
}

#[derive(Default)]
struct FanState {
    inodes: BTreeMap<InodeKey, Mark>,
    mounts: BTreeMap<u64, Mark>,
    /// Filesystem marks, kept apart from mount marks (flushed separately).
    filesystems: BTreeMap<u64, Mark>,
    q: VecDeque<FanEvent>,
    overflowed: bool,
}

pub struct Fanotify {
    ino: u64,
    init_flags: u32,
    /// Created without CAP_SYS_ADMIN (FANOTIFY_UNPRIV).
    unpriv: bool,
    event_f_flags: u32,
    st: SpinLock<FanState>,
    wq: WaitQueue,
    head: crate::epoll::PollHead,
}

static ACTIVE: AtomicUsize = AtomicUsize::new(0);
static INSTANCES: SpinLock<Vec<Weak<Fanotify>>> = SpinLock::new(Vec::new());

impl Fanotify {
    fn unlimited_queue(&self) -> bool {
        self.init_flags & FAN_UNLIMITED_QUEUE != 0
    }

    /// Queue `ev`, and tell of it unless it only adds to the newest.
    fn push(&self, st: &mut FanState, ev: FanEvent) {
        if let Some(last) = st.q.back_mut()
            && last.node.is_some()
            && ev.node.is_some()
            && last.key == ev.key
            && last.pid == ev.pid
        {
            last.mask |= ev.mask;
            return;
        }
        if !self.unlimited_queue() && st.q.len() >= MAX_QUEUED {
            if !st.overflowed {
                st.overflowed = true;
                st.q.push_back(FanEvent {
                    mask: FAN_Q_OVERFLOW,
                    key: (0, 0),
                    node: None,
                    path: String::new(),
                    pid: 0,
                });
                self.changed();
            }
            return;
        }
        st.q.push_back(ev);
        self.changed();
    }

    fn changed(&self) {
        self.wq.wake_all();
        self.head.wake(0);
    }

    fn deliver_file(&self, f: &File, mask: u64, dir_key: Option<InodeKey>) {
        let s = f.node.stat();
        let k = (s.dev, s.ino);
        let is_dir = f.node.kind() == Kind::Dir;
        let mut st = self.st.lock();
        let mut matched = 0u64;
        let mut ignored = 0u64;

        let mut apply = |m: &mut Mark, child: bool| {
            if mask & FAN_MODIFY != 0 && !m.surv_modify {
                m.ignored = 0;
            }
            if child && m.mask & FAN_EVENT_ON_CHILD == 0 {
                return;
            }
            if is_dir && m.mask & FAN_ONDIR == 0 {
                return;
            }
            matched |= m.mask & mask;
            ignored |= m.ignored;
        };

        if let Some(m) = st.inodes.get_mut(&k) {
            apply(m, false);
        }
        if let Some(dk) = dir_key
            && let Some(m) = st.inodes.get_mut(&dk)
        {
            apply(m, true);
        }
        if let Some(m) = st.mounts.get_mut(&s.dev) {
            apply(m, false);
        }
        if let Some(m) = st.filesystems.get_mut(&s.dev) {
            apply(m, false);
        }

        let effective = matched & !ignored;
        if effective == 0 {
            return;
        }
        let me = current();
        let pid = if self.init_flags & FAN_REPORT_TID != 0 {
            crate::pidns::vnr(me.tid()) as i32
        } else {
            crate::pidns::vnr(me.process.pid) as i32
        };
        self.push(
            &mut st,
            FanEvent {
                mask: effective,
                key: k,
                node: Some(f.node.clone()),
                path: f.path.clone(),
                pid,
            },
        );
    }
}

/// Fast-path VFS event hook called from `inotify::file_event`.
pub fn file_event(f: &File, mask: u64) {
    if ACTIVE.load(Ordering::Relaxed) == 0 || f.nonotify || f.node.is_stream() {
        return;
    }
    let dir_key = f.dentry.lock().as_ref().map(|d| d.dir_key());
    let list: Vec<Arc<Fanotify>> = {
        let mut g = INSTANCES.lock();
        g.retain(|w| w.strong_count() > 0);
        g.iter().filter_map(|w| w.upgrade()).collect()
    };
    for inst in list {
        inst.deliver_file(f, mask, dir_key);
    }
}

impl Node for Fanotify {
    /// fanotify_show_fdinfo: the group's flags, then its marks, newest
    /// first.
    fn fdinfo(&self) -> String {
        let st = self.st.lock();
        let mut s = alloc::format!(
            "fanotify flags:{:x} event-flags:{:x}\n",
            self.init_flags,
            self.event_f_flags | O_LARGEFILE
        );
        let mut all: Vec<(u64, String)> = Vec::new();
        let tail = |m: &Mark| {
            alloc::format!(
                "mflags:{:x} mask:{:x} ignored_mask:{:x}",
                m.mflags(),
                m.mask,
                m.ignored
            )
        };
        for (&(dev, ino), m) in &st.inodes {
            let mut l = alloc::format!(
                "fanotify ino:{:x} sdev:{:x} {} ",
                ino,
                crate::fs::kdev(dev),
                tail(m)
            );
            if let Some((ty, fh)) = &m.fid {
                l += &alloc::format!(
                    "fhandle-bytes:{:x} fhandle-type:{:x} f_handle:",
                    fh.len(),
                    ty
                );
                for b in fh {
                    l += &alloc::format!("{:02x}", b);
                }
            }
            all.push((m.seq, l + "\n"));
        }
        for m in st.mounts.values() {
            all.push((
                m.seq,
                alloc::format!("fanotify mnt_id:{:x} {}\n", m.mnt, tail(m)),
            ));
        }
        for (&dev, m) in &st.filesystems {
            all.push((
                m.seq,
                alloc::format!("fanotify sdev:{:x} {}\n", crate::fs::kdev(dev), tail(m)),
            ));
        }
        all.sort_by_key(|x| core::cmp::Reverse(x.0));
        for (_, l) in all {
            s += &l;
        }
        s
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
    fn open(self: Arc<Self>, _flags: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn is_stream(&self) -> bool {
        true
    }
    fn read_at(&self, _off: u64, buf: &mut [u8], nb: bool) -> KResult<usize> {
        let mut drained = Vec::new();
        let r = wait_event(&[&self.wq], None, true, || {
            let mut st = self.st.lock();
            if st.q.is_empty() {
                return if nb { Some(Err(EAGAIN)) } else { None };
            }
            if buf.len() < METADATA_LEN {
                return Some(Err(EINVAL));
            }
            let max_ev = buf.len() / METADATA_LEN;
            while drained.len() < max_ev {
                let Some(ev) = st.q.pop_front() else {
                    break;
                };
                drained.push(ev);
            }
            if st.q.is_empty() {
                st.overflowed = false;
            }
            Some(Ok(()))
        });
        match r {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(WaitError::Interrupted) => return Err(ERESTARTSYS),
            Err(WaitError::TimedOut) => return Err(EAGAIN),
        }
        let mut written = 0usize;
        let cloexec = self.event_f_flags & O_CLOEXEC != 0;
        let fflags = self.event_f_flags & !O_CLOEXEC;
        for ev in drained {
            let fd = match ev.node {
                Some(node) => {
                    let file = File::new_nonotify(node, fflags, ev.path);
                    match crate::syscall::fs::install_fd(file, cloexec) {
                        Ok(n) => n as i32,
                        Err(_) => -1,
                    }
                }
                None => -1,
            };
            let dst = &mut buf[written..written + METADATA_LEN];
            dst.fill(0);
            dst[0..4].copy_from_slice(&(METADATA_LEN as u32).to_le_bytes());
            dst[4] = FANOTIFY_METADATA_VERSION;
            dst[6..8].copy_from_slice(&(METADATA_LEN as u16).to_le_bytes());
            dst[8..16].copy_from_slice(&ev.mask.to_le_bytes());
            dst[16..20].copy_from_slice(&fd.to_le_bytes());
            dst[20..24].copy_from_slice(&ev.pid.to_le_bytes());
            written += METADATA_LEN;
        }
        Ok(written)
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
        let n = (self.st.lock().q.len() * METADATA_LEN) as i32;
        uaccess::write(arg, n)?;
        Ok(0)
    }
    fn release(&self) {
        let mut st = self.st.lock();
        let removed = st.inodes.len() + st.mounts.len() + st.filesystems.len();
        st.inodes.clear();
        st.mounts.clear();
        st.filesystems.clear();
        if removed > 0 {
            ACTIVE.fetch_sub(removed, Ordering::Relaxed);
        }
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// fanotify_init(2): create a fanotify notification group.
pub fn sys_fanotify_init(flags: u32, event_f_flags: u32) -> KResult<u64> {
    use crate::task::cred::capable;
    // Unprivileged groups are limited to fid/mount-id notification groups.
    let unpriv = !capable(crate::ns::CAP_SYS_ADMIN);
    if unpriv && (flags & ADMIN_INIT_FLAGS != 0 || flags & (FID_BITS | FAN_REPORT_MNT) == 0) {
        return Err(EPERM);
    }
    if flags & !VALID_INIT_FLAGS != 0 {
        return Err(EINVAL);
    }
    if flags & FAN_ENABLE_AUDIT != 0 && !capable(29 /* CAP_AUDIT_WRITE */) {
        return Err(EPERM);
    }
    let class = flags & CLASS_BITS;
    let fid = flags & FID_BITS;
    let all_fid = FAN_REPORT_TARGET_FID | FAN_REPORT_NAME | FAN_REPORT_FID | FAN_REPORT_DIR_FID;
    if class == CLASS_BITS
        || event_f_flags & !VALID_EVENT_F_FLAGS != 0
        || event_f_flags & O_ACCMODE == O_ACCMODE
        || (fid != 0 && class != 0)
        || (fid & FAN_REPORT_NAME != 0 && fid & FAN_REPORT_DIR_FID == 0)
        || (fid & FAN_REPORT_TARGET_FID != 0 && fid != all_fid)
        || (flags & FAN_REPORT_PIDFD != 0 && flags & FAN_REPORT_TID != 0)
        || (flags & FAN_REPORT_MNT != 0
            && (class != 0 || flags & (FID_BITS | FAN_REPORT_FD_ERROR) != 0))
    {
        return Err(EINVAL);
    }
    let inst = Arc::new(Fanotify {
        ino: procfs_ino(),
        init_flags: flags,
        unpriv,
        event_f_flags,
        st: SpinLock::new(FanState::default()),
        wq: WaitQueue::new(),
        head: crate::epoll::PollHead::new(),
    });
    INSTANCES.lock().push(Arc::downgrade(&inst));
    let fflags = O_RDONLY
        | if flags & FAN_NONBLOCK != 0 {
            O_NONBLOCK
        } else {
            0
        };
    crate::syscall::fs::install_fd(
        File::new(inst, fflags, "anon_inode:[fanotify]".into()),
        flags & FAN_CLOEXEC != 0,
    )
}

/// An inode mark's fid, as exportfs_encode_fid: the filesystem's file
/// handle, else FILEID_INO64_GEN (inode number and generation 0).
fn fid(node: &Arc<dyn Node>) -> (i32, Vec<u8>) {
    node.file_handle().unwrap_or_else(|| {
        let mut b = node.stat().ino.to_le_bytes().to_vec();
        b.extend_from_slice(&0u32.to_le_bytes());
        (0x81, b)
    })
}

/// fanotify_mark(2): add, remove or flush marks on an inode or mount/filesystem.
pub fn sys_fanotify_mark(
    fanotify_fd: i32,
    flags: u32,
    mask: u64,
    dirfd: i32,
    pathname: u64,
) -> KResult<u64> {
    if flags & !VALID_MARK_FLAGS != 0 {
        return Err(EINVAL);
    }
    let actions = flags & (FAN_MARK_ADD | FAN_MARK_REMOVE | FAN_MARK_FLUSH);
    if actions.count_ones() != 1 {
        return Err(EINVAL);
    }
    if flags & FAN_MARK_IGNORED_MASK != 0 && flags & FAN_MARK_IGNORE != 0 {
        return Err(EINVAL);
    }
    let kind = flags & (FAN_MARK_MOUNT | FAN_MARK_FILESYSTEM);
    if kind == FAN_MARK_MOUNT | FAN_MARK_FILESYSTEM {
        return Err(EINVAL);
    }
    if mask & !VALID_MASK != 0 {
        return Err(EINVAL);
    }
    let f = crate::syscall::fs::io_file(fanotify_fd)?;
    let Some(fan) = f.node.as_any().downcast_ref::<Fanotify>() else {
        return Err(EINVAL);
    };
    if fan.unpriv && kind != 0 {
        return Err(EPERM);
    }

    if actions == FAN_MARK_FLUSH {
        let mut st = fan.st.lock();
        let map_len = |st: &mut FanState| match kind {
            FAN_MARK_MOUNT => core::mem::take(&mut st.mounts).len(),
            FAN_MARK_FILESYSTEM => core::mem::take(&mut st.filesystems).len(),
            _ => core::mem::take(&mut st.inodes).len(),
        };
        let removed = map_len(&mut st);
        if removed > 0 {
            ACTIVE.fetch_sub(removed, Ordering::Relaxed);
        }
        return Ok(0);
    }

    if mask == 0 {
        return Err(EINVAL);
    }
    let is_ignore = flags & (FAN_MARK_IGNORED_MASK | FAN_MARK_IGNORE) != 0;
    // Event flags have no effect in a legacy ignored mask.
    let check = if flags & FAN_MARK_IGNORED_MASK != 0 {
        mask & !EVENT_FLAGS
    } else {
        mask
    };
    let fid_mode = fan.init_flags & FID_BITS != 0;
    if check & PERM_EVENTS != 0 && fan.init_flags & CLASS_BITS == 0 {
        return Err(EINVAL);
    }
    if check & FAN_FS_ERROR != 0 && kind != FAN_MARK_FILESYSTEM {
        return Err(EINVAL);
    }
    // Inode events carry no path, so they need fid reporting, and cannot
    // be filtered by mount.
    if check & !(PATH_EVENTS | PERM_EVENTS | EVENT_FLAGS) != 0
        && (!fid_mode || kind == FAN_MARK_MOUNT)
    {
        return Err(EINVAL);
    }
    let (node, path) = if pathname == 0 {
        if dirfd == crate::syscall::fs::AT_FDCWD {
            let fs = current().fs();
            let fs = fs.lock();
            (fs.cwd.node.clone(), fs.cwd.path())
        } else {
            let f = crate::syscall::fs::io_file(dirfd)?;
            (f.node.clone(), f.cur_path())
        }
    } else {
        let p = uaccess::read_cstr(pathname, 4096)?;
        let follow = flags & FAN_MARK_DONT_FOLLOW == 0;
        let r = crate::syscall::fs::lookup_at(dirfd, &p, follow)?;
        (r.node, r.path)
    };
    if flags & FAN_MARK_ONLYDIR != 0 && node.kind() != Kind::Dir {
        return Err(ENOTDIR);
    }
    // Reporting fids needs file handles, which no Lynux filesystem
    // exports yet (as on a Linux filesystem without export operations).
    if fid_mode && actions == FAN_MARK_ADD {
        return Err(EOPNOTSUPP);
    }

    let s = node.stat();
    let surv = flags & FAN_MARK_IGNORED_SURV_MODIFY != 0;
    // As Linux: FAN_EVENT_ON_CHILD only stays on directory inode marks,
    // and a legacy ignored mask keeps no event flags.
    let mut mask = mask;
    if kind != 0 || node.kind() != Kind::Dir {
        mask &= !FAN_EVENT_ON_CHILD;
    }
    if flags & FAN_MARK_IGNORED_MASK != 0 {
        mask &= !EVENT_FLAGS;
    }
    let new_mark = || Mark {
        seq: MARK_SEQ.fetch_add(1, Ordering::Relaxed),
        ..Default::default()
    };
    let mut st = fan.st.lock();

    if kind != 0 {
        let marks = if kind == FAN_MARK_MOUNT {
            &mut st.mounts
        } else {
            &mut st.filesystems
        };
        if actions == FAN_MARK_ADD {
            let is_new = !marks.contains_key(&s.dev);
            let m = marks.entry(s.dev).or_insert_with(|| Mark {
                mnt: crate::fs::path::mount_entry_at(&path).id,
                ..new_mark()
            });
            if is_ignore {
                m.ignored |= mask;
                m.surv_modify |= surv;
                m.ignore_flags |= flags & FAN_MARK_IGNORE != 0;
            } else {
                m.mask |= mask;
            }
            if is_new {
                ACTIVE.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            let Some(m) = marks.get_mut(&s.dev) else {
                return Err(ENOENT);
            };
            if is_ignore {
                m.ignored &= !mask;
            } else {
                m.mask &= !mask;
            }
            if m.mask == 0 && m.ignored == 0 {
                marks.remove(&s.dev);
                ACTIVE.fetch_sub(1, Ordering::Relaxed);
            }
        }
    } else {
        let k = (s.dev, s.ino);
        if actions == FAN_MARK_ADD {
            let is_new = !st.inodes.contains_key(&k);
            let m = st.inodes.entry(k).or_insert_with(|| Mark {
                fid: Some(fid(&node)),
                ..new_mark()
            });
            if is_ignore {
                m.ignored |= mask;
                m.surv_modify |= surv;
                m.ignore_flags |= flags & FAN_MARK_IGNORE != 0;
            } else {
                m.mask |= mask;
            }
            if is_new {
                ACTIVE.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            let Some(m) = st.inodes.get_mut(&k) else {
                return Err(ENOENT);
            };
            if is_ignore {
                m.ignored &= !mask;
            } else {
                m.mask &= !mask;
            }
            if m.mask == 0 && m.ignored == 0 {
                st.inodes.remove(&k);
                ACTIVE.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
    Ok(0)
}
