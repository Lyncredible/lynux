//! Virtual filesystem layer.
pub mod acl;
pub mod attr;
pub mod binfmt_misc;
pub mod cpio;
pub mod ext2;
pub mod live;
pub mod locks;
pub mod path;
pub mod perm;
pub mod procfs;
pub mod sysfs;

static ANON_INO: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// Inode number for an anonymous object (socket, ...).
pub fn procfs_ino() -> u64 {
    ANON_INO.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}
pub mod tmpfs;

use crate::errno::*;
use crate::mm::frame::Page;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

pub const S_IFMT: u32 = 0o170000;

pub const FALLOC_FL_KEEP_SIZE: u32 = 0x01;
pub const FALLOC_FL_PUNCH_HOLE: u32 = 0x02;

pub const F_SEAL_SEAL: u32 = 0x01;
pub const F_SEAL_SHRINK: u32 = 0x02;
pub const F_SEAL_GROW: u32 = 0x04;
pub const F_SEAL_WRITE: u32 = 0x08;
pub const F_SEAL_FUTURE_WRITE: u32 = 0x10;
pub const F_SEAL_EXEC: u32 = 0x20;
pub const S_IFSOCK: u32 = 0o140000;
pub const S_IFLNK: u32 = 0o120000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFBLK: u32 = 0o060000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFIFO: u32 = 0o010000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    CharDev,
    BlockDev,
    Fifo,
    Socket,
}

impl Kind {
    pub fn from_mode(mode: u32) -> Kind {
        match mode & S_IFMT {
            S_IFDIR => Kind::Dir,
            S_IFLNK => Kind::Symlink,
            S_IFCHR => Kind::CharDev,
            S_IFBLK => Kind::BlockDev,
            S_IFIFO => Kind::Fifo,
            S_IFSOCK => Kind::Socket,
            _ => Kind::File,
        }
    }
    pub fn mode_bits(self) -> u32 {
        match self {
            Kind::File => S_IFREG,
            Kind::Dir => S_IFDIR,
            Kind::Symlink => S_IFLNK,
            Kind::CharDev => S_IFCHR,
            Kind::BlockDev => S_IFBLK,
            Kind::Fifo => S_IFIFO,
            Kind::Socket => S_IFSOCK,
        }
    }
    /// d_type for getdents64.
    pub fn dtype(self) -> u8 {
        match self {
            Kind::Fifo => 1,
            Kind::CharDev => 2,
            Kind::Dir => 4,
            Kind::BlockDev => 6,
            Kind::File => 8,
            Kind::Symlink => 10,
            Kind::Socket => 12,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Timespec {
    pub sec: i64,
    pub nsec: i64,
}

impl Timespec {
    pub fn now() -> Timespec {
        let ns = crate::arch::time::realtime_ns();
        Timespec {
            sec: (ns / 1_000_000_000) as i64,
            nsec: (ns % 1_000_000_000) as i64,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Stat {
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    pub size: u64,
    pub blocks: u64,
    pub atime: Timespec,
    pub mtime: Timespec,
    pub ctime: Timespec,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct StatFs {
    pub magic: u64,
    pub bsize: u64,
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub namelen: u64,
    pub flags: u64,
}

pub struct DirEntry {
    pub name: String,
    pub ino: u64,
    pub kind: Kind,
    /// Position in the directory's own order (getdents lists by cookie,
    /// then name); 0 everywhere: by name.
    pub cookie: u64,
}

pub const XATTR_CREATE: u32 = 1;
pub const XATTR_REPLACE: u32 = 2;

/// Apply a set with XATTR_CREATE/REPLACE semantics to an in-memory map.
pub fn xattr_map_set(
    m: &mut alloc::collections::BTreeMap<String, Vec<u8>>,
    name: &str,
    value: &[u8],
    flags: u32,
) -> KResult<()> {
    let exists = m.contains_key(name);
    if flags & XATTR_CREATE != 0 && exists {
        return Err(EEXIST);
    }
    if flags & XATTR_REPLACE != 0 && !exists {
        return Err(ENODATA);
    }
    m.insert(name.into(), value.to_vec());
    Ok(())
}

/// Poll event bits (same as Linux).
pub const POLLIN: u16 = 0x1;
pub const POLLPRI: u16 = 0x2;
pub const POLLOUT: u16 = 0x4;
pub const POLLERR: u16 = 0x8;
pub const POLLHUP: u16 = 0x10;
pub const POLLNVAL: u16 = 0x20;
pub const POLLRDNORM: u16 = 0x40;
pub const POLLWRNORM: u16 = 0x100;
pub const POLLRDBAND: u16 = 0x80;
pub const POLLWRBAND: u16 = 0x200;
pub const POLLRDHUP: u16 = 0x2000;
/// What Linux's drivers report for "can be read" and "can be written", and its
/// sockets for the latter.
pub const POLL_READ: u16 = POLLIN | POLLRDNORM;
pub const POLL_WRITE: u16 = POLLOUT | POLLWRNORM;
pub const POLL_SEND: u16 = POLL_WRITE | POLLWRBAND;

/// How often something changed that open files tell of by POLLPRI
/// (ns->event, ctl_table_poll).
pub struct Changes(core::sync::atomic::AtomicU64, crate::epoll::PollHead);

impl Changes {
    pub const fn new() -> Changes {
        Changes(
            core::sync::atomic::AtomicU64::new(0),
            crate::epoll::PollHead::new(),
        )
    }
    pub fn note(&self) {
        self.0.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        self.1.wake(POLLERR | POLLPRI);
    }
    /// Who polls files that tell of it.
    pub fn head(&self) -> &crate::epoll::PollHead {
        &self.1
    }
    pub fn get(&self) -> u64 {
        self.0.load(core::sync::atomic::Ordering::SeqCst)
    }
    /// Whether there was one since `seen`, for the poll that asks first.
    pub fn since(&self, seen: &core::sync::atomic::AtomicU64) -> bool {
        let now = self.get();
        seen.swap(now, core::sync::atomic::Ordering::SeqCst) != now
    }
}

/// What a syscall blocked on a file waits for (Node::wchan).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Wait {
    Read,
    Write,
    Accept,
}

/// A filesystem object: regular file, directory, device, pipe, socket...
/// Default methods return the error appropriate for an object lacking that capability.
#[allow(unused_variables)]
pub trait Node: Send + Sync {
    fn stat(&self) -> Stat;
    /// Creation time (statx STATX_BTIME), where the filesystem keeps one.
    fn btime(&self) -> Option<Timespec> {
        None
    }
    fn kind(&self) -> Kind {
        Kind::from_mode(self.stat().mode)
    }

    // ---- data ----
    /// `nonblock`: O_NONBLOCK on the open file.
    fn read_at(&self, off: u64, buf: &mut [u8], nonblock: bool) -> KResult<usize> {
        Err(EINVAL)
    }
    fn write_at(&self, off: u64, buf: &[u8], nonblock: bool) -> KResult<usize> {
        Err(EINVAL)
    }
    fn truncate(&self, len: u64) -> KResult<()> {
        Err(EINVAL)
    }
    /// fallocate(2) on a regular file, `mode` already validated (FALLOC_FL_*).
    /// Default: allocate only, growing the size unless KEEP_SIZE.
    fn fallocate(&self, mode: u32, off: u64, len: u64) -> KResult<()> {
        if mode & !FALLOC_FL_KEEP_SIZE != 0 {
            return Err(EOPNOTSUPP);
        }
        let end = off + len;
        if mode & FALLOC_FL_KEEP_SIZE == 0 && end > self.stat().size {
            self.truncate(end)?;
        }
        Ok(())
    }
    /// The fasync lists an O_ASYNC open file joins (keys for
    /// `fasync::kill`); empty: no signal-driven I/O, O_ASYNC does not stick.
    fn fasync_keys(&self) -> Vec<usize> {
        Vec::new()
    }
    /// For objects without event hooks (inet sockets): how much input is
    /// waiting; fasync signals POLL_IN when it grows (`fasync::recheck`).
    fn async_level(&self) -> crate::fasync::Level {
        crate::fasync::Level::Unmeasured
    }
    /// O_DIRECT may be set on an open file (FMODE_CAN_ODIRECT).
    fn can_odirect(&self) -> bool {
        false
    }
    /// File seals (memfd, shmem: F_ADD_SEALS/F_GET_SEALS); None where
    /// the filesystem has none (EINVAL).
    fn seals(&self) -> Option<&core::sync::atomic::AtomicU32> {
        None
    }
    /// A writable MAP_SHARED mapping of this file was created: its cached
    /// pages may change behind the filesystem's back.
    fn map_shared_writable(&self) {}
    /// Write cached data and metadata to stable storage (fsync/msync).
    fn fsync(&self) -> KResult<()> {
        Err(EINVAL)
    }
    /// Flush the filesystem containing this node.
    fn syncfs(&self) -> KResult<()> {
        Ok(())
    }
    /// Pages in [first, last] held in memory (cachestat): a regular file is
    /// resident unless its filesystem knows better; other nodes have none.
    fn cached_pages(&self, first: u64, last: u64) -> u64 {
        if self.kind() != Kind::File {
            return 0;
        }
        let n = self.stat().size.div_ceil(4096);
        if first >= n {
            0
        } else {
            last.min(n - 1) - first + 1
        }
    }
    /// st_size for the stat system calls, where working it out needs locks
    /// that the kernel's own users of `stat` may hold.
    fn shown_size(&self) -> Option<u64> {
        None
    }
    /// statfs(2) for the filesystem containing this node (None: tmpfs-like defaults).
    fn statfs(&self) -> Option<StatFs> {
        None
    }
    /// exportfs encode_fh: the file handle (type, bytes) of this node, None
    /// when its filesystem has no export operations.
    fn file_handle(&self) -> Option<(i32, Vec<u8>)> {
        None
    }
    /// A connectable file handle (EXPORT_FH_CONNECTABLE), also naming
    /// `parent` for a non-directory; None where the filesystem cannot
    /// decode one (no fh_to_parent).
    fn connectable_handle(&self, parent: Option<&dyn Node>) -> Option<(i32, Vec<u8>)> {
        let _ = parent;
        None
    }
    /// exportfs fh_to_dentry on this node's filesystem: the node a handle
    /// names (ESTALE when it names none).
    fn decode_handle(&self, ty: i32, fh: &[u8]) -> KResult<Arc<dyn Node>> {
        Err(ESTALE)
    }
    /// The furthest lseek may go (Linux's fixed_size_llseek), if limited.
    fn seek_max(&self) -> Option<u64> {
        None
    }
    /// End position for SEEK_END (block devices: device size, though st_size is 0).
    fn seek_end(&self) -> u64 {
        self.stat().size
    }
    /// SB_I_NOEXEC is a filesystem property, independent of MS_NOEXEC.
    fn sb_noexec(&self) -> bool {
        self.stat().dev == procfs::PROC_DEV
    }
    /// Whether a mapping at byte offset `off` may be made (mmap fails
    /// otherwise).
    fn mmap_check(&self, off: u64, len: u64) -> KResult<()> {
        let st = self.stat();
        if st.dev == procfs::PROC_DEV {
            return Err(procfs::mmap_error(self.as_any(), st.ino));
        }
        Ok(())
    }
    /// The node a new mapping holds instead of this one (None: this one),
    /// for files whose state depends on being mapped (rings freed or
    /// replaceable only once every mapping is gone).
    fn mmap_node(
        &self,
        off: u64,
        len: u64,
        prot: u32,
        shared: bool,
    ) -> KResult<Option<Arc<dyn Node>>> {
        let _ = (off, len, prot, shared);
        Ok(None)
    }
    /// Vma::vm flags a mapping of this node starts with (VM_DONTCOPY, ...).
    fn mmap_vm_flags(&self) -> u32 {
        0
    }
    /// The next byte of data from `off` on, or of a hole (lseek's SEEK_DATA
    /// and SEEK_HOLE); None: it is all data.
    fn seek_data(&self, _off: i64, _hole: bool) -> Option<KResult<u64>> {
        None
    }
    /// What tells whether two mappings are of the same file.
    fn map_key(&self) -> (usize, u64) {
        (self as *const Self as *const u8 as usize, 0)
    }
    /// Page `idx` of the file (allocated if needed). The reference is taken
    /// under the file's lock: it may be cut off at any time.
    fn get_page(&self, idx: u64) -> KResult<Page> {
        Err(ENODEV)
    }
    /// Positional writes (pwrite) are refused with ESPIPE, as for Linux
    /// seq_files that take writes (/proc/<pid>/uid_map).
    fn no_pwrite(&self) -> bool {
        false
    }
    /// A stream that still takes pread/pwrite, ignoring the offset
    /// (/dev/kmsg, as Linux char devices without nonseekable_open).
    fn pread_ok(&self) -> bool {
        false
    }
    /// True for stream-like nodes where the file offset is unused.
    fn is_stream(&self) -> bool {
        !matches!(
            self.kind(),
            Kind::File | Kind::Dir | Kind::Symlink | Kind::BlockDev
        )
    }
    /// `File::poll`, but for what depends on the open file. DEFAULT_POLLMASK.
    fn poll(&self) -> u16 {
        POLL_READ | POLL_WRITE
    }
    /// Whether `poll` uses up what it tells of.
    fn poll_takes(&self) -> bool {
        false
    }
    /// What tells of every change of `poll`, if anything does (poll_wait).
    fn poll_heads(&self, _f: &mut dyn FnMut(&crate::epoll::PollHead)) {}
    /// Whether Linux's file has a poll operation: else epoll refuses it
    /// (file_can_poll). `File::can_poll` knows about proc and sysfs.
    fn can_poll(&self) -> bool {
        self.is_stream()
    }
    fn ioctl(&self, cmd: u32, arg: u64) -> KResult<u64> {
        Err(ENOTTY)
    }
    /// Called when an open file referencing this node is closed for the last time.
    fn release(&self) {}
    /// Called on every close of a descriptor for it (Linux f_op->flush),
    /// in the closing task's context.
    fn flush(&self) {}
    /// Called when opened (devices can return a different node, e.g. /dev/tty).
    fn open(self: Arc<Self>, flags: u32) -> KResult<Arc<dyn Node>>;

    // ---- directories ----
    fn lookup(&self, name: &str) -> KResult<Arc<dyn Node>> {
        Err(ENOTDIR)
    }
    fn create(&self, name: &str, kind: Kind, mode: u32, rdev: u64) -> KResult<Arc<dyn Node>> {
        Err(ENOTDIR)
    }
    fn link(&self, name: &str, target: &Arc<dyn Node>) -> KResult<()> {
        Err(ENOTDIR)
    }
    fn unlink(&self, name: &str, dir: bool) -> KResult<()> {
        Err(ENOTDIR)
    }
    /// Move `name` from this directory to `newdir/newname`.
    fn rename(&self, name: &str, newdir: &Arc<dyn Node>, newname: &str) -> KResult<()> {
        Err(ENOTDIR)
    }
    /// Rename, leaving a whiteout (a 0:0 character device) in the old place:
    /// returned.
    fn rename_whiteout(
        &self,
        name: &str,
        newdir: &Arc<dyn Node>,
        newname: &str,
    ) -> KResult<Arc<dyn Node>> {
        Err(EINVAL)
    }
    /// Swap `name` here and `newdir/newname` (RENAME_EXCHANGE).
    fn exchange(&self, name: &str, newdir: &Arc<dyn Node>, newname: &str) -> KResult<()> {
        Err(EPERM)
    }
    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        Err(ENOTDIR)
    }
    fn symlink(&self, name: &str, target: &str) -> KResult<Arc<dyn Node>> {
        Err(ENOTDIR)
    }
    fn readlink(&self) -> KResult<String> {
        Err(EINVAL)
    }
    fn set_mode(&self, mode: u32) -> KResult<()> {
        Err(EPERM)
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> KResult<()> {
        Err(EPERM)
    }
    fn set_times(&self, atime: Option<Timespec>, mtime: Option<Timespec>) -> KResult<()> {
        Ok(())
    }
    /// Access, modification and change time, where the filesystem records
    /// accesses to this inode.
    fn access_times(&self) -> Option<[Timespec; 3]> {
        None
    }
    fn set_atime(&self, now: Timespec) {}
    // ---- extended attributes (full names, e.g. "user.foo") ----
    /// ENODATA if absent; EOPNOTSUPP if the filesystem has none.
    fn xattr_get(&self, name: &str) -> KResult<Vec<u8>> {
        Err(EOPNOTSUPP)
    }
    /// `flags`: XATTR_CREATE (1) / XATTR_REPLACE (2).
    fn xattr_set(&self, name: &str, value: &[u8], flags: u32) -> KResult<()> {
        Err(EOPNOTSUPP)
    }
    fn xattr_remove(&self, name: &str) -> KResult<()> {
        Err(EOPNOTSUPP)
    }
    fn xattr_list(&self) -> KResult<Vec<String>> {
        Err(EOPNOTSUPP)
    }
    /// O_TMPFILE: an unnamed regular file on this directory's filesystem
    /// (link count 0); `linkable` unless O_EXCL (linkat may name it).
    fn create_tmpfile(&self, mode: u32, linkable: bool) -> KResult<Arc<dyn Node>> {
        let _ = (mode, linkable);
        Err(EOPNOTSUPP)
    }
    /// The Linux function a task blocked in `w` on this file sleeps in
    /// (/proc/PID/wchan, stack), if known.
    fn wchan(&self, w: Wait) -> Option<&'static str> {
        let _ = w;
        None
    }
    /// What this directory shows may have ended while it was open: the error
    /// of any access to it (`enter`) or of stat, if there is one.
    fn held(&self, enter: bool) -> KResult<()> {
        let _ = enter;
        Ok(())
    }
    /// The calling process may access this node regardless of its mode.
    fn own_access(&self) -> bool {
        false
    }
    /// A sysctl: access follows its mode bits alone, root by the owner's
    /// (Linux's test_perm; no DAC override).
    fn sysctl_perm(&self) -> bool {
        false
    }
    /// The inode flags (FS_*_FL) in effect: immutable, append-only, ...
    fn inode_flags(&self) -> u32 {
        0
    }
    /// Whether the flags can be read and set (Linux i_op->fileattr_get).
    fn has_fileattr(&self) -> bool {
        false
    }
    /// Setting an extent size is accepted, without effect (ext4).
    fn ignores_extsize(&self) -> bool {
        false
    }
    /// Set the flags; EOPNOTSUPP for ones the filesystem doesn't keep.
    fn set_inode_flags(&self, _flags: u32) -> KResult<()> {
        Err(EOPNOTSUPP)
    }
    /// POSIX ACLs (system.posix_acl_*) are supported and enforced.
    fn posix_acl(&self) -> bool {
        false
    }
    /// Smallest valid read/write length (e.g. 8 for eventfd); shorter is EINVAL.
    fn io_min(&self) -> usize {
        0
    }
    /// Type-specific lines of /proc/PID/fdinfo/N.
    fn fdinfo(&self) -> String {
        String::new()
    }
    /// Socket operations, for socket nodes.
    fn as_socket(&self) -> Option<&dyn crate::net::socket::SocketOps> {
        None
    }
    /// "Magic" symlinks (/proc/PID/fd/N) resolve directly to an object.
    fn magic_link(&self) -> Option<MagicTarget> {
        None
    }
    /// A symlink that refuses to be followed (get_link's error).
    fn follow_error(&self) -> Option<Errno> {
        None
    }
    /// For downcasting (e.g. directories implemented by tmpfs).
    /// lseek handled by the node itself (Some), as /dev/kmsg.
    fn seek(&self, _off: i64, _whence: u32) -> Option<KResult<u64>> {
        None
    }
    fn as_any(&self) -> &dyn core::any::Any;
}

pub fn same_node(a: &Arc<dyn Node>, b: &Arc<dyn Node>) -> bool {
    let (sa, sb) = (a.stat(), b.stat());
    sa.dev == sb.dev && sa.ino == sb.ino
}

/// A user st_dev as the kernel's internal dev_t (major << 20 | minor), the
/// form fdinfo's `sdev:` shows.
pub fn kdev(dev: u64) -> u64 {
    let major = (dev >> 8) & 0xfff | (dev >> 32) & !0xfff;
    let minor = dev & 0xff | (dev >> 12) & !0xff;
    major << 20 | minor
}

/// A mapping of fixed frames (a ring buffer): it holds a reference to
/// each, and its owner sees it mapped while it is alive (VMAs, including
/// split and forked ones, hold it).
pub struct MappedPages {
    pages: Vec<u64>,
    /// The file page the first of `pages` is at.
    first: u64,
    st: Stat,
}

impl MappedPages {
    pub fn new(pages: &[u64], st: Stat) -> Arc<MappedPages> {
        Self::at(pages, st, 0)
    }
    /// The `i`th frame.
    pub fn page(&self, i: usize) -> u64 {
        self.pages[i]
    }
    pub fn at(pages: &[u64], st: Stat, first: u64) -> Arc<MappedPages> {
        for &p in pages {
            crate::mm::frame::incref(p);
        }
        Arc::new(MappedPages {
            pages: pages.to_vec(),
            first,
            st,
        })
    }
}

impl Drop for MappedPages {
    fn drop(&mut self) {
        for &p in &self.pages {
            crate::mm::frame::decref(p);
        }
    }
}

impl Node for MappedPages {
    fn stat(&self) -> Stat {
        self.st
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn get_page(&self, idx: u64) -> KResult<Page> {
        let i = idx.checked_sub(self.first).ok_or(EINVAL)?;
        self.pages
            .get(i as usize)
            .map(|&p| Page::of(p))
            .ok_or(EINVAL)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// What a magic link leads to: the object, its path and mount's flags.
pub type MagicTarget = (Arc<dyn Node>, String, Arc<path::MntFlags>);

/// Record an access of `node` (Linux touch_atime), as its mount's flags
/// (`mnt`, asked for only when they matter) say.
pub fn touch_atime(node: &dyn Node, mnt: impl FnOnce() -> u64) {
    let Some(times) = node.access_times() else {
        return;
    };
    let now = Timespec::now();
    let [a, m, c] = times.map(|t| (t.sec, t.nsec));
    // relatime_need_update: not newer than the others, or a day old.
    let due = m >= a || c >= a || now.sec - a.0 >= 86400;
    if !due && !path::attr_used(path::ATTR_STRICTATIME) || a == (now.sec, now.nsec) {
        return;
    }
    let f = mnt();
    if f & (path::ATTR_RDONLY | path::ATTR_NOATIME) != 0
        || f & path::ATTR_NODIRATIME != 0 && node.kind() == Kind::Dir
        || f & path::ATTR_STRICTATIME == 0 && !due
    {
        return;
    }
    node.set_atime(now);
}

/// For a device's open node that wraps the inode it was opened from:
/// chmod, chown and utimes through the fd change that inode, as on Linux.
#[macro_export]
macro_rules! forward_inode_attrs {
    () => {
        fn set_mode(&self, mode: u32) -> $crate::errno::KResult<()> {
            self.inode.set_mode(mode)
        }
        fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> $crate::errno::KResult<()> {
            self.inode.set_owner(uid, gid)
        }
        fn set_times(
            &self,
            atime: Option<$crate::fs::Timespec>,
            mtime: Option<$crate::fs::Timespec>,
        ) -> $crate::errno::KResult<()> {
            self.inode.set_times(atime, mtime)
        }
        fn btime(&self) -> Option<$crate::fs::Timespec> {
            self.inode.btime()
        }
    };
}
