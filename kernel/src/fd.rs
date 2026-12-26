//! Open files and per-process descriptor tables.
use crate::errno::*;
use crate::fs::{Kind, Node, POLLERR, POLLPRI, Stat, procfs};
use crate::sync::SpinLock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

pub const O_RDONLY: u32 = 0;
pub const O_WRONLY: u32 = 1;
pub const O_RDWR: u32 = 2;
pub const O_ACCMODE: u32 = 3;
pub const O_CREAT: u32 = 0o100;
pub const O_EXCL: u32 = 0o200;
pub const O_NOCTTY: u32 = 0o400;
pub const O_TRUNC: u32 = 0o1000;
pub const O_APPEND: u32 = 0o2000;
pub const O_NONBLOCK: u32 = 0o4000;
pub const O_DSYNC: u32 = 0o10000;
pub const O_ASYNC: u32 = 0o20000;
pub const O_DIRECT: u32 = 0o40000;
pub const O_LARGEFILE: u32 = 0o100000;
pub const O_DIRECTORY: u32 = 0o200000;
pub const O_NOFOLLOW: u32 = 0o400000;
pub const O_NOATIME: u32 = 0o1000000;
pub const O_CLOEXEC: u32 = 0o2000000;
pub const O_PATH: u32 = 0o10000000;
pub const O_TMPFILE: u32 = 0o20000000;

pub struct File {
    pub node: Arc<dyn Node>,
    pub pos: SpinLock<u64>,
    pub flags: AtomicU32,
    /// Canonical path at open time ("" for anonymous objects).
    pub path: String,
    /// The path now (renames), and whether its entry is gone.
    pub live: Option<Arc<crate::fs::live::LivePath>>,
    /// Directory iteration cursor: (cookie, name) last returned by getdents.
    pub dir_cursor: SpinLock<Option<(u64, String)>>,
    /// Directory entry it was opened through (inotify).
    pub dentry: SpinLock<Option<Arc<crate::inotify::Dentry>>>,
    /// Suppress fanotify events on this fd (Linux FMODE_NONOTIFY, for fanotify event fds).
    pub nonotify: bool,
    /// Landlock rights denied when it was opened (truncate, device ioctls).
    pub landlock_denied: core::sync::atomic::AtomicU64,
    /// F_SETOWN/F_SETSIG owner (signal-driven I/O).
    pub fown: SpinLock<crate::fasync::Fown>,
    /// The open created the file (F_CREATED_QUERY).
    pub created: core::sync::atomic::AtomicBool,
    /// It was read, at whatever offset (kernfs_open_file.event).
    was_read: core::sync::atomic::AtomicBool,
}

/// Open file descriptions (fs.file-nr's first field, Linux nr_files).
pub static NR_FILES: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

impl File {
    /// An attribute of sysfs (kernfs; a cgroup's file knows itself).
    fn is_sysfs(&self) -> bool {
        const SYSFS_MAGIC: u64 = 0x6265_6572;
        // The kind first: statfs may be slow.
        self.node.kind() == Kind::File && self.node.statfs().is_some_and(|s| s.magic == SYSFS_MAGIC)
    }

    /// What it is ready for, and what else poll(2) tells.
    pub fn poll(&self) -> u16 {
        let m = self.node.poll();
        // Changed since it was read (kernfs_generic_poll): never read is.
        if !self.node.is_stream()
            && !self.was_read.load(core::sync::atomic::Ordering::Relaxed)
            && self.is_sysfs()
        {
            return m | POLLERR | POLLPRI;
        }
        m
    }

    /// `Node::poll_heads`.
    pub fn poll_heads(&self, f: &mut dyn FnMut(&crate::epoll::PollHead)) {
        self.node.poll_heads(f)
    }

    /// Whether epoll takes it (file_can_poll).
    pub fn can_poll(&self) -> bool {
        let proc = |st: Stat| st.dev == procfs::PROC_DEV && !procfs::is_pid_ino(st.ino);
        self.node.can_poll()
            || self.node.kind() == Kind::File && proc(self.node.stat())
            || self.is_sysfs()
    }
}

impl Drop for File {
    fn drop(&mut self) {
        NR_FILES.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
        crate::fs::locks::file_closed(self);
        crate::fs::path::writer_closed(self as *const File as usize);
        use crate::inotify::*;
        if !self.node.is_stream() {
            if self.flags() & O_PATH == 0 {
                let m = if self.writable() {
                    IN_CLOSE_WRITE
                } else {
                    IN_CLOSE_NOWRITE
                };
                file_event(self, m);
            }
            if let Some(d) = self.dentry.get_mut().take() {
                release(d);
            }
            // Last reference to an unlinked inode (O_PATH ones included).
            if self.node.stat().nlink == 0 && Arc::strong_count(&self.node) == 1 {
                self_event(&*self.node, IN_DELETE_SELF);
            }
        }
        self.node.release();
    }
}

impl File {
    /// The path now (following renames).
    pub fn cur_path(&self) -> String {
        self.live
            .as_ref()
            .map_or_else(|| self.path.clone(), |l| l.get())
    }

    /// The flags of the mount it was opened on.
    pub fn mnt(&self) -> Arc<crate::fs::path::MntFlags> {
        match &self.live {
            Some(l) => l.mnt(),
            None => crate::fs::path::MntFlags::internal(),
        }
    }

    /// Record a read in the access time, unless O_NOATIME.
    pub fn accessed(&self) {
        if self.flags() & O_NOATIME == 0 {
            crate::fs::touch_atime(&*self.node, || self.mnt().get());
        }
    }

    /// Its entry was removed (unlink, rmdir, renamed over).
    pub fn unlinked(&self) -> bool {
        self.live.as_ref().is_some_and(|l| l.deleted())
    }

    pub fn new(node: Arc<dyn Node>, flags: u32, path: String) -> Arc<File> {
        Self::make(node, flags, path, None, false)
    }
    /// A file on the mount of `mnt`.
    pub fn new_on(
        node: Arc<dyn Node>,
        flags: u32,
        path: String,
        mnt: Arc<crate::fs::path::MntFlags>,
    ) -> Arc<File> {
        Self::make(node, flags, path, Some(mnt), false)
    }
    pub fn new_nonotify(node: Arc<dyn Node>, flags: u32, path: String) -> Arc<File> {
        Self::make(node, flags, path, None, true)
    }
    fn make(
        node: Arc<dyn Node>,
        flags: u32,
        path: String,
        mnt: Option<Arc<crate::fs::path::MntFlags>>,
        nonotify: bool,
    ) -> Arc<File> {
        use crate::fs::live::LivePath;
        let live = path.starts_with('/').then(|| match mnt {
            Some(m) => LivePath::new_on(path.clone(), m),
            None => LivePath::new(path.clone()),
        });
        let f = Arc::new(File {
            node,
            pos: SpinLock::new(0),
            flags: AtomicU32::new(flags & !O_CLOEXEC),
            path,
            live,
            dir_cursor: SpinLock::new(None),
            dentry: SpinLock::new(None),
            landlock_denied: core::sync::atomic::AtomicU64::new(0),
            fown: SpinLock::new(crate::fasync::Fown::default()),
            created: core::sync::atomic::AtomicBool::new(false),
            was_read: core::sync::atomic::AtomicBool::new(false),
            nonotify,
        });
        crate::fs::locks::file_opened(&f);
        f.track_writer();
        NR_FILES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        f
    }
    pub fn flags(&self) -> u32 {
        self.flags.load(Ordering::Relaxed)
    }
    pub fn readable(&self) -> bool {
        self.flags() & O_PATH == 0 && self.flags() & O_ACCMODE != O_WRONLY
    }
    /// Count a regular file open for writing against its mount and
    /// superblock, which then can't be made read-only (EBUSY).
    fn track_writer(&self) {
        if self.writable() && self.node.kind() == crate::fs::Kind::File {
            let key = self as *const File as usize;
            crate::fs::path::writer_opened(key, &self.path, self.mnt().dev());
        }
    }
    pub fn writable(&self) -> bool {
        self.flags() & O_PATH == 0 && self.flags() & O_ACCMODE != O_RDONLY
    }
    pub fn nonblock(&self) -> bool {
        self.flags() & O_NONBLOCK != 0
            || crate::task::current()
                .nowait
                .load(core::sync::atomic::Ordering::Relaxed)
    }

    pub fn read(&self, buf: &mut [u8]) -> KResult<usize> {
        self.read_end(buf).map(|r| r.0)
    }

    /// Read, and tell the position after it.
    pub fn read_end(&self, buf: &mut [u8]) -> KResult<(usize, u64)> {
        if !self.readable() {
            return Err(EBADF);
        }
        if self.node.is_stream() {
            return Ok((self.node.read_at(0, buf, self.nonblock())?, 0));
        }
        let mut pos = self.pos.lock();
        let n = self.read_at(*pos, buf, self.nonblock())?;
        *pos += n as u64;
        Ok((n, *pos))
    }

    /// Read at `off`, wherever the file's position is.
    pub fn read_at(&self, off: u64, buf: &mut [u8], nb: bool) -> KResult<usize> {
        let n = self.node.read_at(off, buf, nb)?;
        self.was_read
            .store(true, core::sync::atomic::Ordering::Relaxed);
        Ok(n)
    }

    pub fn write(&self, buf: &[u8]) -> KResult<usize> {
        if !self.writable() {
            return Err(EBADF);
        }
        if self.node.is_stream() {
            return self.node.write_at(0, buf, self.nonblock());
        }
        let mut pos = self.pos.lock();
        if self.flags() & O_APPEND != 0 {
            *pos = self.node.stat().size;
        }
        let n = self.node.write_at(*pos, buf, self.nonblock())?;
        *pos += n as u64;
        Ok(n)
    }
}

#[derive(Clone)]
pub struct FdEntry {
    pub file: Arc<File>,
    pub cloexec: bool,
}

#[derive(Clone, Default)]
pub struct FdTable {
    pub fds: Vec<Option<FdEntry>>,
    /// Descriptors taken but not yet installed (Linux get_unused_fd_flags).
    reserved: Reserved,
}

/// A copy of a table holds no reservations (Linux dup_fd clears them).
#[derive(Default)]
struct Reserved(Vec<usize>);

impl Clone for Reserved {
    fn clone(&self) -> Self {
        Reserved(Vec::new())
    }
}

pub const MAX_FDS: usize = 65536;

impl Drop for FdTable {
    /// Its POSIX locks go with it (process exit).
    fn drop(&mut self) {
        let o = self.owner();
        for e in self.fds.iter().flatten() {
            crate::fs::locks::posix_close(o, &e.file);
        }
    }
}

impl FdTable {
    /// The POSIX lock owner identity (Linux's files_struct).
    pub fn owner(&self) -> usize {
        self as *const FdTable as usize
    }

    pub fn get(&self, fd: i32) -> KResult<Arc<File>> {
        if fd < 0 {
            return Err(EBADF);
        }
        self.fds
            .get(fd as usize)
            .and_then(|e| e.as_ref())
            .map(|e| e.file.clone())
            .ok_or(EBADF)
    }

    pub fn entry_mut(&mut self, fd: i32) -> KResult<&mut FdEntry> {
        if fd < 0 {
            return Err(EBADF);
        }
        self.fds
            .get_mut(fd as usize)
            .and_then(|e| e.as_mut())
            .ok_or(EBADF)
    }

    /// Lowest free descriptor >= `min`.
    pub fn alloc(
        &mut self,
        file: Arc<File>,
        cloexec: bool,
        min: usize,
        limit: usize,
    ) -> KResult<i32> {
        let i = self.free(min, limit)?;
        self.set(i as i32, file, cloexec);
        Ok(i as i32)
    }

    fn free(&self, min: usize, limit: usize) -> KResult<usize> {
        let mut i = min;
        while (i < self.fds.len() && self.fds[i].is_some()) || self.reserved.0.contains(&i) {
            i += 1;
        }
        if i >= limit.min(MAX_FDS) {
            return Err(EMFILE);
        }
        Ok(i)
    }

    /// Whether a descriptor will be free once close-on-exec ones are
    /// closed (exec's early EMFILE for AT_EXECFD).
    pub fn free_after_exec(&self, limit: usize) -> KResult<i32> {
        let mut i = 0;
        while (i < self.fds.len() && self.fds[i].as_ref().is_some_and(|e| !e.cloexec))
            || self.reserved.0.contains(&i)
        {
            i += 1;
        }
        if i >= limit.min(MAX_FDS) {
            return Err(EMFILE);
        }
        Ok(i as i32)
    }

    /// Take the lowest free descriptor without a file yet: allocation skips
    /// it and dup2 onto it fails (EBUSY) until `install` or `unreserve`.
    pub fn reserve(&mut self, limit: usize) -> KResult<i32> {
        let i = self.free(0, limit)?;
        self.reserved.0.push(i);
        Ok(i as i32)
    }

    pub fn unreserve(&mut self, fd: i32) {
        self.reserved.0.retain(|&r| r != fd as usize);
    }

    /// Put `file` in reserved descriptor `fd`.
    pub fn install(&mut self, fd: i32, file: Arc<File>, cloexec: bool) {
        self.unreserve(fd);
        self.set(fd, file, cloexec);
    }

    /// dup2's replace: EBUSY on a reserved descriptor (Linux do_dup2).
    pub fn replace(&mut self, fd: i32, file: Arc<File>, cloexec: bool) -> KResult<Option<FdEntry>> {
        if self.reserved.0.contains(&(fd as usize)) {
            return Err(EBUSY);
        }
        Ok(self.set(fd, file, cloexec))
    }

    pub fn set(&mut self, fd: i32, file: Arc<File>, cloexec: bool) -> Option<FdEntry> {
        let i = fd as usize;
        if self.fds.len() <= i {
            self.fds.resize(i + 1, None);
        }
        let old = self.fds[i].replace(FdEntry { file, cloexec });
        if let Some(e) = &old {
            e.file.node.flush();
            crate::fs::locks::posix_close(self.owner(), &e.file);
        }
        old
    }

    pub fn close(&mut self, fd: i32) -> KResult<FdEntry> {
        if fd < 0 {
            return Err(EBADF);
        }
        let e = self
            .fds
            .get_mut(fd as usize)
            .and_then(|e| e.take())
            .ok_or(EBADF)?;
        e.file.node.flush();
        crate::fs::locks::posix_close(self.owner(), &e.file);
        Ok(e)
    }

    pub fn close_on_exec(&mut self) -> Vec<FdEntry> {
        let mut closed = Vec::new();
        for e in self.fds.iter_mut() {
            if e.as_ref().is_some_and(|e| e.cloexec) {
                let e = e.take().unwrap();
                e.file.node.flush();
                closed.push(e);
            }
        }
        for e in &closed {
            crate::fs::locks::posix_close(self.owner(), &e.file);
        }
        closed
    }
}
