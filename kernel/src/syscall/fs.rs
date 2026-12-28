//! File and filesystem syscalls.
use crate::errno::*;
use crate::fd::*;
use crate::fs::path::{self, Base, Resolved};
use crate::fs::perm::{self, MAY_EXEC, MAY_READ, MAY_WRITE};
use crate::fs::*;

use crate::task::current;
use crate::uaccess;

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

pub const AT_FDCWD: i32 = -100;
pub const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
pub const AT_REMOVEDIR: u32 = 0x200;
pub const AT_SYMLINK_FOLLOW: u32 = 0x400;
pub const AT_EMPTY_PATH: u32 = 0x1000;

const CHUNK: usize = 64 * 1024;

/// A socket of messages: each read or write is one.
pub fn by_message(f: &File) -> bool {
    let ty = f.node.as_socket().map(|s| s.getsockopt(1, 3)); // SO_TYPE
    ty.is_some_and(|t| t.is_ok_and(|v| v[..] != 1i32.to_le_bytes()))
}

/// More than sockets send in one message, but with a raised wmem_max.
pub const MESSAGE: usize = 16 << 20;

/// How much of `len` bytes to write at once.
fn chunk(f: &File, len: usize) -> KResult<usize> {
    match len > CHUNK && by_message(f) {
        true if len > MESSAGE => Err(EMSGSIZE),
        true => Ok(len),
        false => Ok(len.min(CHUNK)),
    }
}

pub fn file(fd: i32) -> KResult<Arc<File>> {
    current().files().lock().get(fd)
}

/// Like Linux fdget, exclude descriptors opened solely for path operations.
pub(crate) fn io_file(fd: i32) -> KResult<Arc<File>> {
    let f = file(fd)?;
    if f.flags() & O_PATH != 0 {
        return Err(EBADF);
    }
    Ok(f)
}

/// Root and starting directory for resolving `p` relative to `dirfd`.
/// Absolute paths ignore `dirfd` entirely (as on Linux), unless resolution
/// is anchored at it (openat2 RESOLVE_BENEATH / RESOLVE_IN_ROOT).
fn base_for_r(dirfd: i32, p: &str, r: Option<path::Restrict>) -> KResult<(Arc<dyn Node>, Base)> {
    let anchored =
        r.is_some_and(|r| r.flags & (path::RESOLVE_BENEATH | path::RESOLVE_IN_ROOT) != 0);
    let fs = current().fs();
    let f = fs.lock();
    if dirfd == AT_FDCWD || (p.starts_with('/') && !anchored) {
        return Ok((f.root.clone(), f.cwd.clone()));
    }
    let root = f.root.clone();
    drop(f);
    let file = file(dirfd)?;
    if file.node.kind() != Kind::Dir {
        return Err(ENOTDIR);
    }
    Ok((root, Base::of_file(&file)))
}

pub fn lookup_at(dirfd: i32, p: &str, follow: bool) -> KResult<Resolved> {
    lookup_at_r(dirfd, p, follow, None)
}

fn lookup_at_r(dirfd: i32, p: &str, follow: bool, r: Option<path::Restrict>) -> KResult<Resolved> {
    let (root, base) = base_for_r(dirfd, p, r)?;
    path::resolve_with(&root, &base, p, follow, r)
}

/// The parent of an entry to create, remove or rename: EROFS on a
/// read-only mount.
pub fn lookup_parent_at(dirfd: i32, p: &str) -> KResult<(Arc<dyn Node>, String, String)> {
    let (dir, dpath, name, _) = lookup_parent_at_r(dirfd, p, None)?;
    deny_ro(&dpath)?;
    Ok((dir, dpath, name))
}

const NAME_MAX: usize = 255;

/// The place for a new entry, a directory if `dir` (Linux filename_create):
/// EEXIST before EROFS.
pub fn new_name(
    dirfd: i32,
    p: &str,
    dir: bool,
) -> KResult<(Arc<dyn Node>, String, String, Arc<path::MntFlags>)> {
    let r = lookup_parent_at_r(dirfd, p, None)?;
    if matches!(&*r.2, "." | "..") {
        return Err(EEXIST);
    }
    if r.2.len() > NAME_MAX {
        return Err(ENAMETOOLONG);
    }
    match r.0.lookup(&r.2) {
        Ok(_) => return Err(EEXIST),
        Err(ENOENT) if p.ends_with('/') && !dir => return Err(ENOENT),
        Err(ENOENT) => {}
        Err(e) => return Err(e),
    }
    deny_ro(&r.1)?;
    Ok(r)
}

/// EROFS if resolved path `p` is on a read-only mount.
pub(super) fn deny_ro(p: &str) -> KResult<()> {
    if p.is_empty() {
        return Ok(()); // anonymous (memfd, pipes): in no mount
    }
    // A path under a detached mount names that mount itself.
    let abs = if path::detached_id(p).is_some() {
        p.into()
    } else {
        path::abs_path(&path::root_path(), p)
    };
    if path::ro_at(&abs) {
        Err(EROFS)
    } else {
        Ok(())
    }
}

/// deny_ro for a node reached via `v`; device, FIFO and socket nodes stay
/// usable, as on Linux.
pub(super) fn deny_ro_via(n: &Arc<dyn Node>, v: &Via) -> KResult<()> {
    if !matches!(n.kind(), Kind::File | Kind::Dir | Kind::Symlink) {
        return Ok(());
    }
    match v {
        Via::Entry(r) => deny_ro(&r.path),
        Via::Fd(f) => deny_ro(&f.cur_path()),
        Via::Cwd => deny_ro(&current().fs().lock().cwd.path()),
    }
}

fn lookup_parent_at_r(
    dirfd: i32,
    p: &str,
    r: Option<path::Restrict>,
) -> KResult<(Arc<dyn Node>, String, String, Arc<path::MntFlags>)> {
    let (root, base) = base_for_r(dirfd, p, r)?;
    path::resolve_parent_with(&root, &base, p, r)
}

fn user_path(p: u64) -> KResult<String> {
    uaccess::read_cstr(p, 4096)
}

/// How a syscall reached its node (for inotify's directory events).
pub(crate) enum Via {
    Entry(Resolved),
    Fd(Arc<File>),
    Cwd,
}

impl Via {
    /// st_dev of the node reached, `dev` by its own account.
    fn seen_dev(&self, dev: u64) -> u64 {
        match self {
            Via::Entry(r) => r.mnt.seen_dev(dev),
            Via::Fd(f) => f.mnt().seen_dev(dev),
            Via::Cwd => {
                let cwd = current().fs().lock().cwd.clone();
                cwd.mnt().seen_dev(dev)
            }
        }
    }
}

/// Resolve a path argument that may be empty with AT_EMPTY_PATH: the node
/// and how it was reached.
fn lookup_flags_path(dirfd: i32, p: u64, flags: u32) -> KResult<(Arc<dyn Node>, Via)> {
    let s = user_path(p)?;
    if s.is_empty() {
        if flags & AT_EMPTY_PATH != 0 {
            if dirfd == AT_FDCWD {
                return Ok((current().fs().lock().cwd.node.clone(), Via::Cwd));
            }
            let f = file(dirfd)?;
            return Ok((f.node.clone(), Via::Fd(f)));
        }
        return Err(ENOENT);
    }
    let r = lookup_at(dirfd, &s, flags & AT_SYMLINK_NOFOLLOW == 0)?;
    Ok((r.node.clone(), Via::Entry(r)))
}

/// inotify event on `n`, reported to its directory as reached via `v`.
pub(crate) fn notify(n: &Arc<dyn Node>, v: &Via, mask: u32) {
    match v {
        Via::Entry(r) => crate::inotify::entry_event(r.parent.as_deref(), &r.path, &**n, mask),
        Via::Fd(f) => crate::inotify::file_event(f, mask),
        Via::Cwd => crate::inotify::entry_event(None, "", &**n, mask),
    }
}

pub fn install_fd(f: Arc<File>, cloexec: bool) -> KResult<u64> {
    if let Some(v) = &mut *current().direct.lock() {
        v.push(f);
        return Ok(0);
    }
    let limit = current().process.rlimits.lock()[7].0 as usize;
    Ok(current().files().lock().alloc(f, cloexec, 0, limit)? as u64)
}

pub fn open_node(dirfd: i32, p: &str, flags: u32, mode: u32) -> KResult<Arc<File>> {
    open_node_r(dirfd, p, flags, mode, None)
}

fn open_node_r(
    dirfd: i32,
    p: &str,
    flags: u32,
    mode: u32,
    restrict: Option<path::Restrict>,
) -> KResult<Arc<File>> {
    let umask = current().fs().lock().umask;
    let follow = flags & O_NOFOLLOW == 0;
    let mut created = false;
    let r = if flags & O_CREAT != 0 {
        let (dir, dpath, name, mnt) = lookup_parent_at_r(dirfd, p, restrict)?;
        if matches!(&*name, "." | "..") {
            if restrict.is_some() {
                lookup_at_r(dirfd, p, follow, restrict)?; // may be outside
            }
            return Err(if flags & O_EXCL != 0 { EEXIST } else { EISDIR });
        }
        if p.ends_with('/') {
            return Err(EISDIR);
        }
        match dir.lookup(&name) {
            Ok(n) => {
                if flags & O_EXCL != 0 {
                    return Err(EEXIST);
                }
                if restrict.is_some() {
                    // Re-walk the whole path so the restrictions also cover
                    // the final entry (mount crossing, a followed symlink;
                    // a dangling link is not created through).
                    lookup_at_r(dirfd, p, follow, restrict)?
                } else if n.kind() == Kind::Symlink && follow {
                    let root = current().fs().lock().root.clone();
                    let base = Base::on(dir.clone(), dpath.clone(), mnt);
                    let target = path::resolve(&root, &base, &name, true);
                    match target {
                        Ok(r) => r,
                        Err(ENOENT) => {
                            // Dangling symlink: create its target.
                            // Absolute targets resolve from the process root.
                            let t = n.readlink()?;
                            let tp = if t.starts_with('/') {
                                t
                            } else {
                                path::path_join(&dpath, &t)
                            };
                            return open_node(dirfd, &tp, flags & !O_EXCL, mode);
                        }
                        Err(e) => return Err(e),
                    }
                } else {
                    Resolved {
                        node: n,
                        path: path::path_join(&dpath, &name),
                        parent: Some(dir.clone()),
                        mnt,
                    }
                }
            }
            Err(ENOENT) => {
                if name == "." {
                    return Err(EISDIR);
                }
                deny_ro(&dpath)?;
                crate::landlock::check_path(&dpath, Some(&dir), crate::landlock::FS_MAKE_REG)?;
                perm::may_create(&*dir)?;
                let (m, inh) = crate::fs::acl::create_mode(&*dir, Kind::File, mode, umask);
                let n = dir.create(&name, Kind::File, m, 0)?;
                perm::init_owner(&*dir, &*n);
                crate::fs::acl::apply(&*n, inh);
                created = true;
                crate::inotify::dir_event(&*dir, &name, Some(&*n), crate::inotify::IN_CREATE, 0);
                Resolved {
                    node: n,
                    path: path::path_join(&dpath, &name),
                    parent: Some(dir.clone()),
                    mnt,
                }
            }
            Err(e) => return Err(e),
        }
    } else {
        lookup_at_r(dirfd, p, follow, restrict)?
    };
    let kind = r.node.kind();
    if kind == Kind::Symlink && flags & O_PATH == 0 {
        return Err(ELOOP);
    }
    if flags & O_DIRECTORY != 0 && kind != Kind::Dir {
        return Err(ENOTDIR);
    }
    if kind == Kind::Dir && (flags & O_ACCMODE != O_RDONLY || flags & O_CREAT != 0) {
        return Err(EISDIR);
    }
    if flags & O_CREAT != 0
        && !created
        && let Some(d) = &r.parent
    {
        perm::may_create_in_sticky(&**d, &*r.node)?;
    }
    if flags & O_PATH == 0
        && matches!(kind, Kind::CharDev | Kind::BlockDev)
        && r.mnt.get() & path::ATTR_NODEV != 0
    {
        return Err(EACCES);
    }
    // A file this call created is opened as requested regardless of its mode.
    if !created && flags & O_PATH == 0 {
        let mut mask = match flags & O_ACCMODE {
            O_RDONLY => MAY_READ,
            O_WRONLY => MAY_WRITE,
            _ => MAY_READ | MAY_WRITE,
        };
        if flags & O_TRUNC != 0 {
            mask |= MAY_WRITE;
        }
        perm::check(&*r.node, mask)?;
        // may_open: an append-only file is written with O_APPEND only.
        if flags & O_TRUNC != 0 || flags & O_ACCMODE != O_RDONLY && flags & O_APPEND == 0 {
            attr::deny_append(&*r.node)?;
        }
        if mask & MAY_WRITE != 0 && matches!(kind, Kind::File | Kind::Dir) {
            deny_ro(&r.path)?;
        }
    }
    if flags & O_PATH == 0 {
        let acc = flags & O_ACCMODE;
        crate::landlock::check_open(&r.path, &r.node, acc != O_WRONLY, acc != O_RDONLY)?;
    }
    // do_dentry_open: leases are broken before the file is truncated.
    if flags & O_PATH == 0 {
        crate::fs::locks::break_lease(&r.node, flags)?;
    }
    if flags & O_TRUNC != 0 && kind == Kind::File && flags & O_ACCMODE != O_RDONLY {
        if !created {
            crate::landlock::check_path(&r.path, Some(&r.node), crate::landlock::FS_TRUNCATE)?;
        }
        perm::kill_priv(&*r.node);
        r.node.truncate(0)?;
        crate::inotify::entry_event(
            r.parent.as_deref(),
            &r.path,
            &*r.node,
            crate::inotify::IN_MODIFY,
        );
    }
    let denied = if flags & O_PATH == 0 {
        crate::landlock::file_denied(&r.path, &r.node)
    } else {
        0
    };
    let node = if flags & O_PATH != 0 {
        r.node.clone()
    } else if kind == Kind::CharDev && r.node.stat().rdev == 0x502 {
        // ptmx: a master in the devpts instance it belongs to or sits
        // beside (Linux devpts_acquire).
        let fs = crate::pty::ptmx_instance(&r.node, &r.path)?;
        crate::pty::open_master(&fs, r.node.clone())?
    } else {
        r.node.clone().open(flags)?
    };
    let d = crate::inotify::opened(&*node, r.parent.as_deref(), &r.path);
    let f = File::new_on(node, file_flags(flags), r.path, r.mnt);
    f.created
        .store(created, core::sync::atomic::Ordering::Relaxed);
    *f.dentry.lock() = d;
    f.landlock_denied
        .store(denied, core::sync::atomic::Ordering::Relaxed);
    Ok(f)
}

pub fn sys_openat(dirfd: i32, p: u64, flags: u32, mode: u32) -> KResult<u64> {
    // Linux's build_open_flags checks the flags before the path is read.
    let flags = open_flags_check(flags)?;
    let s = user_path(p)?;
    if flags & O_TMPFILE == O_TMPFILE {
        return open_tmpfile(&lookup_at(dirfd, &s, true)?, flags, mode);
    }
    let f = open_node(dirfd, &s, flags, mode)?;
    if flags & O_PATH == 0 {
        crate::inotify::file_event(&f, crate::inotify::IN_OPEN);
    }
    install_fd(f, flags & O_CLOEXEC != 0)
}

/// openat2(2): `struct open_how { u64 flags, mode, resolve; }`.
pub fn sys_openat2(dirfd: i32, p: u64, how: u64, size: u64) -> KResult<u64> {
    const VALID: u32 = O_ACCMODE
        | O_CREAT
        | O_EXCL
        | O_NOCTTY
        | O_TRUNC
        | O_APPEND
        | O_NONBLOCK
        | O_DSYNC
        | O_ASYNC
        | O_DIRECT
        | O_LARGEFILE
        | O_DIRECTORY
        | O_NOFOLLOW
        | O_NOATIME
        | O_CLOEXEC
        | O_PATH
        | O_TMPFILE
        | 0o4000000; // __O_SYNC
    if size < 24 {
        return Err(EINVAL);
    }
    if size > 4096 {
        return Err(E2BIG);
    }
    // A larger struct from a newer ABI is fine if the unknown tail is zero.
    for off in (24..size).step_by(8) {
        let n = (size - off).min(8);
        let mut b = [0u8; 8];
        uaccess::read_bytes(how + off, &mut b[..n as usize])?;
        if b != [0; 8] {
            return Err(E2BIG);
        }
    }
    let flags: u64 = uaccess::read(how)?;
    let mode: u64 = uaccess::read(how + 8)?;
    let resolve: u64 = uaccess::read(how + 16)?;
    if flags > u32::MAX as u64 || flags as u32 & !VALID != 0 || resolve & !0x3f != 0 {
        return Err(EINVAL);
    }
    let flags = flags as u32;
    const PATH_FLAGS: u32 = O_DIRECTORY | O_NOFOLLOW | O_PATH | O_CLOEXEC;
    if flags & O_PATH != 0 && flags & !PATH_FLAGS != 0 {
        return Err(EINVAL);
    }
    let creating = flags & O_CREAT != 0 || flags & O_TMPFILE == O_TMPFILE;
    if mode & !0o7777 != 0 || (mode != 0 && !creating) {
        return Err(EINVAL);
    }
    if resolve & path::RESOLVE_BENEATH != 0 && resolve & path::RESOLVE_IN_ROOT != 0 {
        return Err(EINVAL);
    }
    if resolve == 0 {
        return sys_openat(dirfd, p, flags, mode as u32);
    }
    // RESOLVE_CACHED promises a lookup done purely from caches. The walk
    // here may always do filesystem work, so the caller must retry without
    // it (Linux also returns EAGAIN whenever it can't stay cached).
    if resolve & path::RESOLVE_CACHED != 0 {
        return Err(EAGAIN);
    }
    let flags = open_flags_check(flags)?;
    let s = user_path(p)?;
    let restrict = Some(path::Restrict { flags: resolve });
    if flags & O_TMPFILE == O_TMPFILE {
        // The directory argument is resolved under the restrictions too,
        // and that very directory is used.
        return open_tmpfile(&lookup_at_r(dirfd, &s, true, restrict)?, flags, mode as u32);
    }
    let f = open_node_r(dirfd, &s, flags, mode as u32, restrict)?;
    if flags & O_PATH == 0 {
        crate::inotify::file_event(&f, crate::inotify::IN_OPEN);
    }
    install_fd(f, flags & O_CLOEXEC != 0)
}

/// The open file's flags (F_GETFL, fdinfo) as Linux keeps them: without
/// the open-time-only O_CREAT, O_EXCL, O_NOCTTY and O_TRUNC, and with
/// O_LARGEFILE (always on 64-bit); O_PATH files keep only their O_PATH flags.
fn file_flags(flags: u32) -> u32 {
    if flags & O_PATH != 0 {
        flags
    } else {
        flags & !(O_CREAT | O_EXCL | O_NOCTTY | O_TRUNC) | O_LARGEFILE
    }
}

/// The open flags Linux refuses before the path is read (build_open_how,
/// then build_open_flags): with O_PATH only its own flags count;
/// O_DIRECTORY with O_CREAT is EINVAL, and O_TMPFILE (__O_TMPFILE here)
/// needs O_DIRECTORY and write access.
fn open_flags_check(flags: u32) -> KResult<u32> {
    let mut f = flags;
    if f & O_PATH != 0 {
        f &= O_DIRECTORY | O_NOFOLLOW | O_PATH | O_CLOEXEC;
    }
    if f & (O_DIRECTORY | O_CREAT) == O_DIRECTORY | O_CREAT
        || f & O_TMPFILE != 0 && (f & O_DIRECTORY == 0 || f & O_ACCMODE == O_RDONLY)
    {
        return Err(EINVAL);
    }
    Ok(f)
}

/// O_TMPFILE in the already resolved directory `dir`: an unnamed file on
/// its filesystem (else anonymous tmpfs storage), created like any file
/// (mode, umask or default ACL, owner) and shown as "dir/#ino (deleted)".
/// linkat can name it unless O_EXCL.
fn open_tmpfile(dir: &Resolved, flags: u32, mode: u32) -> KResult<u64> {
    if dir.node.kind() != Kind::Dir {
        return Err(ENOTDIR);
    }
    deny_ro(&dir.path)?;
    perm::may_make(&*dir.node)?;
    let umask = current().fs().lock().umask;
    let (m, inh) = crate::fs::acl::create_mode(&*dir.node, Kind::File, mode & 0o7777, umask);
    let n: Arc<dyn Node> = match dir.node.create_tmpfile(m, flags & O_EXCL == 0) {
        Ok(n) => n,
        Err(EOPNOTSUPP) => {
            let n: Arc<dyn Node> = tmpfs::TmpNode::new_anon_file();
            n.set_mode(m & 0o7777)?;
            n
        }
        Err(e) => return Err(e),
    };
    perm::init_owner(&*dir.node, &*n);
    crate::fs::acl::apply(&*n, inh);
    let path = alloc::format!(
        "{}/#{} (deleted)",
        dir.path.trim_end_matches('/'),
        n.stat().ino
    );
    install_fd(
        File::new_on(n, file_flags(flags), path, dir.mnt.clone()),
        flags & O_CLOEXEC != 0,
    )
}

pub fn sys_close(fd: i32) -> KResult<u64> {
    let e = current().files().lock().close(fd)?;
    drop(e);
    Ok(0)
}

pub fn sys_close_range(first: u32, last: u32, flags: u32) -> KResult<u64> {
    const CLOSE_RANGE_UNSHARE: u32 = 2;
    const CLOSE_RANGE_CLOEXEC: u32 = 4;
    if flags & !(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC) != 0 || first > last {
        return Err(EINVAL);
    }
    // CLOSE_RANGE_UNSHARE: work on a private copy of a shared table.
    if flags & CLOSE_RANGE_UNSHARE != 0 {
        let me = current();
        let mut i = me.inner.lock();
        if Arc::strong_count(&i.files) > 1 {
            let copy = i.files.lock().clone();
            let new = Arc::new(crate::sync::SpinLock::new(copy));
            let old = core::mem::replace(&mut i.files, new);
            drop(i); // a file's end may take it
            drop(old);
        }
    }
    let files = current().files();
    let mut t = files.lock();
    let last = (last as usize).min(t.fds.len().saturating_sub(1));
    let mut closed = Vec::new();
    for fd in first as usize..=last {
        if flags & 4 != 0 {
            if let Ok(e) = t.entry_mut(fd as i32) {
                e.cloexec = true;
            }
        } else if let Ok(e) = t.close(fd as i32) {
            closed.push(e);
        }
    }
    drop(t);
    drop(closed);
    Ok(0)
}

fn do_read(f: &File, buf: u64, len: u64, off: Option<i64>) -> KResult<u64> {
    let r = read_chunks(f, buf, len, off);
    let accessed = match f.node.kind() {
        // Reading at the end counts, and on tmpfs reading 0 bytes.
        Kind::File => match r {
            Ok(_) => len > 0 || f.node.as_any().is::<crate::fs::tmpfs::TmpNode>(),
            Err(e) => e == EFAULT,
        },
        Kind::Fifo => matches!(r, Ok(1..)),
        _ => false,
    };
    if accessed {
        f.accessed();
    }
    r
}

/// A pipe or stream socket: what a read can't deliver stays in it.
fn keeps(f: &File) -> bool {
    matches!(f.node.kind(), Kind::Fifo | Kind::Socket) && !by_message(f)
}

/// Whether a read into `v` would fault on what is queued in `f`. (What
/// arrives while the read waits isn't looked at.)
fn would_fault(f: &File, v: &[(u64, u64)]) -> bool {
    let mut left = match f.node.as_socket() {
        Some(s) => s
            .queue_ioctl(crate::net::socket::SIOCINQ)
            .unwrap_or_default(),
        None => crate::pipe::queued(&*f.node),
    };
    for &(b, l) in v {
        let n = left.min(l as usize);
        if uaccess::accessible(b, n, true) < n {
            return true;
        }
        left -= n;
    }
    false
}

fn read_chunks(f: &File, buf: u64, len: u64, off: Option<i64>) -> KResult<u64> {
    let mut total = 0usize;
    if f.readable() && !uaccess::access_ok(buf, len) {
        return Err(EFAULT);
    }
    let len = len as usize;
    if len < f.node.io_min() {
        return Err(EINVAL);
    }
    if len == 0 {
        return Ok(0);
    }
    if f.readable() && keeps(f) && would_fault(f, &[(buf, len as u64)]) {
        return Err(EFAULT);
    }
    if len > CHUNK && f.readable() && by_message(f) {
        let get = |b: &mut [u8], nb| f.read_at(0, b, nb);
        let (data, n) = super::net::receive_by(f, len, 0, get)?;
        uaccess::write_bytes(buf, &data[..n])?;
        return Ok(n as u64);
    }
    let mut kbuf = uaccess::zeroed(len.min(CHUNK))?;
    while total < len {
        let want = (len - total).min(kbuf.len());
        let mut end = 0;
        let n = match off {
            Some(o) => {
                if !f.readable() {
                    return Err(EBADF);
                }
                f.read_at(o as u64 + total as u64, &mut kbuf[..want], f.nonblock())
            }
            None => f.read_end(&mut kbuf[..want]).map(|(n, e)| {
                end = e;
                n
            }),
        };
        let n = match n {
            Ok(n) => n,
            Err(_) if total > 0 => break,
            Err(e) => return Err(e),
        };
        let to = buf + total as u64;
        if uaccess::write_bytes(to, &kbuf[..n]).is_err() {
            // What fits, and the position after that.
            let ok = uaccess::accessible(to, n, true);
            if off.is_none() && !f.node.is_stream() {
                let mut pos = f.pos.lock();
                // Unless another reader moved on from there.
                if *pos == end {
                    *pos -= (n - ok) as u64;
                }
            }
            if matches!(f.node.kind(), Kind::Fifo | Kind::Socket) || total + ok == 0 {
                return Err(EFAULT);
            }
            uaccess::write_bytes(to, &kbuf[..ok])?;
            total += ok;
            break;
        }
        total += n;
        if n < want || f.node.is_stream() {
            break;
        }
    }
    Ok(total as u64)
}

/// /dev/null and /dev/zero take anything unread.
fn is_null(f: &File) -> bool {
    f.node.kind() == Kind::CharDev && matches!(f.node.stat().rdev, 0x103 | 0x105)
}

/// The data to write, up to where it faults; for pipes and sockets all of
/// it or none.
pub fn gather(f: &File, v: &[(u64, u64)]) -> KResult<Vec<u8>> {
    let len: u64 = v.iter().map(|x| x.1).sum();
    let mut data = uaccess::zeroed(len as usize)?;
    let mut at = 0;
    for &(b, l) in v {
        let l = l as usize;
        if uaccess::read_bytes(b, &mut data[at..at + l]).is_err() {
            let ok = uaccess::accessible(b, l, false);
            if let Some(s) = f.node.as_socket() {
                s.bad_buffer();
            }
            if at + ok == 0 || matches!(f.node.kind(), Kind::Fifo | Kind::Socket) {
                return Err(EFAULT);
            }
            uaccess::read_bytes(b, &mut data[at..at + ok])?;
            data.truncate(at + ok);
            break;
        }
        at += l;
    }
    Ok(data)
}

fn do_write(f: &File, buf: u64, len: u64, off: Option<i64>) -> KResult<u64> {
    let mut total = 0usize;
    let len = len as usize;
    if len < f.node.io_min() {
        return Err(EINVAL);
    }
    if len > 0 && f.writable() {
        perm::kill_priv(&*f.node);
    }
    if f.writable() && !uaccess::access_ok(buf, len as u64) {
        return Err(EFAULT);
    }
    if f.writable() && is_null(f) {
        return Ok(len as u64);
    }
    let most = chunk(f, len)?;
    while total < len || len == 0 {
        let want = (len - total).min(most);
        let data = match gather(f, &[(buf + total as u64, want as u64)]) {
            Err(_) if total > 0 => break,
            d => d?,
        };
        let want = data.len();
        let n = match off {
            Some(o) => {
                if !f.writable() {
                    return Err(EBADF);
                }
                f.node
                    .write_at(o as u64 + total as u64, &data, f.nonblock())
            }
            None => f.write(&data),
        };
        let n = match n {
            Ok(n) => n,
            Err(EPIPE) => {
                super::net::sigpipe(f);
                if total > 0 {
                    break;
                }
                return Err(EPIPE);
            }
            Err(e) if total > 0 => {
                let _ = e;
                break;
            }
            Err(e) => return Err(e),
        };
        total += n;
        if len == 0 || n < want {
            break;
        }
    }
    Ok(total as u64)
}

/// inotify IN_MODIFY / IN_ACCESS after data I/O on a regular file.
fn io_event(f: &File, r: &KResult<u64>, mask: u32) {
    if matches!(r, Ok(n) if *n > 0) && f.node.kind() == Kind::File {
        crate::inotify::file_event(f, mask);
    }
}

fn modified(f: &File, r: KResult<u64>) -> KResult<u64> {
    io_event(f, &r, crate::inotify::IN_MODIFY);
    r
}

pub fn sys_read(fd: i32, buf: u64, len: u64) -> KResult<u64> {
    let f = file(fd)?;
    if f.node.kind() == Kind::Dir {
        return Err(EISDIR);
    }
    let r = do_read(&f, buf, len, None);
    rw_acct(false, &r);
    io_event(&f, &r, crate::inotify::IN_ACCESS);
    r
}

/// /proc/PID/io counts: as vfs_read/vfs_write, not when the file isn't
/// open for it.
fn rw_acct(write: bool, r: &KResult<u64>) {
    if !matches!(r, Err(EBADF)) {
        crate::task::acct::rw_syscall(write, r);
    }
}

pub fn sys_write(fd: i32, buf: u64, len: u64) -> KResult<u64> {
    let f = file(fd)?;
    let r = do_write(&f, buf, len, None);
    rw_acct(true, &r);
    modified(&f, r)
}

/// Write at `off` (None: the file position, which moves), or at the end:
/// by O_APPEND, even at an explicit offset, unless RWF_NOAPPEND, or by
/// RWF_APPEND. `vec`: `addr`/`len` are an iovec array.
fn write_flags(
    f: &Arc<File>,
    vec: bool,
    addr: u64,
    len: u64,
    off: Option<i64>,
    flags: u32,
) -> KResult<u64> {
    let put = |at: Option<i64>| {
        if vec {
            writev(f, addr, len, at)
        } else {
            do_write(f, addr, len, at)
        }
    };
    let o_append = f.flags() & O_APPEND != 0;
    if o_append && flags & RWF_NOAPPEND != 0 {
        attr::deny_append(&*f.node)?;
    }
    if f.node.is_stream() && !f.node.pread_ok() {
        return put(None);
    }
    let append = flags & RWF_APPEND != 0 || (o_append && flags & RWF_NOAPPEND == 0);
    match off {
        None if append != o_append => {
            // At the end, or at the position despite O_APPEND; then move
            // the position past the data.
            let mut pos = f.pos.lock();
            let at = if append { f.node.stat().size } else { *pos };
            let n = put(Some(at as i64))?;
            *pos = at + n;
            Ok(n)
        }
        Some(_) if append => put(Some(f.node.stat().size as i64)),
        o => put(o),
    }
}

/// io_uring reads and writes on an open file: at `off`, else (and for
/// streams) at the file position, with RWF_* flags. `vec`: `addr`/`len`
/// are an iovec array.
pub fn file_rw(
    f: &Arc<File>,
    write: bool,
    vec: bool,
    addr: u64,
    len: u64,
    off: Option<i64>,
    flags: u32,
) -> KResult<u64> {
    let off = if f.node.is_stream() && !f.node.pread_ok() {
        None
    } else {
        off
    };
    if let Some(o) = off
        && o < 0
    {
        return Err(EINVAL);
    }
    if write {
        let r = write_flags(f, vec, addr, len, off, flags);
        rw_acct(true, &r);
        modified(f, r)
    } else {
        if f.node.kind() == Kind::Dir {
            return Err(EISDIR);
        }
        let r = if vec {
            readv(f, addr, len, off)
        } else {
            do_read(f, addr, len, off)
        };
        rw_acct(false, &r);
        io_event(f, &r, crate::inotify::IN_ACCESS);
        r
    }
}

pub fn sys_pread(fd: i32, buf: u64, len: u64, off: i64) -> KResult<u64> {
    // A negative offset is refused before the fd is looked at (Linux 7.0).
    if off < 0 {
        return Err(EINVAL);
    }
    let f = file(fd)?;
    if f.node.is_stream() && !f.node.pread_ok() {
        return Err(ESPIPE);
    }
    let r = do_read(&f, buf, len, Some(off));
    rw_acct(false, &r);
    io_event(&f, &r, crate::inotify::IN_ACCESS);
    r
}

pub fn sys_pwrite(fd: i32, buf: u64, len: u64, off: i64) -> KResult<u64> {
    // A negative offset is refused before the fd is looked at (Linux 7.0).
    if off < 0 {
        return Err(EINVAL);
    }
    let f = file(fd)?;
    if (f.node.is_stream() && !f.node.pread_ok()) || f.node.no_pwrite() {
        return Err(ESPIPE);
    }
    // O_APPEND wins over the offset (Linux pwrite).
    let off = if f.flags() & O_APPEND != 0 {
        f.node.stat().size as i64
    } else {
        off
    };
    let r = do_write(&f, buf, len, Some(off));
    rw_acct(true, &r);
    modified(&f, r)
}

/// import_iovec: every range is checked before anything is moved, and the
/// total is cut to MAX_RW_COUNT.
pub fn iovecs(iov: u64, cnt: u64) -> KResult<Vec<(u64, u64)>> {
    if cnt > 1024 {
        return Err(EINVAL);
    }
    let mut v = iovecs_any(iov, cnt)?;
    if v.iter().any(|x| (x.1 as i64) < 0) {
        return Err(EINVAL);
    }
    if let [one] = &mut v[..] {
        one.1 = one.1.min(uaccess::MAX_RW_COUNT); // import_ubuf
    }
    if !v.iter().all(|x| uaccess::access_ok(x.0, x.1)) {
        return Err(EFAULT);
    }
    let mut left = uaccess::MAX_RW_COUNT;
    for x in &mut v {
        x.1 = x.1.min(left);
        left -= x.1;
    }
    Ok(v)
}

/// `cnt` iovecs without the UIO_MAXIOV limit (io_uring buffer tables).
pub fn iovecs_any(iov: u64, cnt: u64) -> KResult<Vec<(u64, u64)>> {
    (0..cnt)
        .map(|i| {
            Ok((
                uaccess::read::<u64>(iov + i * 16)?,
                uaccess::read::<u64>(iov + i * 16 + 8)?,
            ))
        })
        .collect()
}

pub fn sys_readv(fd: i32, iov: u64, cnt: u64, off: Option<i64>) -> KResult<u64> {
    let f = file(fd)?;
    let r = readv(&f, iov, cnt, off);
    crate::task::acct::rw_syscall(false, &r);
    io_event(&f, &r, crate::inotify::IN_ACCESS);
    r
}

fn readv(f: &Arc<File>, iov: u64, cnt: u64, off: Option<i64>) -> KResult<u64> {
    let mut total = 0;
    let iov = iovecs(iov, cnt)?;
    if iov.len() > 1 && by_message(f) {
        // One message, over all of them.
        let len: u64 = iov.iter().map(|x| x.1).sum();
        if len == 0 {
            return Ok(0);
        }
        if !f.readable() {
            return Err(EBADF);
        }
        let get = |b: &mut [u8], nb| f.read_at(0, b, nb);
        let (data, n) = super::net::receive_by(f, len as usize, 0, get)?;
        let mut rest = &data[..n];
        for (b, l) in iov {
            let (now, then) = rest.split_at(rest.len().min(l as usize));
            uaccess::write_bytes(b, now)?;
            rest = then;
        }
        return Ok(n as u64);
    }
    if iov.len() > 1 && f.readable() && keeps(f) && would_fault(f, &iov) {
        return Err(EFAULT);
    }
    for (b, l) in iov {
        if l == 0 {
            continue;
        }
        // Streams: don't block for later iovecs once some data was read.
        if total > 0 && f.node.is_stream() && f.node.poll() & crate::fs::POLLIN == 0 {
            break;
        }
        let n = match do_read(f, b, l, off.filter(|&o| o >= 0).map(|o| o + total as i64)) {
            Err(_) if total > 0 => break,
            n => n?,
        };
        total += n;
        if n < l {
            break;
        }
    }
    Ok(total)
}

pub fn sys_writev(fd: i32, iov: u64, cnt: u64, off: Option<i64>) -> KResult<u64> {
    let f = file(fd)?;
    let r = writev(&f, iov, cnt, off);
    crate::task::acct::rw_syscall(true, &r);
    modified(&f, r)
}

fn writev(f: &File, iov: u64, cnt: u64, off: Option<i64>) -> KResult<u64> {
    if !f.writable() {
        return Err(EBADF);
    }
    let v = iovecs(iov, cnt)?;
    // Gather into one write so pipes/sockets see it atomically.
    let total_len: u64 = v.iter().map(|x| x.1).sum();
    if total_len > 0 {
        perm::kill_priv(&*f.node);
    }
    if is_null(f) {
        return Ok(total_len);
    }
    if total_len <= chunk(f, total_len as usize)? as u64 {
        let data = gather(f, &v)?;
        let r = match off.filter(|&o| o >= 0) {
            Some(o) => f.node.write_at(o as u64, &data, f.nonblock()),
            None => f.write(&data),
        };
        return match r {
            Err(EPIPE) => {
                super::net::sigpipe(f);
                Err(EPIPE)
            }
            r => r.map(|n| n as u64),
        };
    }
    let mut total = 0;
    for (b, l) in v {
        let n = match do_write(f, b, l, off.filter(|&o| o >= 0).map(|o| o + total as i64)) {
            Err(_) if total > 0 => break,
            n => n?,
        };
        total += n;
        if n < l {
            break;
        }
    }
    Ok(total)
}

pub fn sys_lseek(fd: i32, off: i64, whence: u32) -> KResult<u64> {
    let f = file(fd)?;
    if let Some(r) = f.node.seek(off, whence) {
        return r;
    }
    if f.node.is_stream() {
        return Err(ESPIPE);
    }
    let mut pos = f.pos.lock();
    let size = f.node.seek_end() as i64;
    let new = match whence {
        3 | 4 if let Some(r) = f.node.seek_data(off, whence == 4) => r? as i64,
        0 => off,
        1 => *pos as i64 + off,
        2 => size + off,
        3 => {
            if off >= size {
                return Err(ENXIO);
            }
            off
        } // SEEK_DATA
        4 => {
            if off >= size {
                return Err(ENXIO);
            }
            size
        } // SEEK_HOLE
        _ => return Err(EINVAL),
    };
    if new < 0 || f.node.seek_max().is_some_and(|m| new as u64 > m) {
        return Err(EINVAL);
    }
    *pos = new as u64;
    if new == 0 || f.node.kind() == Kind::Dir {
        *f.dir_cursor.lock() = None;
    }
    Ok(new as u64)
}

// ---- stat ----

/// st_uid/st_gid as the caller's user namespace sees them.
fn seen_ids(s: &Stat) -> (u32, u32) {
    let ns = crate::userns::current();
    (ns.munge(s.uid, false), ns.munge(s.gid, true))
}

/// What the stat system calls show of `n`, and st_blksize: proc and devpts
/// keep the default superblock's 1024.
fn getattr(n: &Arc<dyn Node>) -> (Stat, u32) {
    let mut s = n.stat();
    if let Some(z) = n.shown_size() {
        s.size = z;
    }
    let small = s.dev == crate::fs::procfs::PROC_DEV || crate::pty::is_devpts(&s);
    (s, if small { 1024 } else { 4096 })
}

fn stat_bytes(s: &Stat, blksize: u32) -> [u8; 144] {
    let (uid, gid) = seen_ids(s);
    let mut b = [0u8; 144];
    let mut put = |off: usize, v: u64| b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    put(0, s.dev);
    put(8, s.ino);
    put(16, s.nlink as u64);
    put(24, s.mode as u64 | ((uid as u64) << 32));
    put(32, gid as u64);
    put(40, s.rdev);
    put(48, s.size);
    put(56, blksize as u64);
    put(64, s.blocks);
    put(72, s.atime.sec as u64);
    put(80, s.atime.nsec as u64);
    put(88, s.mtime.sec as u64);
    put(96, s.mtime.nsec as u64);
    put(104, s.ctime.sec as u64);
    put(112, s.ctime.nsec as u64);
    b
}

pub fn sys_fstat(fd: i32, buf: u64) -> KResult<u64> {
    let f = file(fd)?;
    f.node.held(false)?;
    let (mut s, bs) = getattr(&f.node);
    s.dev = f.mnt().seen_dev(s.dev);
    uaccess::write_bytes(buf, &stat_bytes(&s, bs))?;
    Ok(0)
}

/// Flags Linux's vfs_statx takes: AT_SYMLINK_NOFOLLOW, AT_NO_AUTOMOUNT,
/// AT_EMPTY_PATH and AT_STATX_SYNC_TYPE. Checked before the path.
fn stat_flags(flags: u32) -> KResult<()> {
    if flags & !(AT_SYMLINK_NOFOLLOW | 0x800 | AT_EMPTY_PATH | 0x6000) != 0 {
        return Err(EINVAL);
    }
    Ok(())
}

pub fn sys_fstatat(dirfd: i32, p: u64, buf: u64, flags: u32) -> KResult<u64> {
    stat_flags(flags)?;
    let (n, via) = lookup_flags_path(dirfd, p, flags)?;
    n.held(false)?;
    let (mut s, bs) = getattr(&n);
    s.dev = via.seen_dev(s.dev);
    uaccess::write_bytes(buf, &stat_bytes(&s, bs))?;
    Ok(0)
}

const STATX_MTIME: u32 = 0x40;
const STATX_CTIME: u32 = 0x80;
const STATX_BTIME: u32 = 0x800;
const STATX_MNT_ID: u32 = 0x1000;
const STATX_MNT_ID_UNIQUE: u32 = 0x4000;
const STATX_ATTR_MOUNT_ROOT: u64 = 0x2000;
/// Attributes every filesystem can report: AUTOMOUNT, MOUNT_ROOT, VERITY, DAX.
const STATX_ATTR_GENERIC: u64 = 0x30_3000;

pub fn sys_statx(dirfd: i32, p: u64, flags: u32, mask: u32, buf: u64) -> KResult<u64> {
    // STATX__RESERVED, both sync types at once, then the flags.
    if mask & 0x8000_0000 != 0 || flags & 0x6000 == 0x6000 {
        return Err(EINVAL);
    }
    stat_flags(flags)?;
    let (n, via) = lookup_flags_path(dirfd, p, flags)?;
    n.held(false)?;
    let path = match &via {
        Via::Entry(r) => r.path.clone(),
        Via::Fd(f) => f.cur_path(),
        Via::Cwd => current().fs().lock().cwd.path(),
    };
    let m = crate::fs::path::file_mount(&path, &n);
    let (mut s, bs) = getattr(&n);
    s.dev = via.seen_dev(s.dev);
    let mut b = [0u8; 256];
    let p32 = |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    let p64 = |b: &mut [u8], o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    let mut got = 0x7ff; // STATX_BASIC_STATS
    let (fs_attrs, multigrain) = match m.fstype.as_str() {
        // IMMUTABLE, APPEND, NODUMP
        "tmpfs" | "rootfs" => (0x70, true),
        // ext4's: also COMPRESSED, ENCRYPTED, VERITY
        "ext2" | "ext3" | "ext4" => (0x10_0874, false),
        _ => (0, false),
    };
    // Multigrain-timestamp filesystems fill mtime/ctime only on request.
    if multigrain && mask & (STATX_MTIME | STATX_CTIME) == 0 {
        got &= !(STATX_MTIME | STATX_CTIME);
    }
    got |= if mask & STATX_MNT_ID_UNIQUE != 0 {
        STATX_MNT_ID_UNIQUE
    } else {
        STATX_MNT_ID
    };
    p32(&mut b, 0, got);
    p32(&mut b, 4, bs);
    // The attributes from COMPRESSED to VERITY have the flags' values.
    let shown = n.inode_flags() as u64 & fs_attrs;
    p64(
        &mut b,
        8,
        shown | if m.root { STATX_ATTR_MOUNT_ROOT } else { 0 },
    );
    p64(&mut b, 56, STATX_ATTR_GENERIC | fs_attrs);
    p64(
        &mut b,
        144,
        if mask & STATX_MNT_ID_UNIQUE != 0 {
            crate::fs::path::unique_mnt_id(m.id)
        } else {
            m.id
        },
    );
    p32(&mut b, 16, s.nlink);
    let (uid, gid) = seen_ids(&s);
    p32(&mut b, 20, uid);
    p32(&mut b, 24, gid);
    b[28..30].copy_from_slice(&(s.mode as u16).to_le_bytes());
    p64(&mut b, 32, s.ino);
    p64(&mut b, 40, s.size);
    p64(&mut b, 48, s.blocks);
    let cm = got & STATX_CTIME != 0;
    for (o, t) in [(64, s.atime), (96, s.ctime), (112, s.mtime)] {
        if o != 64 && !cm {
            continue;
        }
        p64(&mut b, o, t.sec as u64);
        p32(&mut b, o + 8, t.nsec as u32);
    }
    // Filesystems that keep a creation time give it only on request
    // (shmem_getattr, ext4_getattr).
    if mask & STATX_BTIME != 0
        && let Some(t) = n.btime()
    {
        got |= STATX_BTIME;
        p32(&mut b, 0, got);
        p64(&mut b, 80, t.sec as u64);
        p32(&mut b, 88, t.nsec as u32);
    }
    p32(&mut b, 128, (s.rdev >> 8) as u32);
    p32(&mut b, 132, (s.rdev & 0xff) as u32);
    let dev = crate::fs::kdev(s.dev);
    p32(&mut b, 136, (dev >> 20) as u32);
    p32(&mut b, 140, (dev & 0xf_ffff) as u32);
    uaccess::write_bytes(buf, &b)?;
    Ok(0)
}

pub fn sys_faccessat(dirfd: i32, p: u64, mode: u32, flags: u32) -> KResult<u64> {
    // Only AT_SYMLINK_NOFOLLOW, AT_EACCESS and AT_EMPTY_PATH, checked with
    // the mode before the path is read (Linux do_faccessat).
    if mode & !7 != 0 || flags & !(0x100 | 0x200 | AT_EMPTY_PATH) != 0 {
        return Err(EINVAL);
    }
    // Checked as the real ids, or the effective ones with AT_EACCESS; the
    // walk itself uses the fs ids, as Linux (which also switches those).
    // One identity for the walk and the final check: the real ids, or the
    // ordinary fs credentials with AT_EACCESS.
    let run = || -> KResult<u64> {
        let (n, via) = lookup_flags_path(dirfd, p, flags & !0x200)?;
        if mode & MAY_EXEC != 0
            && n.kind() == Kind::File
            && match &via {
                Via::Entry(r) => r.mnt.get() & path::ATTR_NOEXEC != 0,
                Via::Fd(f) => f.mnt().get() & path::ATTR_NOEXEC != 0,
                Via::Cwd => false,
            }
        {
            return Err(EACCES);
        }
        if mode != 0 {
            perm::check(&*n, mode)?;
        }
        Ok(0)
    };
    if flags & 0x200 != 0 {
        run()
    } else {
        perm::as_real_ids(run)
    }
}

// ---- directories ----

/// Both native x86-64 dirent formats use 8-byte alignment. The legacy
/// ABI puts d_type in the last byte instead of before d_name.
pub fn sys_getdents(fd: i32, buf: u64, len: u32, legacy: bool) -> KResult<u64> {
    let f = file(fd)?;
    if f.flags() & O_PATH != 0 {
        return Err(EBADF);
    }
    let node = &f.node;
    if node.kind() != Kind::Dir {
        return Err(ENOTDIR);
    }
    let mut pos = f.pos.lock();
    let mut cursor = f.dir_cursor.lock();
    let mut entries: Vec<(String, u64, u8, u64)> = Vec::new();
    if *pos == 0 {
        entries.push((".".into(), node.stat().ino, 4, 0));
    }
    if *pos <= 1 {
        let parent = node.lookup("..").map(|n| n.stat().ino).unwrap_or(1);
        entries.push(("..".into(), parent, 4, 0));
    }
    // The cursor is the last (cookie, name) returned: entries are visited
    // in that order (the filesystem's own, else by name).
    let mut list = node.readdir()?;
    f.accessed();
    list.retain(|e| e.name != "." && e.name != "..");
    list.sort_by(|a, b| (a.cookie, &a.name).cmp(&(b.cookie, &b.name)));
    // Explicit seeks clear the name cursor. Resume at the requested
    // cookie, counting the two synthetic dot entries.
    let skip = if cursor.is_none() {
        pos.saturating_sub(2) as usize
    } else {
        0
    };
    for e in list.into_iter().skip(skip) {
        if cursor
            .as_ref()
            .is_some_and(|(ck, cn)| (e.cookie, e.name.as_str()) <= (*ck, cn.as_str()))
        {
            continue;
        }
        entries.push((e.name, e.ino, e.kind.dtype(), e.cookie));
    }
    let mut written = 0usize;
    let mut record = Vec::new();
    for (name, ino, ty, cookie) in entries {
        let reclen = (19 + name.len() + 1).next_multiple_of(8);
        if written + reclen > len as usize {
            if written == 0 {
                return Err(EINVAL);
            }
            break;
        }
        record.clear();
        record.extend_from_slice(&ino.to_le_bytes());
        record.extend_from_slice(&(*pos + 1).to_le_bytes());
        record.extend_from_slice(&(reclen as u16).to_le_bytes());
        if !legacy {
            record.push(ty);
        }
        record.extend_from_slice(name.as_bytes());
        record.resize(reclen, 0);
        if legacy {
            record[reclen - 1] = ty;
        }
        // A fault after complete records is a short read. Do not lose
        // the first entry that didn't reach userspace.
        if let Err(err) = uaccess::write_bytes(buf.wrapping_add(written as u64), &record) {
            if written == 0 {
                return Err(err);
            }
            break;
        }
        written += reclen;
        *pos += 1;
        if *pos > 2 {
            *cursor = Some((cookie, name));
        }
    }
    Ok(written as u64)
}

pub fn sys_getcwd(buf: u64, size: u64) -> KResult<u64> {
    let c = current().fs().lock().cwd.clone();
    if c.deleted() {
        return Err(ENOENT);
    }
    let p = c.path();
    if p.len() + 1 > size as usize {
        return Err(ERANGE);
    }
    let mut b = p.into_bytes();
    b.push(0);
    uaccess::write_bytes(buf, &b)?;
    Ok(b.len() as u64)
}

fn set_cwd(r: Resolved) -> KResult<u64> {
    if r.node.kind() == Kind::Dir {
        perm::check(&*r.node, MAY_EXEC)?;
    }
    if r.node.kind() != Kind::Dir {
        return Err(ENOTDIR);
    }
    let b = Base::on(r.node, r.path, r.mnt);
    current().fs().lock().cwd = b;
    Ok(0)
}

pub fn sys_chdir(p: u64) -> KResult<u64> {
    let s = user_path(p)?;
    set_cwd(lookup_at(AT_FDCWD, &s, true)?)
}

pub fn sys_fchdir(fd: i32) -> KResult<u64> {
    let f = file(fd)?;
    set_cwd(Resolved {
        node: f.node.clone(),
        path: f.cur_path(),
        parent: None,
        mnt: f.mnt(),
    })
}

pub fn sys_chroot(p: u64) -> KResult<u64> {
    let s = user_path(p)?;
    if !crate::task::cred::own_capable(crate::task::cred::CAP_SYS_CHROOT) {
        return Err(EPERM);
    }
    let r = lookup_at(AT_FDCWD, &s, true)?;
    if r.node.kind() != Kind::Dir {
        return Err(ENOTDIR);
    }
    perm::check(&*r.node, MAY_EXEC)?;
    let f = current().fs();
    let mut c = f.lock();
    c.root_path = crate::fs::path::abs_path(&c.root_path, &r.path);
    c.root = r.node;
    c.root_mnt = r.mnt;
    Ok(0)
}

pub fn sys_mkdirat(dirfd: i32, p: u64, mode: u32) -> KResult<u64> {
    let s = user_path(p)?;
    let (dir, dpath, name, _) = new_name(dirfd, &s, true)?;
    crate::landlock::check_path(&dpath, Some(&dir), crate::landlock::FS_MAKE_DIR)?;
    perm::may_create(&*dir)?;
    let umask = current().fs().lock().umask;
    let (m, inh) = crate::fs::acl::create_mode(&*dir, Kind::Dir, mode & 0o7777, umask);
    let n = dir.create(&name, Kind::Dir, m, 0)?;
    crate::fs::acl::apply(&*n, inh);
    perm::init_owner(&*dir, &*n);
    crate::inotify::dir_event(&*dir, &name, Some(&*n), crate::inotify::IN_CREATE, 0);
    Ok(0)
}

pub fn sys_mknodat(dirfd: i32, p: u64, mode: u32, dev: u64) -> KResult<u64> {
    // Linux may_mknod, before the path: a directory is EPERM, an unknown
    // type EINVAL.
    let mode = mode & 0xffff; // umode_t
    match mode & S_IFMT {
        0 | 0o100000 | 0o020000 | 0o060000 | 0o010000 | 0o140000 => {}
        0o040000 => return Err(EPERM),
        _ => return Err(EINVAL),
    }
    let s = user_path(p)?;
    let (dir, dpath, name, _) = new_name(dirfd, &s, false)?;
    let umask = current().fs().lock().umask;
    let kind = if mode & S_IFMT == 0 {
        Kind::File
    } else {
        Kind::from_mode(mode)
    };
    crate::landlock::check_path(&dpath, Some(&dir), crate::landlock::make_right(kind))?;
    perm::may_create(&*dir)?;
    // Device nodes need privilege (CAP_MKNOD), but for a whiteout.
    if matches!(kind, Kind::CharDev | Kind::BlockDev)
        && !(kind == Kind::CharDev && dev as u32 == 0)
        && !crate::task::cred::capable(crate::task::cred::CAP_MKNOD)
    {
        return Err(EPERM);
    }
    let (m, inh) = crate::fs::acl::create_mode(&*dir, kind, mode & 0o7777, umask);
    let n = dir.create(&name, kind, m, dev)?;
    perm::init_owner(&*dir, &*n);
    crate::fs::acl::apply(&*n, inh);
    crate::inotify::dir_event(&*dir, &name, Some(&*n), crate::inotify::IN_CREATE, 0);
    Ok(0)
}

pub fn sys_unlinkat(dirfd: i32, p: u64, flags: u32) -> KResult<u64> {
    if flags & !AT_REMOVEDIR != 0 {
        return Err(EINVAL);
    }
    let s = user_path(p)?;
    let (dir, dpath, name) = lookup_parent_at(dirfd, &s)?;
    if name == "." {
        return Err(EINVAL);
    }
    if name.len() > NAME_MAX {
        return Err(ENAMETOOLONG);
    }
    let child = dir.lookup(&name).ok();
    if let Some(c) = &child {
        let right = crate::landlock::remove_right(c.kind());
        crate::landlock::check_path(&dpath, Some(&dir), right)?;
        perm::may_delete(&*dir, &**c)?;
        if (flags & AT_REMOVEDIR != 0) == (c.kind() == Kind::Dir) {
            path::deny_mounted(c, &entry_path(&dpath, &name))?;
        }
    }
    dir.unlink(&name, flags & AT_REMOVEDIR != 0)?;
    crate::fs::live::removed(&entry_path(&dpath, &name));
    if let Some(c) = child {
        crate::inotify::unhash(&*dir, &name, &*c);
        crate::inotify::dir_event(&*dir, &name, Some(&*c), crate::inotify::IN_DELETE, 0);
        crate::inotify::unlinked(&c, 1);
    }
    Ok(0)
}

/// The path of entry `name` in directory `dir`.
fn entry_path(dir: &str, name: &str) -> String {
    if dir == "/" {
        alloc::format!("/{name}")
    } else {
        alloc::format!("{dir}/{name}")
    }
}

const RENAME_NOREPLACE: u32 = 1;
const RENAME_EXCHANGE: u32 = 2;
const RENAME_WHITEOUT: u32 = 4;

pub fn sys_renameat2(od: i32, op: u64, nd: i32, np: u64, flags: u32) -> KResult<u64> {
    // Flags are checked before either path, as Linux.
    if flags & !(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT) != 0
        || flags & (RENAME_NOREPLACE | RENAME_WHITEOUT) != 0 && flags & RENAME_EXCHANGE != 0
    {
        return Err(EINVAL);
    }
    let (os, ns) = (user_path(op)?, user_path(np)?);
    let (odir, opath, oname, omnt) = lookup_parent_at_r(od, &os, None)?;
    let (ndir, npath, nname, nmnt) = lookup_parent_at_r(nd, &ns, None)?;
    if !Arc::ptr_eq(&omnt, &nmnt) {
        return Err(EXDEV);
    }
    let exchange = flags & RENAME_EXCHANGE != 0;
    let noreplace = flags & RENAME_NOREPLACE != 0;
    if matches!(&*oname, "." | "..") {
        return Err(EBUSY);
    }
    if matches!(&*nname, "." | "..") {
        return Err(if noreplace { EEXIST } else { EBUSY });
    }
    deny_ro(&opath)?;
    if oname.len() > NAME_MAX {
        return Err(ENAMETOOLONG);
    }
    let node = odir.lookup(&oname)?;
    if nname.len() > NAME_MAX {
        return Err(ENAMETOOLONG);
    }
    let target = match ndir.lookup(&nname) {
        Ok(_) if noreplace => return Err(EEXIST),
        Ok(t) => Some(t),
        Err(ENOENT) if exchange => return Err(ENOENT),
        Err(ENOENT) => None,
        Err(e) => return Err(e),
    };
    let is_dir = node.kind() == Kind::Dir;
    let to_dir = target.as_ref().is_some_and(|t| t.kind() == Kind::Dir);
    // A slash after the name asks for a directory.
    if !is_dir && (os.ends_with('/') || !exchange && ns.ends_with('/'))
        || exchange && !to_dir && ns.ends_with('/')
    {
        return Err(ENOTDIR);
    }
    let (from, to) = (entry_path(&opath, &oname), entry_path(&npath, &nname));
    // Neither may contain the other.
    if !same_node(&odir, &ndir) {
        if is_dir && path::beneath(&npath, &from).is_some() {
            return Err(EINVAL);
        }
        if to_dir && path::beneath(&opath, &to).is_some() {
            return Err(if exchange { EINVAL } else { ENOTEMPTY });
        }
    }
    match &target {
        // Each entry moves to the other directory.
        Some(t) if exchange => {
            let a = crate::landlock::check_reparent(&opath, &npath, node.kind(), true, None);
            let b = crate::landlock::check_reparent(&npath, &opath, t.kind(), true, None);
            // EACCES rather than EXDEV.
            if b == Err(EACCES) { b } else { a.and(b) }?;
        }
        t => {
            let replaced = t.as_ref().map(|t| t.kind());
            crate::landlock::check_reparent(&opath, &npath, node.kind(), true, replaced)?;
        }
    }
    // Both names already refer to the same inode: a successful no-op, with
    // no events and no entry changes (as Linux).
    if target.as_ref().is_some_and(|t| same_node(t, &node)) {
        return Ok(0);
    }
    perm::may_delete(&*odir, &*node)?;
    match &target {
        Some(t) => perm::may_delete(&*ndir, &**t)?,
        None => perm::may_create(&*ndir)?,
    }
    if target.is_some() && !exchange && is_dir != to_dir {
        return Err(if is_dir { ENOTDIR } else { EISDIR });
    }
    // Moving a directory to a new parent rewrites its "..".
    if !same_node(&odir, &ndir) {
        if is_dir {
            perm::check(&*node, MAY_WRITE)?;
        }
        if exchange && to_dir {
            perm::check(&**target.as_ref().unwrap(), MAY_WRITE)?;
        }
    }
    path::deny_mounted(&node, &from)?;
    if let Some(t) = &target {
        path::deny_mounted(t, &to)?;
    }
    if exchange {
        odir.exchange(&oname, &ndir, &nname)?;
    } else {
        if flags & RENAME_WHITEOUT != 0 {
            let w = odir.rename_whiteout(&oname, &ndir, &nname)?;
            perm::init_owner(&*odir, &*w);
        } else {
            odir.rename(&oname, &ndir, &nname)?;
        }
        if target.is_some() {
            crate::fs::live::removed(&to);
        }
    }
    crate::fs::live::renamed(&from, &to, exchange);
    {
        use crate::inotify::*;
        let tell = |n: &Arc<dyn Node>, a: &Arc<dyn Node>, an: &str, b: &Arc<dyn Node>, bn: &str| {
            let c = cookie();
            moved(&**n, &**a, an, &**b, bn);
            renamed(&**a, &**b);
            dir_event(&**a, an, Some(&**n), IN_MOVED_FROM, c);
            dir_event(&**b, bn, Some(&**n), IN_MOVED_TO, c);
            self_event(&**n, IN_MOVE_SELF);
        };
        match &target {
            Some(t) if exchange => {
                tell(&node, &odir, &oname, &ndir, &nname);
                tell(t, &ndir, &nname, &odir, &oname);
            }
            t => {
                if let Some(t) = t {
                    unhash(&*ndir, &nname, &**t);
                }
                tell(&node, &odir, &oname, &ndir, &nname);
                if let Some(t) = t {
                    unlinked(t, 1);
                }
            }
        }
    }
    Ok(0)
}

pub fn sys_linkat(od: i32, op: u64, nd: i32, np: u64, flags: u32) -> KResult<u64> {
    if flags & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(EINVAL);
    }
    let (target, via) = lookup_flags_path(
        od,
        op,
        if flags & AT_SYMLINK_FOLLOW != 0 {
            flags
        } else {
            flags | AT_SYMLINK_NOFOLLOW
        },
    )?;
    let ns = user_path(np)?;
    let (dir, dpath, name, dmnt) = new_name(nd, &ns, false)?;
    let mnt = match &via {
        Via::Entry(r) => r.mnt.clone(),
        Via::Fd(f) => f.mnt(),
        Via::Cwd => current().fs().lock().cwd.mnt(),
    };
    if !Arc::ptr_eq(&mnt, &dmnt) {
        return Err(EXDEV);
    }
    perm::may_link(&*target)?;
    let src = match &via {
        Via::Entry(r) => r.path.clone(),
        Via::Fd(f) => f.cur_path(),
        Via::Cwd => current().fs().lock().cwd.path(),
    };
    let src_dir = match src.rsplit_once('/') {
        Some(("", _)) | None => "/",
        Some((d, _)) => d,
    };
    crate::landlock::check_reparent(src_dir, &dpath, target.kind(), false, None)?;
    perm::may_create(&*dir)?;
    attr::deny_change(&*target)?;
    dir.link(&name, &target)?;
    crate::inotify::self_event(&*target, crate::inotify::IN_ATTRIB);
    crate::inotify::dir_event(&*dir, &name, Some(&*target), crate::inotify::IN_CREATE, 0);
    Ok(0)
}

pub fn sys_symlinkat(target: u64, nd: i32, np: u64) -> KResult<u64> {
    let t = user_path(target)?;
    if t.is_empty() {
        return Err(ENOENT);
    }
    let ns = user_path(np)?;
    let (dir, dpath, name, _) = new_name(nd, &ns, false)?;
    crate::landlock::check_path(&dpath, Some(&dir), crate::landlock::FS_MAKE_SYM)?;
    perm::may_create(&*dir)?;
    let n = dir.symlink(&name, &t)?;
    perm::init_owner(&*dir, &*n);
    crate::inotify::dir_event(&*dir, &name, Some(&*n), crate::inotify::IN_CREATE, 0);
    Ok(0)
}

pub fn sys_readlinkat(dirfd: i32, p: u64, buf: u64, size: u64) -> KResult<u64> {
    // bufsiz is an int, checked before the path.
    if size as i32 <= 0 {
        return Err(EINVAL);
    }
    let size = size as i32 as u64;
    let s = user_path(p)?;
    let (n, mnt) = if s.is_empty() {
        let f = file(dirfd)?;
        (f.node.clone(), f.mnt())
    } else {
        let r = lookup_at(dirfd, &s, false)?;
        (r.node, r.mnt)
    };
    if s.is_empty() && n.kind() != Kind::Symlink {
        return Err(ENOENT);
    }
    let t = n.readlink()?;
    crate::fs::touch_atime(&*n, || mnt.get());
    let b = &t.as_bytes()[..t.len().min(size as usize)];
    uaccess::write_bytes(buf, b)?;
    Ok(b.len() as u64)
}

/// fchmodat (flags 0) and fchmodat2.
pub fn sys_fchmodat(dirfd: i32, p: u64, mode: u32, flags: u32) -> KResult<u64> {
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(EINVAL);
    }
    let (n, r) = lookup_flags_path(dirfd, p, flags)?;
    deny_ro_via(&n, &r)?;
    if n.kind() == Kind::Symlink {
        return Err(EOPNOTSUPP);
    }
    let m = chmod_mode(&*n, mode)?;
    n.set_mode(m)?;
    crate::fs::acl::chmod(&*n, m);
    notify(&n, &r, crate::inotify::IN_ATTRIB);
    Ok(0)
}

pub fn sys_fchmod(fd: i32, mode: u32) -> KResult<u64> {
    let f = file(fd)?;
    deny_ro_via(&f.node, &Via::Fd(f.clone()))?;
    let m = chmod_mode(&*f.node, mode)?;
    f.node.set_mode(m)?;
    crate::fs::acl::chmod(&*f.node, m);
    crate::inotify::file_event(&f, crate::inotify::IN_ATTRIB);
    Ok(0)
}

/// chmod: owner or privileged; an unprivileged caller outside the file's
/// group can't set setgid on a non-directory (silently dropped, as Linux).
fn chmod_mode(n: &dyn Node, mode: u32) -> KResult<u32> {
    attr::deny_change(n)?;
    perm::owner(n)?;
    let s = n.stat();
    if n.kind() != Kind::Dir && !perm::may_keep_sgid(&s) {
        return Ok(mode & !perm::S_ISGID);
    }
    Ok(mode)
}

/// chown with permission checks; a non-directory loses setuid (and
/// setgid if group-executable) when an id is set.
fn chown(n: &dyn Node, uid: u32, gid: u32) -> KResult<()> {
    // -1 keeps an id; others must be mapped in the caller's namespace.
    let id = |v: u32, gid: bool| -> KResult<Option<u32>> {
        if v == u32::MAX {
            Ok(None)
        } else {
            crate::userns::down(v, gid).map(Some).ok_or(EINVAL)
        }
    };
    let (u, g) = (id(uid, false)?, id(gid, true)?);
    if u.is_some() || g.is_some() {
        attr::deny_change(n)?;
    }
    let s = n.stat();
    perm::may_chown(&s, u, g)?;
    n.set_owner(u, g)?;
    // Any chown of a non-directory drops file capabilities (ATTR_KILL_PRIV).
    if n.kind() != Kind::Dir {
        let _ = n.xattr_remove(crate::task::cred::XATTR_NAME_CAPS);
    }
    if (u.is_some() || g.is_some()) && n.kind() != Kind::Dir {
        let mut kill = perm::S_ISUID;
        if s.mode & 0o010 != 0 {
            kill |= perm::S_ISGID;
        }
        if s.mode & kill != 0 {
            n.set_mode(s.mode & 0o7777 & !kill)?;
        }
    }
    Ok(())
}

pub fn sys_fchownat(dirfd: i32, p: u64, uid: u32, gid: u32, flags: u32) -> KResult<u64> {
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(EINVAL);
    }
    let (n, r) = lookup_flags_path(dirfd, p, flags)?;
    deny_ro_via(&n, &r)?;
    chown(&*n, uid, gid)?;
    notify(&n, &r, crate::inotify::IN_ATTRIB);
    Ok(0)
}

pub fn sys_fchown(fd: i32, uid: u32, gid: u32) -> KResult<u64> {
    let f = file(fd)?;
    deny_ro_via(&f.node, &Via::Fd(f.clone()))?;
    chown(&*f.node, uid, gid)?;
    crate::inotify::file_event(&f, crate::inotify::IN_ATTRIB);
    Ok(0)
}

pub fn sys_umask(m: u32) -> KResult<u64> {
    let fs = current().fs();
    let mut f = fs.lock();
    let old = f.umask;
    f.umask = m & 0o777;
    Ok(old as u64)
}

pub fn sys_truncate(p: u64, len: i64) -> KResult<u64> {
    if len < 0 {
        return Err(EINVAL);
    }
    let s = user_path(p)?;
    let r = lookup_at(AT_FDCWD, &s, true)?;
    if r.node.kind() == Kind::Dir {
        return Err(EISDIR);
    }
    if r.node.kind() == Kind::File {
        deny_ro(&r.path)?;
    }
    perm::check(&*r.node, MAY_WRITE)?;
    attr::deny_append(&*r.node)?;
    crate::landlock::check_path(&r.path, Some(&r.node), crate::landlock::FS_TRUNCATE)?;
    crate::fs::locks::break_lease(&r.node, O_WRONLY)?;
    perm::kill_priv(&*r.node);
    r.node.truncate(len as u64)?;
    crate::inotify::entry_event(
        r.parent.as_deref(),
        &r.path,
        &*r.node,
        crate::inotify::IN_MODIFY,
    );
    Ok(0)
}

pub fn sys_ftruncate(fd: i32, len: i64) -> KResult<u64> {
    if len < 0 {
        return Err(EINVAL);
    }
    ftruncate_file(&file(fd)?, len)
}

/// The *_file forms work on an open file, for io_uring's registered files.
pub fn ftruncate_file(f: &Arc<File>, len: i64) -> KResult<u64> {
    if len < 0 {
        return Err(EINVAL);
    }
    if !f.writable() {
        return Err(EINVAL);
    }
    attr::deny_append(&*f.node)?;
    if f.landlock_denied
        .load(core::sync::atomic::Ordering::Relaxed)
        & crate::landlock::FS_TRUNCATE
        != 0
    {
        return Err(EACCES);
    }
    perm::kill_priv(&*f.node);
    f.node.truncate(len as u64)?;
    crate::inotify::file_event(f, crate::inotify::IN_MODIFY);
    Ok(0)
}

/// fallocate(2) with vfs_fallocate's checks, in its order; the filesystem
/// decides which modes it supports.
pub fn sys_fallocate(fd: i32, mode: i32, off: i64, len: i64) -> KResult<u64> {
    fallocate_file(&*file(fd)?, mode, off, len)
}

pub fn fallocate_file(f: &File, mode: i32, off: i64, len: i64) -> KResult<u64> {
    const PUNCH: u32 = 0x02;
    const COLLAPSE: u32 = 0x08;
    const ZERO: u32 = 0x10;
    const INSERT: u32 = 0x20;
    const UNSHARE: u32 = 0x40;
    const WRITE_ZEROES: u32 = 0x80;
    const MODES: u32 = PUNCH | COLLAPSE | ZERO | INSERT | UNSHARE | WRITE_ZEROES;
    let mode = mode as u32;
    let keep = mode & FALLOC_FL_KEEP_SIZE != 0;
    if off < 0 || len <= 0 {
        return Err(EINVAL);
    }
    if mode & !(MODES | FALLOC_FL_KEEP_SIZE) != 0 {
        return Err(EOPNOTSUPP);
    }
    match mode & MODES {
        0 | UNSHARE | ZERO => {}
        PUNCH if keep => {}
        COLLAPSE | INSERT | WRITE_ZEROES if !keep => {}
        _ => return Err(EOPNOTSUPP),
    }
    if !f.writable() {
        return Err(EBADF);
    }
    // Growing the file is an append.
    if mode & MODES != 0 {
        attr::deny_append(&*f.node)?;
    }
    if attr::immutable(&*f.node) {
        return Err(EPERM);
    }
    match f.node.kind() {
        Kind::Fifo => return Err(ESPIPE),
        Kind::Dir => return Err(EISDIR),
        Kind::File | Kind::BlockDev => {}
        _ => return Err(ENODEV),
    }
    if off.checked_add(len).is_none() {
        return Err(EFBIG);
    }
    f.node.fallocate(mode, off as u64, len as u64)?;
    Ok(0)
}

const UTIME_NOW: i64 = 0x3fff_ffff;
const UTIME_OMIT: i64 = 0x3fff_fffe;

/// `given`: times were passed at all, even as now or omitted (ATTR_TIMES_SET).
fn may_set_times(n: &dyn Node, given: bool, explicit: bool) -> KResult<()> {
    if given {
        attr::deny_change(n)?;
    } else if attr::immutable(n) {
        return Err(EPERM);
    }
    match perm::owner(n) {
        Ok(()) => Ok(()),
        Err(e) if explicit => Err(e),
        Err(_) => perm::check(n, MAY_WRITE),
    }
}

/// Linux do_utimes: a null path with a real dirfd works on that fd; then
/// vfs_utimes checks the nanoseconds. `times` is [(sec, nsec); 2].
fn do_utimes(dirfd: i32, p: u64, times: Option<[(i64, i64); 2]>, flags: u32) -> KResult<u64> {
    let (n, r) = if p == 0 && dirfd != AT_FDCWD {
        if flags != 0 {
            return Err(EINVAL);
        }
        let f = file(dirfd)?;
        (f.node.clone(), Via::Fd(f))
    } else {
        if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
            return Err(EINVAL);
        }
        lookup_flags_path(dirfd, p, flags)?
    };
    let valid = |ns: i64| ns == UTIME_NOW || ns == UTIME_OMIT || (0..=999_999_999).contains(&ns);
    let mut times = times;
    if let Some([(_, an), (_, mn)]) = times {
        if !valid(an) || !valid(mn) {
            return Err(EINVAL);
        }
        if an == UTIME_NOW && mn == UTIME_NOW {
            times = None;
        }
    }
    deny_ro_via(&n, &r)?;
    let now = Timespec::now();
    let (a, m) = match times {
        None => {
            may_set_times(&*n, false, false)?;
            (Some(now), Some(now))
        }
        Some([(asec, ans), (msec, mns)]) => {
            let conv = |sec: i64, nsec: i64| match nsec {
                UTIME_NOW => Some(now),
                UTIME_OMIT => None,
                _ => Some(Timespec { sec, nsec }),
            };
            let explicit = |ns: i64| ns != UTIME_NOW && ns != UTIME_OMIT;
            may_set_times(&*n, true, explicit(ans) || explicit(mns))?;
            (conv(asec, ans), conv(msec, mns))
        }
    };
    n.set_times(a, m)?;
    notify(&n, &r, crate::inotify::IN_ATTRIB);
    Ok(0)
}

pub fn sys_utimensat(dirfd: i32, p: u64, times: u64, flags: u32) -> KResult<u64> {
    // Linux copies the times first; two UTIME_OMITs do nothing at all, not
    // even the lookup.
    let t = if times == 0 {
        None
    } else {
        let [as_, an, ms, mn]: [i64; 4] = uaccess::read(times)?;
        if an == UTIME_OMIT && mn == UTIME_OMIT {
            return Ok(0);
        }
        Some([(as_, an), (ms, mn)])
    };
    do_utimes(dirfd, p, t, flags)
}

/// utimes and futimesat: timevals, checked before the path.
pub fn sys_utimes(dirfd: i32, p: u64, times: u64) -> KResult<u64> {
    let t = if times == 0 {
        None
    } else {
        let [as_, au, ms, mu]: [i64; 4] = uaccess::read(times)?;
        let ok = |u: i64| (0..1_000_000).contains(&u);
        if !ok(au) || !ok(mu) {
            return Err(EINVAL);
        }
        Some([(as_, au * 1000), (ms, mu * 1000)])
    };
    do_utimes(dirfd, p, t, 0)
}

pub fn sys_utime(p: u64, times: u64) -> KResult<u64> {
    let t = if times == 0 {
        None
    } else {
        let [a, m]: [i64; 2] = uaccess::read(times)?;
        Some([(a, 0), (m, 0)])
    };
    do_utimes(AT_FDCWD, p, t, 0)
}

// ---- descriptors ----

pub fn sys_dup(fd: i32) -> KResult<u64> {
    let f = file(fd)?;
    install_fd(f, false)
}

pub fn sys_dup3(old: i32, new: i32, flags: u32, dup2: bool) -> KResult<u64> {
    // dup3: flags, then old == new, before the descriptor (Linux ksys_dup3).
    if !dup2 && (flags & !O_CLOEXEC != 0 || old == new) {
        return Err(EINVAL);
    }
    let f = file(old)?;
    if old == new {
        return if dup2 { Ok(new as u64) } else { Err(EINVAL) };
    }
    if new < 0 || new as usize >= MAX_FDS {
        return Err(EBADF);
    }
    let prev = current()
        .files()
        .lock()
        .replace(new, f, flags & O_CLOEXEC != 0)?;
    drop(prev);
    Ok(new as u64)
}

pub fn sys_fcntl(fd: i32, cmd: i32, arg: u64) -> KResult<u64> {
    let files = current().files();
    // check_fcntl_cmd: an O_PATH descriptor allows only these.
    if !matches!(cmd, 0 | 1 | 2 | 3 | 1027 | 1028 | 1030)
        && files.lock().get(fd)?.flags() & O_PATH != 0
    {
        return Err(EBADF);
    }
    match cmd {
        0 | 1030 => {
            let f = files.lock().get(fd)?;
            let limit = current().process.rlimits.lock()[7].0 as usize;
            Ok(files.lock().alloc(f, cmd == 1030, arg as usize, limit)? as u64)
        }
        1 => Ok(files.lock().entry_mut(fd)?.cloexec as u64),
        2 => {
            files.lock().entry_mut(fd)?.cloexec = arg & 1 != 0;
            Ok(0)
        }
        3 => Ok(files.lock().get(fd)?.flags() as u64),
        4 => {
            let f = files.lock().get(fd)?;
            setfl(&f, fd, arg as u32)
        }
        8 => {
            // F_SETOWN: negative for a process group.
            let who = arg as i32;
            if who == i32::MIN {
                return Err(EINVAL);
            }
            let f = files.lock().get(fd)?;
            if who < 0 {
                crate::fasync::setown(&f, crate::fasync::OwnerType::Pgrp, -who)?;
            } else {
                crate::fasync::setown(&f, crate::fasync::OwnerType::Pid, who)?;
            }
            Ok(0)
        }
        9 => {
            // F_GETOWN
            let f = files.lock().get(fd)?;
            Ok(crate::fasync::getown(&f) as u64)
        }
        10 => {
            // F_SETSIG
            if arg > 64 {
                return Err(EINVAL);
            }
            files.lock().get(fd)?.fown.lock().sig = arg as u32;
            Ok(0)
        }
        11 => Ok(files.lock().get(fd)?.fown.lock().sig as u64), // F_GETSIG
        15 => {
            // F_SETOWN_EX
            let f = files.lock().get(fd)?;
            let o: [i32; 2] = uaccess::read(arg)?;
            let ty = match o[0] {
                0 => crate::fasync::OwnerType::Tid,
                1 => crate::fasync::OwnerType::Pid,
                2 => crate::fasync::OwnerType::Pgrp,
                _ => return Err(EINVAL),
            };
            crate::fasync::setown(&f, ty, o[1])?;
            Ok(0)
        }
        16 => {
            // F_GETOWN_EX
            let f = files.lock().get(fd)?;
            let (ty, nr) = crate::fasync::getown_ex(&f);
            uaccess::write(arg, [ty, nr])?;
            Ok(0)
        }
        1027 => {
            // F_DUPFD_QUERY: the same open file?
            let (a, b) = {
                let t = files.lock();
                (t.get(fd)?, t.get(arg as i32)?)
            };
            Ok(Arc::ptr_eq(&a, &b) as u64)
        }
        1028 => {
            // F_CREATED_QUERY
            let f = files.lock().get(fd)?;
            Ok(f.created.load(core::sync::atomic::Ordering::Relaxed) as u64)
        }
        1035 | 1036 => {
            // F_GET_RW_HINT / F_SET_RW_HINT: the inode's write-life hint.
            let f = files.lock().get(fd)?;
            let st = f.node.stat();
            if cmd == 1035 {
                let h = RW_HINTS.lock().get(&(st.dev, st.ino)).copied().unwrap_or(0);
                uaccess::write(arg, h)?;
            } else {
                perm::owner(&*f.node)?;
                let h: u64 = uaccess::read(arg)?;
                if h > 5 {
                    return Err(EINVAL);
                }
                RW_HINTS.lock().insert((st.dev, st.ino), h);
            }
            Ok(0)
        }
        5 | 6 | 7 | 36 | 37 | 38 => {
            let (f, owner) = {
                let t = files.lock();
                (t.get(fd)?, t.owner())
            };
            drop(files);
            crate::fs::locks::fcntl(&f, owner, cmd, arg)
        }
        1031 | 1032 => {
            let f = files.lock().get(fd)?;
            let end = crate::pipe::as_end(&*f.node).ok_or(EBADF)?;
            if cmd == 1031 {
                end.set_size(arg as u32)
            } else {
                Ok(end.size())
            }
        }
        // F_ADD_SEALS / F_GET_SEALS
        1024 => {
            // F_SETLEASE
            let f = files.lock().get(fd)?;
            crate::fs::locks::setlease(&f, fd, arg)
        }
        1025 => {
            // F_GETLEASE
            let f = files.lock().get(fd)?;
            Ok(crate::fs::locks::getlease(&f))
        }
        1026 => {
            // F_NOTIFY
            let f = files.lock().get(fd)?;
            let owner = files.lock().owner();
            crate::inotify::dnotify(&f, fd, owner, arg as u32)
        }
        1033 => {
            let f = files.lock().get(fd)?;
            add_seals(&f, arg as u32)
        }
        1034 => {
            let f = files.lock().get(fd)?;
            let s = f.node.seals().ok_or(EINVAL)?;
            Ok(s.load(core::sync::atomic::Ordering::Relaxed) as u64)
        }
        _ => {
            files.lock().get(fd)?;
            Err(EINVAL)
        }
    }
}

pub fn sys_flock(fd: i32, op: i32) -> KResult<u64> {
    // LOCK_MAND requests are ignored (Linux removed them); the operation
    // is checked before the descriptor.
    if op & 32 != 0 {
        return Ok(0);
    }
    if !matches!(op & !4, 1 | 2 | 8) {
        return Err(EINVAL);
    }
    let f = file(fd)?;
    if f.flags() & O_PATH != 0 {
        return Err(EBADF);
    }
    crate::fs::locks::flock(&f, op)
}

pub fn sys_ioctl(fd: i32, cmd: u32, arg: u64) -> KResult<u64> {
    let f = io_file(fd)?;
    match cmd {
        0x5451 => {
            current().files().lock().entry_mut(fd)?.cloexec = true;
            Ok(0)
        } // FIOCLEX
        0x5450 => {
            current().files().lock().entry_mut(fd)?.cloexec = false;
            Ok(0)
        } // FIONCLEX
        0x5421 => {
            // FIONBIO
            let on: i32 = uaccess::read(arg)?;
            let fl = f.flags();
            let n = if on != 0 {
                fl | O_NONBLOCK
            } else {
                fl & !O_NONBLOCK
            };
            f.flags.store(n, core::sync::atomic::Ordering::Relaxed);
            Ok(0)
        }
        0x5452 => {
            // FIOASYNC: like F_SETFL's O_ASYNC, but ENOTTY where the file
            // has no signal-driven I/O.
            let on = uaccess::read::<i32>(arg)? != 0;
            let old = f.flags();
            if on != (old & O_ASYNC != 0) {
                if !crate::fasync::set_async(&f, fd, on) {
                    return Err(ENOTTY);
                }
                f.flags
                    .store(old ^ O_ASYNC, core::sync::atomic::Ordering::Relaxed);
            }
            Ok(0)
        }
        0x541b if f.node.kind() == Kind::File && !f.node.is_stream() => {
            let pos = *f.pos.lock();
            uaccess::write::<i32>(arg, f.node.stat().size.saturating_sub(pos) as i32)?;
            Ok(0)
        }
        c if crate::net::neigh::is_arp(c) => match f.node.as_socket() {
            Some(s) if matches!(s.domain(), 2 | 17) => crate::net::neigh::ioctl(&s.netns(), c, arg),
            Some(_) => Err(ENOTTY),
            None => f.node.ioctl(cmd, arg),
        },
        c if crate::net::iface::is_ifreq(c) => match f.node.as_socket() {
            Some(s) if matches!(c, 0x890b | 0x890c) => match s.domain() {
                // AF_PACKET's are AF_INET's.
                2 | 17 => crate::net::fib::ioctl(&s.netns(), c == 0x890b, arg),
                10 => crate::net::fib6::ioctl(&s.netns(), c == 0x890b, arg),
                _ => Err(ENOTTY),
            },
            Some(s) if crate::net::iface::is_addr(c) => match s.domain() {
                2 | 17 => crate::net::iface::ioctl(&s.netns(), cmd, arg),
                10 => crate::net::iface::ioctl6(&s.netns(), cmd, arg),
                _ => Err(ENOTTY),
            },
            Some(s) => crate::net::iface::ioctl(&s.netns(), cmd, arg),
            None => f.node.ioctl(cmd, arg),
        },
        _ => {
            // Landlock: device ioctls need IOCTL_DEV when the file was opened
            // (FIOASYNC, FIOQSIZE, FIFREEZE/FITHAW, FIEMAP, FIGETBSZ, the
            // filesystem UUID and sysfs path and the
            // clone/dedupe ioctls are always allowed).
            if matches!(f.node.kind(), Kind::CharDev | Kind::BlockDev)
                && f.landlock_denied
                    .load(core::sync::atomic::Ordering::Relaxed)
                    & crate::landlock::FS_IOCTL_DEV
                    != 0
                && !matches!(
                    cmd,
                    0x5452
                        | 0x5460
                        | 0xc0045877
                        | 0xc0045878
                        | 0xc020660b
                        | 0x2
                        | 0x8011_1500
                        | 0x8081_1501
                        | 0x40049409
                        | 0x4020940d
                        | 0xc0189436
                )
            {
                return Err(EACCES);
            }
            if let Some(r) = super::fileioctl::ioctl(&f, cmd, arg)
                .or_else(|| crate::net::socket::ioctl(&f, cmd, arg))
            {
                return r;
            }
            f.node.ioctl(cmd, arg)
        }
    }
}

const SPLICE_F_NONBLOCK: u32 = 2;
const SPLICE_F_MORE: u32 = 4;

fn splice_pipe_err(r: KResult<usize>) -> KResult<u64> {
    if r == Err(EPIPE) {
        crate::task::signal::send_thread(&crate::task::current_arc(), crate::task::signal::SIGPIPE);
    }
    r.map(|n| n as u64)
}

pub fn sys_tee(inp: i32, out: i32, len: usize, flags: u32) -> KResult<u64> {
    // MOVE, NONBLOCK, MORE and GIFT are accepted. Only NONBLOCK affects tee.
    if flags & !0xf != 0 {
        return Err(EINVAL);
    }
    if len == 0 {
        return Ok(0);
    }
    tee_files(&*io_file(inp)?, &*io_file(out)?, len, flags)
}

pub fn tee_files(src: &File, dst: &File, len: usize, flags: u32) -> KResult<u64> {
    if !src.readable() || !dst.writable() {
        return Err(EBADF);
    }
    let (Some(a), Some(b)) = (
        crate::pipe::as_end(&*src.node),
        crate::pipe::as_end(&*dst.node),
    ) else {
        return Err(EINVAL);
    };
    let nonblock = flags & SPLICE_F_NONBLOCK != 0 || src.nonblock() || dst.nonblock();
    splice_pipe_err(crate::pipe::transfer(a, b, len, nonblock, false))
}

/// An explicit splice offset: EINVAL on a file without positional I/O or
/// for a negative value.
fn splice_off(f: &File, o: Option<i64>, write: bool) -> KResult<Option<u64>> {
    let Some(o) = o else {
        return Ok(None);
    };
    let no_pos = (f.node.is_stream() && !f.node.pread_ok()) || (write && f.node.no_pwrite());
    if no_pos || o < 0 {
        return Err(EINVAL);
    }
    Ok(Some(o as u64))
}

pub fn sys_splice(
    inp: i32,
    offin: u64,
    out: i32,
    offout: u64,
    len: usize,
    flags: u32,
) -> KResult<u64> {
    // Linux's order: a zero length first, then the flags, the fds, a pipe
    // given an offset, and the offsets read (EFAULT) before anything else.
    if len == 0 {
        return Ok(0);
    }
    if flags & !0xf != 0 {
        return Err(EINVAL);
    }
    let (src, dst) = (io_file(inp)?, io_file(out)?);
    let at = [offin, offout].map(|p| (p != 0).then_some(p));
    // Checked before the offsets are read.
    for (f, p) in [(&src, offin), (&dst, offout)] {
        if p != 0 && crate::pipe::as_end(&*f.node).is_some() {
            return Err(ESPIPE);
        }
    }
    let mut off = [None, None];
    for k in [1, 0] {
        if let Some(p) = at[k] {
            off[k] = Some(uaccess::read::<i64>(p)?);
        }
    }
    let n = splice_files(&src, &dst, &mut off, len, flags)?;
    for k in 0..2 {
        if let (Some(p), Some(o)) = (at[k], off[k]) {
            uaccess::write::<i64>(p, o)?;
        }
    }
    Ok(n)
}

/// Splice between open files, at the offsets given (in, out), which move.
pub fn splice_files(
    src: &Arc<File>,
    dst: &Arc<File>,
    offs: &mut [Option<i64>; 2],
    len: usize,
    flags: u32,
) -> KResult<u64> {
    let [offin, offout] = *offs;
    let ipipe = crate::pipe::as_end(&*src.node);
    let opipe = crate::pipe::as_end(&*dst.node);
    if (ipipe.is_some() && offin.is_some()) || (opipe.is_some() && offout.is_some()) {
        return Err(ESPIPE);
    }
    if !src.readable() || !dst.writable() {
        return Err(EBADF);
    }
    let nb = flags & SPLICE_F_NONBLOCK != 0;
    let r = match (ipipe, opipe) {
        (Some(a), Some(b)) => {
            let nonblock = nb || src.nonblock() || dst.nonblock();
            splice_pipe_err(crate::pipe::transfer(a, b, len, nonblock, true))
        }
        (Some(a), None) => {
            let mut off = splice_off(dst, offout, true)?;
            if dst.flags() & O_APPEND != 0 {
                return Err(EINVAL);
            }
            if (len as i64) < 0 || off.is_some_and(|o| (o as i64).checked_add(len as i64).is_none())
            {
                return Err(EINVAL);
            }
            let data = a.take(len.min(crate::pipe::PIPE_BUF_SIZE), nb || src.nonblock())?;
            let mut done = 0;
            let mut err = None;
            while done < data.len() {
                let w = match off {
                    Some(o) => dst
                        .node
                        .write_at(o + done as u64, &data[done..], dst.nonblock()),
                    None => match dst.node.as_socket() {
                        Some(s) if flags & SPLICE_F_MORE != 0 => s.sendto(
                            &data[done..],
                            crate::net::socket::MSG_MORE | crate::net::socket::MSG_NOSIGNAL,
                            None,
                            dst.nonblock(),
                        ),
                        _ => dst.write(&data[done..]),
                    },
                };
                match w {
                    Ok(0) => break,
                    Ok(n) => done += n,
                    Err(e) => {
                        err = Some(e);
                        break;
                    }
                }
            }
            if done < data.len() {
                a.untake(&data[done..]);
            }
            if let Some(o) = off.as_mut() {
                *o += done as u64;
                offs[1] = Some(*o as i64);
            }
            match err {
                Some(e) if done == 0 => {
                    if e == EPIPE {
                        super::net::sigpipe(dst);
                    }
                    Err(e)
                }
                _ => Ok(done as u64),
            }
        }
        (None, Some(b)) => {
            let off = splice_off(src, offin, false)?;
            if src.node.kind() == Kind::Dir {
                return Err(EINVAL);
            }
            if (len as i64) < 0 || off.is_some_and(|o| (o as i64).checked_add(len as i64).is_none())
            {
                return Err(EINVAL);
            }
            let space = match b.wait_space(nb || dst.nonblock()) {
                Ok(n) => n,
                Err(e) => return splice_pipe_err(Err(e)),
            };
            let mut buf = vec![0u8; len.min(space)];
            let nonblock = nb || dst.nonblock() || src.nonblock();
            let n = match off {
                Some(o) => src.read_at(o, &mut buf, nonblock)?,
                None if src.node.is_stream() => src.node.read_at(0, &mut buf, nonblock)?,
                None => src.read(&mut buf)?,
            };
            if src.node.kind() == Kind::File {
                src.accessed();
            }
            if n > 0 {
                splice_pipe_err(b.put(&buf[..n]).map(|_| n))?;
            }
            if let Some(o) = off {
                offs[0] = Some((o + n as u64) as i64);
            }
            Ok(n as u64)
        }
        (None, None) => Err(EINVAL),
    };
    if r.is_ok() {
        io_event(src, &r, crate::inotify::IN_ACCESS);
        io_event(dst, &r, crate::inotify::IN_MODIFY);
    }
    r
}

/// vmsplice: user memory to a pipe's write end, or a pipe's read end to user
/// memory. Only SPLICE_F_NONBLOCK makes it nonblocking, not O_NONBLOCK.
pub fn sys_vmsplice(fd: i32, iov: u64, cnt: u64, flags: u32) -> KResult<u64> {
    if flags & !0xf != 0 {
        return Err(EINVAL);
    }
    let f = io_file(fd)?;
    let write = f.writable();
    if !write && !f.readable() {
        return Err(EBADF);
    }
    let segs = iovecs(iov, cnt)?;
    if segs.iter().any(|&(_, l)| (l as i64) < 0) {
        return Err(EINVAL);
    }
    let total = segs.iter().fold(0u64, |t, &(_, l)| t.saturating_add(l));
    if total == 0 {
        return Ok(0);
    }
    let end = crate::pipe::as_end(&*f.node).ok_or(EBADF)?;
    let nonblock = flags & SPLICE_F_NONBLOCK != 0;
    if write {
        let space = match end.wait_space(nonblock) {
            Ok(n) => n,
            Err(e) => return splice_pipe_err(Err(e)),
        };
        // Gather up to the free space, stopping at the first fault.
        let mut data = Vec::new();
        for (b, l) in segs {
            let want = (l as usize).min(space - data.len());
            match uaccess::read_vec(b, want) {
                Ok(v) => data.extend(v),
                Err(e) if data.is_empty() => return Err(e),
                Err(_) => break,
            }
            if data.len() == space {
                break;
            }
        }
        splice_pipe_err(end.put(&data).map(|_| data.len()))
    } else {
        let data = end.take((total as usize).min(crate::pipe::PIPE_BUF_SIZE), nonblock)?;
        let mut done = 0;
        for (b, l) in segs {
            if done == data.len() {
                break;
            }
            let n = (l as usize).min(data.len() - done);
            if let Err(e) = uaccess::write_bytes(b, &data[done..done + n]) {
                // As Linux, a fault leaves the whole buffer in the pipe.
                end.untake(&data);
                return Err(e);
            }
            done += n;
        }
        Ok(done as u64)
    }
}

pub fn sys_pipe2(fds: u64, flags: u32) -> KResult<u64> {
    let [rf, wf] = pipe_files(flags)?;
    let cloexec = flags & O_CLOEXEC != 0;
    let a = install_fd(rf, cloexec)?;
    let b = match install_fd(wf, cloexec) {
        Ok(b) => b,
        Err(e) => {
            let _ = current().files().lock().close(a as i32);
            return Err(e);
        }
    };
    uaccess::write::<[i32; 2]>(fds, [a as i32, b as i32])?;
    Ok(0)
}

pub fn pipe_files(flags: u32) -> KResult<[Arc<File>; 2]> {
    // O_NOTIFICATION_PIPE is O_EXCL's bit.
    if flags & !(O_CLOEXEC | O_NONBLOCK | O_DIRECT | O_EXCL) != 0 {
        return Err(EINVAL);
    }
    let (r, w) = crate::pipe::new_pair(flags & O_DIRECT != 0, flags & O_EXCL != 0)?;
    let rf = File::new(r, O_RDONLY | (flags & O_NONBLOCK), String::new());
    let wf = File::new(
        w,
        O_WRONLY | (flags & (O_NONBLOCK | O_DIRECT)),
        String::new(),
    );
    Ok([rf, wf])
}

pub fn sys_signalfd4(fd: i32, mask: u64, size: u64, flags: u32) -> KResult<u64> {
    use crate::signalfd::SignalFd;
    if size != 8 || flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
        return Err(EINVAL);
    }
    let m: u64 = uaccess::read(mask)?;
    if fd != -1 {
        let f = file(fd)?;
        let s = f.node.as_any().downcast_ref::<SignalFd>().ok_or(EINVAL)?;
        s.set_mask(m);
        return Ok(fd as u64);
    }
    install_fd(
        File::new(
            SignalFd::new(m),
            O_RDWR | (flags & O_NONBLOCK),
            String::new(),
        ),
        flags & O_CLOEXEC != 0,
    )
}

pub fn sys_eventfd2(init: u64, flags: u32) -> KResult<u64> {
    if flags & !(1 | O_NONBLOCK | O_CLOEXEC) != 0 {
        return Err(EINVAL);
    }
    let node = crate::eventfd::EventFd::new(init as u32 as u64, flags);
    install_fd(
        File::new(
            node,
            O_RDWR | (flags & O_NONBLOCK),
            "anon_inode:[eventfd]".into(),
        ),
        flags & O_CLOEXEC != 0,
    )
}

pub fn sys_epoll_create1(flags: u32) -> KResult<u64> {
    if flags & !O_CLOEXEC != 0 {
        return Err(EINVAL);
    }
    install_fd(
        File::new(
            crate::epoll::Epoll::new(),
            O_RDWR,
            "anon_inode:[eventpoll]".into(),
        ),
        flags & O_CLOEXEC != 0,
    )
}

fn epoll_of(f: &Arc<File>) -> KResult<Arc<crate::epoll::Epoll>> {
    let n = f.node.clone();
    if n.as_any().downcast_ref::<crate::epoll::Epoll>().is_none() {
        return Err(EINVAL);
    }
    // SAFETY: the concrete type was checked just above.
    Ok(unsafe { Arc::from_raw(Arc::into_raw(n) as *const crate::epoll::Epoll) })
}

pub fn sys_epoll_ctl(epfd: i32, op: i32, fd: i32, ev: u64) -> KResult<u64> {
    // Linux copies the event before looking at either descriptor.
    let (events, data) = if op == crate::epoll::CTL_DEL {
        (0, 0)
    } else {
        let e: u32 = uaccess::read(ev)?;
        let d: u64 = uaccess::read(ev + 4)?;
        (crate::epoll::valid_events(e), d)
    };
    let ef = file(epfd)?;
    let tf = file(fd)?;
    if Arc::ptr_eq(&ef, &tf) {
        return Err(EINVAL);
    }
    let ep = epoll_of(&ef)?;
    ep.ctl(op, fd, &tf, events, data)?;
    Ok(0)
}

fn epoll_wait_common(
    epfd: i32,
    evs: u64,
    max: i32,
    timeout: Option<u64>,
    sigmask: u64,
    sigsetsize: u64,
) -> KResult<u64> {
    // Linux's order: the signal mask, the descriptor, the count, the
    // buffer, then the type.
    if sigmask != 0 {
        if sigsetsize != 8 {
            return Err(EINVAL);
        }
        uaccess::read::<u64>(sigmask)?;
    }
    let f = file(epfd)?;
    epoll_events(&f, evs, max, |ep, n| {
        with_sigmask(sigmask, || ep.wait(n, timeout))
    })
}

/// Tell what `wait` gets of the epoll file `f`, `max` events at most.
pub fn epoll_events(
    f: &Arc<File>,
    evs: u64,
    max: i32,
    wait: impl FnOnce(&crate::epoll::Epoll, usize) -> KResult<Vec<crate::epoll::Hit>>,
) -> KResult<u64> {
    if max <= 0 || max > (i32::MAX / 12) {
        return Err(EINVAL);
    }
    if !uaccess::access_ok(evs, max as u64 * 12) {
        return Err(EFAULT);
    }
    let ep = epoll_of(f)?;
    let v = wait(&ep, max as usize)?;
    for (k, h) in v.iter().enumerate() {
        let p = evs + k as u64 * 12;
        let r =
            uaccess::write::<u32>(p, h.events).and_then(|_| uaccess::write::<u64>(p + 4, h.data));
        if let Err(e) = r {
            // Events not copied stay pending; report what was (as Linux).
            ep.rollback(&v[k..]);
            return if k == 0 { Err(e) } else { Ok(k as u64) };
        }
    }
    Ok(v.len() as u64)
}

pub fn sys_epoll_pwait(
    epfd: i32,
    evs: u64,
    max: i32,
    timeout_ms: i32,
    sigmask: u64,
    sigsetsize: u64,
) -> KResult<u64> {
    let t = (timeout_ms >= 0).then(|| timeout_ms as u64 * 1_000_000);
    epoll_wait_common(epfd, evs, max, t, sigmask, sigsetsize)
}

pub fn sys_epoll_pwait2(
    epfd: i32,
    evs: u64,
    max: i32,
    tsp: u64,
    sigmask: u64,
    sigsetsize: u64,
) -> KResult<u64> {
    let t = if tsp == 0 {
        None
    } else {
        let s: i64 = uaccess::read(tsp)?;
        let ns: i64 = uaccess::read(tsp + 8)?;
        if s < 0 || !(0..1_000_000_000).contains(&ns) {
            return Err(EINVAL);
        }
        Some(s as u64 * 1_000_000_000 + ns as u64)
    };
    epoll_wait_common(epfd, evs, max, t, sigmask, sigsetsize)
}

pub fn sys_inotify_init1(flags: u32) -> KResult<u64> {
    if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
        return Err(EINVAL);
    }
    install_fd(
        File::new(
            crate::inotify::Inotify::new(),
            O_RDONLY | (flags & O_NONBLOCK),
            "anon_inode:inotify".into(),
        ),
        flags & O_CLOEXEC != 0,
    )
}

fn inotify_of(fd: i32) -> KResult<Arc<crate::inotify::Inotify>> {
    let n = file(fd)?.node.clone();
    if n.as_any()
        .downcast_ref::<crate::inotify::Inotify>()
        .is_none()
    {
        return Err(EINVAL);
    }
    // SAFETY: the concrete type was checked just above.
    Ok(unsafe { Arc::from_raw(Arc::into_raw(n) as *const crate::inotify::Inotify) })
}

pub fn sys_inotify_add_watch(fd: i32, p: u64, mask: u32) -> KResult<u64> {
    use crate::inotify::*;
    // Linux's ALL_INOTIFY_BITS (IN_UNMOUNT is 0x2000); the mask is checked
    // before the descriptor.
    const ALL: u32 = IN_ALL_EVENTS
        | 0x2000
        | IN_Q_OVERFLOW
        | IN_IGNORED
        | IN_ONLYDIR
        | IN_DONT_FOLLOW
        | IN_EXCL_UNLINK
        | IN_MASK_ADD
        | IN_MASK_CREATE
        | IN_ISDIR
        | IN_ONESHOT;
    if mask & !ALL != 0 || mask & ALL == 0 {
        return Err(EINVAL);
    }
    let f = file(fd)?;
    if mask & IN_MASK_ADD != 0 && mask & IN_MASK_CREATE != 0 {
        return Err(EINVAL);
    }
    drop(f);
    let ino = inotify_of(fd)?;
    let s = user_path(p)?;
    let follow = mask & crate::inotify::IN_DONT_FOLLOW == 0;
    let n = lookup_at(AT_FDCWD, &s, follow)?.node;
    Ok(ino.add_watch(&n, mask)? as u64)
}

pub fn sys_inotify_rm_watch(fd: i32, wd: i32) -> KResult<u64> {
    inotify_of(fd)?.rm_watch(wd)?;
    Ok(0)
}

/// Write-life hints (F_SET_RW_HINT) by inode.
static RW_HINTS: crate::sync::SpinLock<alloc::collections::BTreeMap<(u64, u64), u64>> =
    crate::sync::SpinLock::new(alloc::collections::BTreeMap::new());

/// F_SETFL (Linux setfl): O_NOATIME needs ownership (EPERM); O_DIRECT
/// needs support (EINVAL) except on FIFOs, where it is packet mode;
/// O_ASYNC joins the file's fasync lists and is dropped where there are none.
fn setfl(f: &Arc<File>, fd: i32, arg: u32) -> KResult<u64> {
    const MASK: u32 = O_APPEND | O_NONBLOCK | O_ASYNC | O_DIRECT | O_NOATIME;
    let old = f.flags();
    let mut arg = arg & MASK;
    if (arg ^ old) & O_APPEND != 0 {
        attr::deny_append(&*f.node)?;
    }
    if arg & O_NOATIME != 0 && old & O_NOATIME == 0 {
        perm::owner(&*f.node)?;
    }
    let fifo = f.node.kind() == Kind::Fifo;
    if arg & O_DIRECT != 0 && !fifo && !f.node.can_odirect() {
        return Err(EINVAL);
    }
    if (arg ^ old) & O_ASYNC != 0 && !crate::fasync::set_async(f, fd, arg & O_ASYNC != 0) {
        arg &= !O_ASYNC;
    }
    if let Some(end) = crate::pipe::as_end(&*f.node) {
        end.set_packet(arg & O_DIRECT != 0);
    }
    f.flags
        .store(arg | (old & !MASK), core::sync::atomic::Ordering::Relaxed);
    Ok(0)
}

/// F_ADD_SEALS (memfd_add_seals): needs a writable descriptor; a write
/// seal waits for no shared mapping that may write (EBUSY here); EXEC on
/// an executable file implies the write seals.
fn add_seals(f: &File, seals: u32) -> KResult<u64> {
    const ALL: u32 = F_SEAL_SEAL
        | F_SEAL_SHRINK
        | F_SEAL_GROW
        | F_SEAL_WRITE
        | F_SEAL_FUTURE_WRITE
        | F_SEAL_EXEC;
    if !f.writable() {
        return Err(EPERM);
    }
    if seals & !ALL != 0 {
        return Err(EINVAL);
    }
    let cur = f.node.seals().ok_or(EINVAL)?;
    let old = cur.load(core::sync::atomic::Ordering::Relaxed);
    if old & F_SEAL_SEAL != 0 {
        return Err(EPERM);
    }
    let mut seals = seals;
    if seals & F_SEAL_WRITE != 0
        && old & F_SEAL_WRITE == 0
        && crate::mm::vm::mapped_maywrite(&f.node)
    {
        return Err(EBUSY);
    }
    if seals & F_SEAL_EXEC != 0 && f.node.stat().mode & 0o111 != 0 {
        seals |= F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE;
    }
    cur.fetch_or(seals, core::sync::atomic::Ordering::Relaxed);
    Ok(0)
}

/// vm.memfd_noexec: 0 memfds default to MFD_EXEC, 1 to MFD_NOEXEC_SEAL,
/// 2 also refuses MFD_EXEC (EACCES).
pub static MEMFD_NOEXEC: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// memfd_create(2): flags checked as Linux's sanitize_flags, then the name
/// (EINVAL past 249 bytes). Mode 0777 (0666 with MFD_NOEXEC_SEAL, which
/// adds F_SEAL_EXEC); sealable with MFD_ALLOW_SEALING or NOEXEC_SEAL.
pub fn sys_memfd_create(name: u64, flags: u32) -> KResult<u64> {
    const CLOEXEC: u32 = 0x01;
    const ALLOW_SEALING: u32 = 0x02;
    const HUGETLB: u32 = 0x04;
    const NOEXEC_SEAL: u32 = 0x08;
    const EXEC: u32 = 0x10;
    const ALL: u32 = CLOEXEC | ALLOW_SEALING | HUGETLB | NOEXEC_SEAL | EXEC;
    const HUGE_SIZES: u32 = 0x3f << 26;
    let mut flags = flags;
    let allowed = if flags & HUGETLB != 0 {
        ALL | HUGE_SIZES
    } else {
        ALL
    };
    if flags & !allowed != 0 || flags & (EXEC | NOEXEC_SEAL) == EXEC | NOEXEC_SEAL {
        return Err(EINVAL);
    }
    let scope = MEMFD_NOEXEC.load(core::sync::atomic::Ordering::Relaxed);
    if flags & (EXEC | NOEXEC_SEAL) == 0 {
        flags |= if scope >= 1 { NOEXEC_SEAL } else { EXEC };
    }
    if scope >= 2 && flags & EXEC != 0 {
        return Err(EACCES);
    }
    let n = match uaccess::read_cstr(name, 250) {
        Err(ENAMETOOLONG) => return Err(EINVAL),
        r => r?,
    };
    let node = tmpfs::TmpNode::new_anon_file();
    let (mode, seals) = if flags & NOEXEC_SEAL != 0 {
        (0o666, F_SEAL_EXEC)
    } else if flags & ALLOW_SEALING != 0 {
        (0o777, 0)
    } else {
        (0o777, F_SEAL_SEAL)
    };
    node.set_mode(mode)?;
    node.set_seals(seals);
    let (u, g, _) = perm::fs_ids();
    node.set_owner(Some(u), Some(g))?;
    install_fd(
        File::new_on(
            node,
            O_RDWR | O_LARGEFILE,
            alloc::format!("/memfd:{}", n),
            path::MntFlags::internal(),
        ),
        flags & CLOEXEC != 0,
    )
}

pub fn sys_copy_file_range(
    inp: i32,
    ip: u64,
    out: i32,
    op: u64,
    count: u64,
    flags: u32,
) -> KResult<u64> {
    let src = file(inp)?;
    let dst = file(out)?;
    let offset = |f: &File, p| {
        if p == 0 {
            Ok(*f.pos.lock())
        } else {
            uaccess::read::<u64>(p)
        }
    };
    let x = offset(&src, ip)?;
    let y = offset(&dst, op)?;
    if flags != 0 {
        return Err(EINVAL);
    }
    for f in [&src, &dst] {
        match f.node.kind() {
            Kind::Dir => return Err(EISDIR),
            Kind::File => {}
            _ => return Err(EINVAL),
        }
    }
    if !src.readable() || !dst.writable() || dst.flags() & O_APPEND != 0 {
        return Err(EBADF);
    }
    let a = src.node.stat();
    let b = dst.node.stat();
    if a.dev != b.dev {
        return Err(EXDEV);
    }
    if attr::immutable(&*dst.node) {
        return Err(EPERM);
    }
    if x.checked_add(count).is_none() || y.checked_add(count).is_none() {
        return Err(EOVERFLOW);
    }
    if x > i64::MAX as u64 || y > i64::MAX as u64 {
        return Err(EINVAL);
    }
    deny_ro(&dst.path)?;
    let mut len = count.min(a.size.saturating_sub(x));
    if len == 0 {
        return Ok(0);
    }
    let limit = current().process.rlimits.lock()[1].0;
    if y >= limit {
        crate::task::signal::send_thread(&crate::task::current_arc(), crate::task::signal::SIGXFSZ);
        return Err(EFBIG);
    }
    if y == i64::MAX as u64 {
        return Err(EFBIG);
    }
    len = len.min(limit - y).min(i64::MAX as u64 - y);
    // Check the whole requested range before allowing a short transfer.
    if a.ino == b.ino && x.abs_diff(y) < len {
        return Err(EINVAL);
    }
    let mut buf = vec![0; len.min(CHUNK as u64) as usize];
    let n = src.read_at(x, &mut buf, false)?;
    src.accessed();
    if n == 0 {
        return Ok(0);
    }
    let copied = dst.node.write_at(y, &buf[..n], false)? as u64;
    io_event(&src, &Ok(copied), crate::inotify::IN_ACCESS);
    io_event(&dst, &Ok(copied), crate::inotify::IN_MODIFY);
    crate::task::acct::rw_syscall(false, &Ok(copied));
    crate::task::acct::rw_syscall(true, &Ok(copied));
    for (f, p, pos) in [(&src, ip, x), (&dst, op, y)] {
        if p == 0 {
            *f.pos.lock() = pos + copied;
        } else {
            uaccess::write(p, pos + copied)?;
        }
    }
    Ok(copied)
}

pub fn sys_sendfile(out: i32, inp: i32, offp: u64, count: u64) -> KResult<u64> {
    let r = sendfile(out, inp, offp, count);
    // Counted once both files are open for it (Linux do_sendfile).
    if !matches!(r, Err(EBADF)) {
        crate::task::acct::rw_syscall(false, &r);
        crate::task::acct::rw_syscall(true, &r);
    }
    if let (Ok(fi), Ok(fo)) = (file(inp), file(out)) {
        io_event(&fi, &r, crate::inotify::IN_ACCESS);
        io_event(&fo, &r, crate::inotify::IN_MODIFY);
    }
    r
}

/// Whether lseek works on the node (Linux FMODE_LSEEK). A node-level seek
/// hook is asked with an invalid whence, which none of them acts on.
fn lseekable(n: &Arc<dyn Node>) -> bool {
    match n.seek(0, u32::MAX) {
        None => !n.is_stream(),
        Some(Err(ESPIPE)) => false,
        Some(_) => true,
    }
}

fn sendfile(out: i32, inp: i32, offp: u64, count: u64) -> KResult<u64> {
    // Checks in Linux's order (sendfile64, do_sendfile, rw_verify_area).
    let off = if offp != 0 {
        Some(uaccess::read::<i64>(offp)?)
    } else {
        None
    };
    let fi = file(inp)?;
    if !fi.readable() {
        return Err(EBADF);
    }
    if off.is_some() && fi.node.is_stream() && !fi.node.pread_ok() {
        return Err(ESPIPE);
    }
    let pos = off.unwrap_or_else(|| *fi.pos.lock() as i64);
    if (count as i64) < 0 || pos < 0 || pos.checked_add(count as i64).is_none() {
        return Err(EINVAL);
    }
    let fo = file(out)?;
    if !fo.writable() {
        return Err(EBADF);
    }
    if fo.flags() & O_APPEND != 0 {
        return Err(EINVAL);
    }
    // Into anything but a pipe Linux splices through an internal pipe,
    // which needs a seekable input (splice_direct_to_actor), even for 0
    // bytes: a tty or socket input is EINVAL.
    if fo.node.kind() != Kind::Fifo && !lseekable(&fi.node) {
        return Err(EINVAL);
    }
    let mut off = off.map(|o| o as u64);
    let mut total = 0u64;
    let mut buf = vec![0u8; CHUNK];
    while total < count {
        let want = ((count - total) as usize).min(CHUNK);
        let n = match off {
            Some(o) => fi.read_at(o, &mut buf[..want], false),
            None => fi.read(&mut buf[..want]),
        };
        // What was sent before an error counts.
        let n = match n {
            Err(_) if total > 0 => break,
            n => n?,
        };
        if fi.node.kind() == Kind::File {
            fi.accessed();
        }
        if n == 0 {
            break;
        }
        let sent = fo.write(&buf[..n]);
        let w = *sent.as_ref().unwrap_or(&0);
        if off.is_none() && w < n && !fi.node.is_stream() {
            // Only what was sent is read.
            let mut p = fi.pos.lock();
            *p = p.saturating_sub((n - w) as u64);
        }
        if let Err(e) = sent {
            if total > 0 {
                break;
            }
            if e == EPIPE {
                super::net::sigpipe(&fo);
            }
            return Err(e);
        }
        total += w as u64;
        if let Some(o) = off.as_mut() {
            *o += w as u64;
        }
        if w < n {
            break;
        }
    }
    if let Some(o) = off {
        uaccess::write::<i64>(offp, o as i64)?;
    }
    Ok(total)
}

// ---- poll / select ----

fn poll_fd(fd: i32, events: u16) -> u16 {
    match file(fd) {
        Ok(f) => f.poll() & (events | POLLERR | POLLHUP | POLLNVAL),
        Err(_) => POLLNVAL,
    }
}

/// Wait for readiness until monotonic `deadline` (None: no limit; 0:
/// just check). Interrupted: ERESTARTNOHAND (Linux).
fn do_poll(fds: &mut [(i32, u16, u16)], deadline: Option<u64>) -> KResult<usize> {
    let r = crate::task::wait::wait_event(&[&crate::task::wait::POLL_WAIT], deadline, true, || {
        let mut n = 0;
        for f in fds.iter_mut() {
            f.2 = if f.0 < 0 { 0 } else { poll_fd(f.0, f.1) };
            if f.2 != 0 {
                n += 1;
            }
        }
        if n > 0 || deadline.is_some_and(|d| d <= crate::arch::time::monotonic_ns()) {
            Some(n)
        } else {
            None
        }
    });
    match r {
        Ok(n) => Ok(n),
        Err(crate::task::wait::WaitError::TimedOut) => Ok(0),
        Err(_) => Err(ERESTARTNOHAND),
    }
}

fn poll_common(ufds: u64, nfds: u64, deadline: Option<u64>) -> KResult<u64> {
    if nfds > 65536 {
        return Err(EINVAL);
    }
    let mut v = Vec::new();
    for i in 0..nfds {
        let fd: i32 = uaccess::read(ufds + i * 8)?;
        let ev: u16 = uaccess::read(ufds + i * 8 + 4)?;
        v.push((fd, ev, 0u16));
    }
    let n = do_poll(&mut v, deadline)?;
    for (i, f) in v.iter().enumerate() {
        uaccess::write::<u16>(ufds + i as u64 * 8 + 6, f.2)?;
    }
    Ok(n as u64)
}

/// poll with a deadline: interrupted, it resumes to the same deadline
/// unless a handler runs (Linux restart block).
fn poll_until(ufds: u64, nfds: u64, deadline: u64) -> KResult<u64> {
    match poll_common(ufds, nfds, Some(deadline)) {
        Err(ERESTARTNOHAND) => {
            current().inner.lock().restart = Some(alloc::boxed::Box::new(move || {
                poll_until(ufds, nfds, deadline)
            }));
            Err(ERESTART_RESTARTBLOCK)
        }
        r => r,
    }
}

pub fn sys_poll(ufds: u64, nfds: u64, timeout_ms: i64) -> KResult<u64> {
    if timeout_ms < 0 {
        return poll_common(ufds, nfds, None);
    }
    let now = crate::arch::time::monotonic_ns();
    poll_until(ufds, nfds, now + timeout_ms as u64 * 1_000_000)
}

pub(crate) fn with_sigmask<T>(sigmask: u64, f: impl FnOnce() -> KResult<T>) -> KResult<T> {
    if sigmask == 0 {
        return f();
    }
    let new: u64 = uaccess::read(sigmask)?;
    let t = current();
    let old = {
        let mut i = t.inner.lock();
        let old = i.sigmask;
        i.sigmask = new & !crate::task::signal::UNBLOCKABLE;
        old
    };
    crate::task::signal::mask_changed(false);
    let r = f();
    // Interrupted: the old mask comes back after signal delivery.
    if matches!(r, Err(EINTR | ERESTARTNOHAND)) {
        t.inner.lock().saved_mask = Some(old);
    } else {
        t.inner.lock().sigmask = old;
        crate::task::signal::mask_changed(false);
    }
    r
}

/// A timeout for ppoll/pselect6/select: a monotonic deadline (Linux
/// poll_select_set_timeout); 0 for a zero timeout.
fn timeout_deadline(s: i64, ns: i64) -> KResult<u64> {
    if s < 0 || !(0..1_000_000_000).contains(&ns) {
        return Err(EINVAL);
    }
    if s == 0 && ns == 0 {
        return Ok(0);
    }
    let t = (s as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ns as u64);
    Ok(crate::arch::time::monotonic_ns().saturating_add(t))
}

/// Write the time left before `deadline` back to the caller's timeout
/// (Linux poll_select_finish), as a timespec or (`usec`) a timeval.
/// Interrupted and unable to, the call doesn't restart.
fn timeout_left<T>(addr: u64, deadline: u64, usec: bool, r: KResult<T>) -> KResult<T> {
    if deadline == 0 {
        return r;
    }
    let left = deadline.saturating_sub(crate::arch::time::monotonic_ns());
    let sub = left % 1_000_000_000;
    let v = [
        (left / 1_000_000_000) as i64,
        if usec { sub / 1000 } else { sub } as i64,
    ];
    match (uaccess::write::<[i64; 2]>(addr, v), r) {
        (Err(_), Err(ERESTARTNOHAND)) => Err(EINTR),
        (_, r) => r,
    }
}

pub fn sys_ppoll(ufds: u64, nfds: u64, tsp: u64, sigmask: u64) -> KResult<u64> {
    if tsp == 0 {
        return with_sigmask(sigmask, || poll_common(ufds, nfds, None));
    }
    let [s, ns]: [i64; 2] = uaccess::read(tsp)?;
    let d = timeout_deadline(s, ns)?;
    let r = with_sigmask(sigmask, || poll_common(ufds, nfds, Some(d)));
    timeout_left(tsp, d, false, r)
}

pub fn sys_select(nfds: i32, r: u64, w: u64, e: u64, tv: u64, is_ts: bool) -> KResult<u64> {
    // Linux reads the timeout first, refuses a negative count, and
    // silently limits a large one to the size of the fd table.
    let deadline = if tv == 0 {
        None
    } else {
        let [sec, sub]: [i64; 2] = uaccess::read(tv)?;
        Some(if is_ts {
            timeout_deadline(sec, sub)?
        } else {
            // A timeval: microseconds past a second carry over.
            if sec < 0 || sub < 0 {
                return Err(EINVAL);
            }
            timeout_deadline(sec.saturating_add(sub / 1_000_000), sub % 1_000_000 * 1000)?
        })
    };
    if nfds < 0 {
        return Err(EINVAL);
    }
    let nfds = nfds.min(fd_table_size());
    let r = select_wait(nfds, r, w, e, deadline);
    match deadline {
        Some(d) => timeout_left(tv, d, !is_ts, r),
        None => r,
    }
}

/// The size of the caller's fd table as Linux counts it (fdt->max_fds,
/// shown as FDSize in /proc/PID/status): 64, or a power of two times 128.
pub fn fd_table_size() -> i32 {
    let n = current().files().lock().fds.len();
    if n <= 64 {
        64
    } else {
        (n.div_ceil(128).next_power_of_two() * 128) as i32
    }
}

fn select_wait(nfds: i32, r: u64, w: u64, e: u64, deadline: Option<u64>) -> KResult<u64> {
    let words = (nfds as usize).div_ceil(64);
    let rd = |p: u64| -> KResult<Vec<u64>> {
        if p == 0 {
            Ok(vec![0; words])
        } else {
            (0..words)
                .map(|i| uaccess::read::<u64>(p + i as u64 * 8))
                .collect()
        }
    };
    let (rs, ws, es) = (rd(r)?, rd(w)?, rd(e)?);
    let mut v = Vec::new();
    for fd in 0..nfds as usize {
        let (bw, bb) = (fd / 64, 1u64 << (fd % 64));
        let mut ev = 0;
        if rs[bw] & bb != 0 {
            ev |= POLLIN | POLLHUP;
        }
        if ws[bw] & bb != 0 {
            ev |= POLLOUT;
        }
        if es[bw] & bb != 0 {
            ev |= POLLPRI;
        }
        if ev != 0 {
            if file(fd as i32).is_err() {
                return Err(EBADF);
            }
            v.push((fd as i32, ev, 0));
        }
    }
    do_poll(&mut v, deadline)?;
    let (mut ro, mut wo, mut eo) = (vec![0u64; words], vec![0u64; words], vec![0u64; words]);
    let mut count = 0;
    for &(fd, ev, rev) in &v {
        let (bw, bb) = (fd as usize / 64, 1u64 << (fd % 64));
        if ev & POLLIN != 0 && rev & (POLLIN | POLLHUP | POLLERR) != 0 {
            ro[bw] |= bb;
            count += 1;
        }
        if ev & POLLOUT != 0 && rev & (POLLOUT | POLLERR) != 0 {
            wo[bw] |= bb;
            count += 1;
        }
        if ev & POLLPRI != 0 && rev & POLLPRI != 0 {
            eo[bw] |= bb;
            count += 1;
        }
    }
    let wr = |p: u64, s: &Vec<u64>| -> KResult<()> {
        if p != 0 {
            for (i, x) in s.iter().enumerate() {
                uaccess::write(p + i as u64 * 8, *x)?;
            }
        }
        Ok(())
    };
    wr(r, &ro)?;
    wr(w, &wo)?;
    wr(e, &eo)?;
    Ok(count)
}

pub fn sys_pselect6(nfds: i32, r: u64, w: u64, e: u64, ts: u64, sig: u64) -> KResult<u64> {
    // `sig` points at { const sigset_t *ss; size_t ss_len; }. Linux's
    // do_pselect order: that pair, the timeout (EFAULT, EINVAL), the mask
    // size (EINVAL), then the mask itself.
    let (mask_ptr, mask_len) = if sig != 0 {
        uaccess::read::<[u64; 2]>(sig).map(|[p, l]| (p, l))?
    } else {
        (0, 0)
    };
    if ts != 0 {
        let [sec, nsec]: [i64; 2] = uaccess::read(ts)?;
        timeout_deadline(sec, nsec)?;
    }
    if mask_ptr != 0 && mask_len != 8 {
        return Err(EINVAL);
    }
    with_sigmask(mask_ptr, || sys_select(nfds, r, w, e, ts, true))
}

pub fn to_string(s: &str) -> String {
    s.to_string()
}

/// Linux accepts negative offsets and ranges extending past EOF. The
/// six standard hints are advisory. We have no adaptive readahead policy.
pub fn sys_fadvise64(fd: i32, _off: i64, len: i64, advice: i32) -> KResult<u64> {
    fadvise_file(&*io_file(fd)?, len, advice)
}

pub fn fadvise_file(f: &File, len: i64, advice: i32) -> KResult<u64> {
    if f.node.kind() == Kind::Fifo {
        return Err(ESPIPE);
    }
    if len < 0 || !(0..=5).contains(&advice) {
        return Err(EINVAL);
    }
    Ok(0)
}

/// readahead: a hint for regular files.
pub fn sys_readahead(fd: i32) -> KResult<u64> {
    let f = file(fd)?;
    if !f.readable() || f.node.kind() != Kind::File {
        return Err(if f.readable() { EINVAL } else { EBADF });
    }
    Ok(0)
}

/// sync_file_range: data is written through, so only the checks remain.
pub fn sys_sync_file_range(fd: i32, off: i64, n: i64, flags: u32) -> KResult<u64> {
    // The descriptor comes first in Linux.
    sync_file_range_file(&*io_file(fd)?, off, n, flags)
}

pub fn sync_file_range_file(f: &File, off: i64, n: i64, flags: u32) -> KResult<u64> {
    if flags & !7 != 0 || off < 0 || n < 0 || off.checked_add(n).is_none() {
        return Err(EINVAL);
    }
    if !matches!(
        f.node.kind(),
        Kind::File | Kind::Dir | Kind::BlockDev | Kind::Symlink
    ) {
        return Err(ESPIPE);
    }
    Ok(0)
}

const RWF_HIPRI: u32 = 1;
const RWF_DSYNC: u32 = 2;
const RWF_SYNC: u32 = 4;
pub const RWF_NOWAIT: u32 = 8;
const RWF_APPEND: u32 = 0x10;
const RWF_NOAPPEND: u32 = 0x20;

pub fn rwf_check(flags: u32) -> KResult<()> {
    let all = RWF_HIPRI | RWF_DSYNC | RWF_SYNC | RWF_NOWAIT | RWF_APPEND | RWF_NOAPPEND;
    if flags & !all != 0 {
        Err(EOPNOTSUPP)
    } else if flags & RWF_APPEND != 0 && flags & RWF_NOAPPEND != 0 {
        Err(EINVAL)
    } else {
        Ok(())
    }
}

/// file_getattr(2): read extended file attributes (struct file_attr).
pub fn sys_file_getattr(
    dfd: i32,
    filename: u64,
    ufattr: u64,
    usize: usize,
    at_flags: u32,
) -> KResult<u64> {
    if at_flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(EINVAL);
    }
    if usize < 24 {
        return Err(EINVAL);
    }
    if usize > 4096 {
        return Err(E2BIG);
    }
    let name = if filename == 0 {
        String::new()
    } else {
        uaccess::read_cstr(filename, 4096)?
    };
    let node = if name.is_empty() && at_flags & AT_EMPTY_PATH != 0 {
        file(dfd)?.node.clone()
    } else {
        lookup_at(dfd, &name, at_flags & AT_SYMLINK_NOFOLLOW == 0)?.node
    };
    if !node.has_fileattr() {
        return Err(EOPNOTSUPP);
    }
    let mut out = alloc::vec![0u8; usize];
    out[..4].copy_from_slice(&attr::xflags(&*node).to_le_bytes());
    uaccess::write_bytes(ufattr, &out)?;
    Ok(0)
}

/// file_setattr(2): validate and apply extended file attributes (struct file_attr).
pub fn sys_file_setattr(
    dfd: i32,
    filename: u64,
    ufattr: u64,
    usize: usize,
    at_flags: u32,
) -> KResult<u64> {
    if at_flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return Err(EINVAL);
    }
    if usize < 24 {
        return Err(EINVAL);
    }
    if usize > 4096 {
        return Err(E2BIG);
    }
    let raw = uaccess::read_vec(ufattr, usize)?;
    if raw[24..].iter().any(|&b| b != 0) {
        return Err(E2BIG);
    }
    if !attr::xflags_known(u64::from_le_bytes(raw[..8].try_into().unwrap())) {
        return Err(EINVAL);
    }
    let name = if filename == 0 {
        String::new()
    } else {
        uaccess::read_cstr(filename, 4096)?
    };
    let (node, path) = if name.is_empty() && at_flags & AT_EMPTY_PATH != 0 {
        let f = file(dfd)?;
        (f.node.clone(), f.cur_path())
    } else {
        let r = lookup_at(dfd, &name, at_flags & AT_SYMLINK_NOFOLLOW == 0)?;
        (r.node, r.path)
    };
    deny_ro(&path)?;
    if !node.has_fileattr() {
        return Err(EOPNOTSUPP);
    }
    // struct file_attr: xflags (64 bits), extsize, nextents, projid,
    // cowextsize.
    let w = |o: usize| u32::from_le_bytes(raw[o..o + 4].try_into().unwrap());
    let a = attr::Xattr {
        xflags: w(0),
        extsize: w(8),
        projid: w(16),
        cowextsize: w(20),
    };
    attr::set_xattr(&*node, &a)?;
    Ok(0)
}

/// preadv2: offset -1 reads at (and advances) the file position.
/// preadv(2): unlike preadv2, -1 is no "current position".
pub fn sys_preadv(fd: i32, iov: u64, cnt: u64, off: i64) -> KResult<u64> {
    if off < 0 {
        return Err(EINVAL);
    }
    sys_preadv2(fd, iov, cnt, off, 0)
}

/// pwritev(2): unlike pwritev2, -1 is no "current position".
pub fn sys_pwritev(fd: i32, iov: u64, cnt: u64, off: i64) -> KResult<u64> {
    if off < 0 {
        return Err(EINVAL);
    }
    sys_pwritev2(fd, iov, cnt, off, 0)
}

/// preadv2. Linux's order: the offset, the descriptor, pread support, the
/// iovecs, then the RWF flags.
pub fn sys_preadv2(fd: i32, iov: u64, cnt: u64, off: i64, flags: u32) -> KResult<u64> {
    if off < -1 {
        return Err(EINVAL);
    }
    let f = file(fd)?;
    if off >= 0 && f.node.is_stream() && !f.node.pread_ok() {
        return Err(ESPIPE);
    }
    if flags != 0 {
        if !f.readable() {
            return Err(EBADF);
        }
        iovecs(iov, cnt)?;
        rwf_check(flags)?;
    }
    sys_readv(fd, iov, cnt, if off == -1 { None } else { Some(off) })
}

/// pwritev2. RWF_APPEND writes at the end of the file, RWF_NOAPPEND at the
/// position despite O_APPEND; with offset -1 the position then follows
/// the data, else it is left alone.
pub fn sys_pwritev2(fd: i32, iov: u64, cnt: u64, off: i64, flags: u32) -> KResult<u64> {
    if off < -1 {
        return Err(EINVAL);
    }
    let f = file(fd)?;
    let stream = f.node.is_stream() && !f.node.pread_ok();
    if off >= 0 && (stream || f.node.no_pwrite()) {
        return Err(ESPIPE);
    }
    if !f.writable() {
        return Err(EBADF);
    }
    iovecs(iov, cnt)?;
    rwf_check(flags)?;
    let r = write_flags(&f, true, iov, cnt, (off != -1).then_some(off), flags);
    crate::task::acct::rw_syscall(true, &r);
    modified(&f, r)
}
