//! mount(2), umount2(2), sync, statfs.
use super::fs::{AT_FDCWD, file, io_file, lookup_at};
use crate::errno::*;
use crate::fs::ext2;
use crate::fs::path::{self, MountInfo};
use crate::fs::*;
use crate::uaccess;
use alloc::string::String;
use alloc::sync::Arc;

const MS_RDONLY: u64 = 1;
const MS_REMOUNT: u64 = 32;
const MS_NOSYMFOLLOW: u64 = 256;
const MS_NOATIME: u64 = 1024;
const MS_NODIRATIME: u64 = 2048;
const MS_RELATIME: u64 = 1 << 21;
const MS_STRICTATIME: u64 = 1 << 24;
const MS_BIND: u64 = 4096;
const MS_REC: u64 = 16384;
const MS_MOVE: u64 = 8192;
/// Propagation changes (MS_SHARED/PRIVATE/SLAVE/UNBINDABLE): accepted, no-op.
const MS_PROPAGATION: u64 = (1 << 20) | (1 << 18) | (1 << 19) | (1 << 17);
const MNT_DETACH: u32 = 2;

fn opt_str(p: u64) -> KResult<String> {
    if p == 0 {
        Ok(String::new())
    } else {
        uaccess::read_cstr(p, 4096)
    }
}

/// CAP_SYS_ADMIN in the user namespace owning the caller's mount
/// namespace; returns whether that is the initial one.
pub(super) fn admin() -> KResult<bool> {
    let owner = path::mnt_ns().owner.clone();
    if crate::task::cred::ns_capable(&owner, crate::ns::CAP_SYS_ADMIN) {
        Ok(owner.is_init())
    } else {
        Err(EPERM)
    }
}

/// Filesystem parameters that change what is created (fsconfig, or
/// mount(2)'s data string).
#[derive(Default, Clone)]
pub(super) struct FsOpts {
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    /// tmpfs size limit in pages (0: unlimited).
    pub(super) pages: Option<u64>,
    /// tmpfs inode limit (0: unlimited).
    pub(super) inodes: Option<u64>,
    /// tmpfs inode64 (true) or inode32 (false).
    pub(super) inode64: Option<bool>,
    /// devpts options.
    pub(super) pts: crate::pty::Opts,
    /// proc options.
    pub(super) proc: crate::fs::procfs::ProcOpts,
}

fn octal(v: &str) -> Option<u32> {
    u32::from_str_radix(v, 8).ok().filter(|&m| m <= 0o7777)
}

/// A size with an optional k/m/g/t suffix.
fn size(v: &str) -> Option<u64> {
    let (n, shift) = match v.as_bytes().last()? {
        b'k' | b'K' => (&v[..v.len() - 1], 10),
        b'm' | b'M' => (&v[..v.len() - 1], 20),
        b'g' | b'G' => (&v[..v.len() - 1], 30),
        b't' | b'T' => (&v[..v.len() - 1], 40),
        _ => (v, 0),
    };
    n.parse::<u64>().ok()?.checked_mul(1 << shift)
}

/// Validate and record parameter `key` (`val`: its value) for a new `ty`
/// filesystem: Err(message) for a bad value or an unsupported parameter.
/// Parameters that change nothing here are accepted.
pub(super) fn fs_param(
    ty: &str,
    key: &str,
    val: Option<&str>,
    o: &mut FsOpts,
) -> Result<(), String> {
    use alloc::format;
    let bad = || format!("{ty}: Bad value for '{key}'");
    let v = || val.ok_or_else(bad);
    match (ty, key) {
        ("tmpfs" | "ramfs", "mode") => o.mode = Some(octal(v()?).ok_or_else(bad)?),
        ("tmpfs", "uid" | "gid") => {
            let gid = key == "gid";
            let id = v()?.parse::<u32>().map_err(|_| bad())?;
            let k = crate::userns::down(id, gid).ok_or_else(bad)?;
            *(if gid { &mut o.gid } else { &mut o.uid }) = Some(k);
        }
        ("tmpfs", "size") => {
            let v = v()?;
            let bytes = if let Some(pct) = v.strip_suffix('%') {
                let pct = pct.parse::<u64>().map_err(|_| bad())?;
                let total = crate::mm::frame::stats().1 as u64 * 4096;
                total / 100 * pct
            } else {
                size(v).ok_or_else(bad)?
            };
            o.pages = Some(bytes.div_ceil(4096));
        }
        ("tmpfs", "nr_blocks") => o.pages = Some(size(v()?).ok_or_else(bad)?),
        ("tmpfs", "nr_inodes") => o.inodes = Some(size(v()?).ok_or_else(bad)?),
        ("tmpfs", "inode32") => o.inode64 = Some(false),
        ("tmpfs", "inode64") => o.inode64 = Some(true),
        ("tmpfs", "huge") if val == Some("never") => {}
        ("tmpfs", "huge" | "mpol" | "quota" | "usrquota" | "grpquota") => {
            return Err(format!("{ty}: '{key}' not supported"));
        }
        ("devpts", "uid" | "gid" | "mode" | "ptmxmode" | "max" | "newinstance") => {
            crate::pty::parse_opt(key, val, &mut o.pts).map_err(|_| bad())?;
        }
        ("proc", "hidepid" | "gid" | "subset") => {
            crate::fs::procfs::parse_opt(key, val, &mut o.proc).map_err(|_| bad())?;
        }
        ("devpts" | "proc", _) if !super::mountapi::known_param(ty, key) => {
            return Err(format!("{ty}: Unknown parameter '{key}'"));
        }
        _ => {}
    }
    Ok(())
}

/// Linux's copy_mount_options: up to a page of `data` is copied, stopping
/// at the first unreadable byte; only an unreadable first byte is EFAULT.
/// The copy ends at its first NUL, or at 4095 bytes.
fn copy_mount_data(data: u64) -> KResult<Option<alloc::vec::Vec<u8>>> {
    const PAGE: u64 = 4096;
    if data == 0 {
        return Ok(None);
    }
    let mut out = alloc::vec::Vec::new();
    let mut a = data;
    while (out.len() as u64) < PAGE {
        let n = ((a | (PAGE - 1)) + 1 - a).min(PAGE - out.len() as u64) as usize;
        let mut buf = alloc::vec![0u8; n];
        if uaccess::read_bytes(a, &mut buf).is_err() {
            break;
        }
        out.extend_from_slice(&buf);
        a += n as u64;
    }
    if out.is_empty() {
        return Err(EFAULT);
    }
    out.truncate(PAGE as usize - 1);
    if let Some(i) = out.iter().position(|&b| b == 0) {
        out.truncate(i);
    }
    Ok(Some(out))
}

/// mount(2)'s data string for `ty` ("key=value,flag,...").
fn data_opts(ty: &str, data: Option<&[u8]>) -> KResult<FsOpts> {
    let mut o = FsOpts::default();
    let Some(d) = data else {
        return Ok(o);
    };
    if !matches!(ty, "tmpfs" | "ramfs" | "devpts" | "proc") {
        return Ok(o);
    }
    let d = core::str::from_utf8(d).map_err(|_| EINVAL)?;
    for item in d.split(',').filter(|x| !x.is_empty()) {
        let (k, v) = match item.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (item, None),
        };
        if ty == "tmpfs" && !super::mountapi::known_param(ty, k) {
            return Err(EINVAL);
        }
        fs_param(ty, k, v, &mut o).map_err(|_| EINVAL)?;
    }
    Ok(o)
}

/// mount(2)'s per-mount flags as MOUNT_ATTR_ bits; relatime is the
/// default, and MS_STRICTATIME beats MS_NOATIME.
fn ms_attrs(flags: u64) -> u64 {
    // NOSUID, NODEV and NOEXEC are the same bits.
    let mut a = flags & (path::ATTR_NOSUID | path::ATTR_NODEV | path::ATTR_NOEXEC);
    if flags & MS_STRICTATIME != 0 {
        a |= path::ATTR_STRICTATIME;
    } else if flags & MS_NOATIME != 0 {
        a |= path::ATTR_NOATIME;
    }
    if flags & MS_NODIRATIME != 0 {
        a |= path::ATTR_NODIRATIME;
    }
    if flags & MS_NOSYMFOLLOW != 0 {
        a |= path::ATTR_NOSYMFOLLOW;
    }
    a
}

pub fn sys_mount(src: u64, target: u64, fstype: u64, flags: u64, data: u64) -> KResult<u64> {
    // Linux's order: the type and source strings and the data page are
    // copied first (a string past PATH_MAX is EINVAL, as strndup_user),
    // then the target is looked up, and only then is the caller's
    // privilege checked.
    let mount_str = |p| match opt_str(p) {
        Err(ENAMETOOLONG) => Err(EINVAL),
        r => r,
    };
    let ty = mount_str(fstype)?;
    let spath = mount_str(src)?;
    let data = copy_mount_data(data)?;
    let data = data.as_deref();
    let tpath = uaccess::read_cstr(target, 4096)?;
    let t = lookup_at(AT_FDCWD, &tpath, true)?;
    let init = admin()?;
    let ro = flags & MS_RDONLY != 0;
    let attrs = ms_attrs(flags);
    if flags & MS_REMOUNT != 0 {
        if !path::is_ours(&t.mnt) {
            return Err(EINVAL);
        }
        if !t.mnt.is_root(&t.node) {
            return Err(EINVAL);
        }
        let info = path::mount_with_flags(&t.mnt).ok_or(EINVAL)?;
        let dev = t.mnt.dev();
        // MS_BIND: this mount's flag only. Otherwise the superblock too.
        if flags & MS_BIND == 0 {
            path::sb_admin(dev)?;
            if ro && !path::sb_ro(dev) && path::sb_has_writers(dev) {
                return Err(EBUSY);
            }
            // tmpfs: new size and inode limits from the data string.
            if crate::fs::tmpfs::is_tmpfs(&t.node) {
                let o = data_opts("tmpfs", data)?;
                crate::fs::tmpfs::reconfigure(dev, o.pages, o.inodes, o.inode64)
                    .map_err(|_| EINVAL)?;
            }
            if let Some(fs) = ext2::fs_of(&t.node) {
                fs.remount(ro)?;
            }
            // devpts: the options become those given (defaults otherwise).
            if info.fstype == "devpts" {
                crate::pty::reconfigure(dev, data_opts("devpts", data)?.pts);
            }
            // proc: the options given change, the rest stay.
            if info.fstype == "proc" {
                crate::fs::procfs::reconfigure(dev, data_opts("proc", data)?.proc);
            }
            path::set_sb_ro(dev, ro);
        }
        if ro && !info.ro && path::mount_has_writers(&info.target) {
            return Err(EBUSY);
        }
        // The access time flags stay unless one is given.
        const TIMES: u64 = path::ATTR_ATIME | path::ATTR_NODIRATIME;
        let attrs = if flags & (MS_NOATIME | MS_NODIRATIME | MS_RELATIME | MS_STRICTATIME) == 0 {
            attrs & !TIMES | info.attrs & TIMES
        } else {
            attrs
        };
        path::set_mount_flags(&t.mnt, ro, attrs)?;
        return Ok(0);
    }
    if flags & MS_PROPAGATION != 0 && flags & (MS_BIND | MS_MOVE) == 0 {
        path::mnt_ns().changes.note();
        return Ok(0);
    }
    if t.node.kind() != Kind::Dir {
        return Err(ENOTDIR);
    }
    let rp = path::root_path();
    if flags & MS_MOVE != 0 {
        let s = lookup_at(AT_FDCWD, &spath, true)?;
        path::mount_of(&s.node).ok_or(EINVAL)?;
        let (from, to) = (path::abs_path(&rp, &s.path), path::abs_path(&rp, &t.path));
        path::move_mount(&s.node, &t, &from, &to)?;
        return Ok(0);
    }
    if flags & MS_BIND != 0 {
        let s = lookup_at(AT_FDCWD, &spath, true)?;
        let dev = s.mnt.dev();
        let from = super::mountapi::ns_path(&s.path);
        if !path::is_ours(&s.mnt) {
            return Err(EINVAL);
        }
        if flags & MS_REC == 0 && from.as_deref().is_some_and(path::has_locked_below) {
            return Err(EINVAL);
        }
        let info = super::mountapi::clone_info(from, &s.path, dev, &s.mnt);
        let info = MountInfo {
            target: path::abs_path(&rp, &t.path),
            ..info
        };
        let mnt = s.mnt.copy(&s.node);
        path::mount_with(t.node, s.node, info, mnt, t.mnt);
        return Ok(0);
    }
    let opts = data_opts(&ty, data)?;
    let (root, dev, ro, _hold) = new_fs(&ty, &spath, ro, init, &opts)?;
    let source = if spath.is_empty() { ty.clone() } else { spath };
    let info = MountInfo {
        root: "/".into(),
        source,
        target: path::abs_path(&rp, &t.path),
        fstype: ty,
        attrs,
        ro,
        dev,
    };
    // Not the same filesystem twice in one place (Linux do_add_mount).
    if t.mnt.dev() == dev && t.mnt.is_root(&t.node) {
        return Err(EBUSY);
    }
    let mnt = path::MntFlags::of(&info, &root);
    path::mount_with(t.node, root, info, mnt, t.mnt);
    Ok(0)
}

/// A new instance of filesystem `ty` from `spath` (a block device for
/// ext*): its root, number (MountInfo.dev), whether it is read-only, and a
/// record that keeps it alive until it is mounted. `init`: the caller is
/// admin in the initial user namespace.
pub(super) fn new_fs(
    ty: &str,
    spath: &str,
    ro: bool,
    init: bool,
    opts: &FsOpts,
) -> KResult<(Arc<dyn Node>, u64, bool, Arc<path::MntFlags>)> {
    // A user namespace may mount only filesystems without a backing device
    // or global state (FS_USERNS_MOUNT); proc needs the PID namespace's
    // owner, which is always the initial user namespace here.
    if !init && !matches!(ty, "tmpfs" | "ramfs" | "devpts") {
        return Err(EPERM);
    }
    let (root, dev): (Arc<dyn Node>, u64) = match ty {
        "ext2" | "ext3" | "ext4" => {
            let s = lookup_at(AT_FDCWD, spath, true)?;
            let st = s.node.stat();
            if Kind::from_mode(st.mode) != Kind::BlockDev {
                return Err(ENOTBLK);
            }
            if s.mnt.get() & path::ATTR_NODEV != 0 {
                return Err(EACCES);
            }
            let disk = crate::blk::by_rdev(st.rdev).ok_or(ENXIO)?;
            // One live filesystem per disk, including lazily detached ones.
            if crate::blk::busy(&disk) {
                return Err(EBUSY);
            }
            let fs = ext2::Fs::mount(disk, st.rdev, ro)?;
            ext2::register(&fs);
            (fs.root(), st.rdev)
        }
        "tmpfs" => {
            let r = crate::fs::tmpfs::TmpNode::new_root();
            // Owned by the mounter (Linux shmem: current fsuid/fsgid)
            // unless uid=/gid= say otherwise.
            let (u, g, _) = crate::fs::perm::fs_ids();
            r.set_owner(Some(opts.uid.unwrap_or(u)), Some(opts.gid.unwrap_or(g)))?;
            // Linux's shmem default: a sticky world-writable root.
            r.set_mode(opts.mode.unwrap_or(0o1777))?;
            let dev = r.stat().dev;
            let half = crate::fs::tmpfs::default_limit();
            crate::fs::tmpfs::set_limits(
                &r,
                crate::fs::tmpfs::SbOpts {
                    pages: opts.pages.unwrap_or(half),
                    inodes: opts.inodes.unwrap_or(half),
                    mode: opts.mode.unwrap_or(0o1777),
                    uid: opts.uid.unwrap_or(u),
                    gid: opts.gid.unwrap_or(g),
                    inode64: opts.inode64.unwrap_or(true),
                },
            );
            // Superblock owned by the mounter's user namespace.
            let root: Arc<dyn Node> = r.clone();
            path::set_sb_owner(dev, &root, &crate::userns::current());
            (r, dev)
        }
        // Linux's ramfs: owned by the mounter, mode= (default 0755); other
        // options are ignored.
        "ramfs" => {
            let r = crate::fs::tmpfs::TmpNode::new_root();
            let (u, g, _) = crate::fs::perm::fs_ids();
            r.set_owner(Some(u), Some(g))?;
            let mode = opts.mode.unwrap_or(0o755) & 0o7777;
            r.set_mode(mode)?;
            crate::fs::tmpfs::mark_ramfs(&r, mode);
            let dev = r.stat().dev;
            let root: Arc<dyn Node> = r.clone();
            path::set_sb_owner(dev, &root, &crate::userns::current());
            (r, dev)
        }
        "binfmt_misc" => crate::fs::binfmt_misc::mount(),
        // Linux's one devtmpfs instance: here the device directory made at
        // boot (/dev).
        "devtmpfs" => {
            let d = crate::init::dev_dir().ok_or(ENODEV)?;
            let dev = d.stat().dev;
            (d, dev)
        }
        // Kernel-internal (SB_NOUSER).
        "sockfs" | "pipefs" => return Err(EINVAL),
        "proc" => crate::fs::procfs::new_instance(opts.proc),
        "sysfs" => {
            let r = crate::fs::sysfs::instance();
            let dev = r.stat().dev;
            (r, dev)
        }
        "cgroup2" => (crate::cgroup::mount_root(), crate::cgroup::DEV),
        "mqueue" => {
            let fs = t_ipc_mq();
            (crate::mqueue::root(&fs), fs.dev)
        }
        "devpts" => {
            let dev = crate::fs::tmpfs::new_dev();
            (
                crate::pty::root(crate::pty::new_instance(dev, opts.pts)),
                dev,
            )
        }
        _ => return Err(ENODEV),
    };
    let ro = ro || ext2::fs_of(&root).is_some_and(|f| f.read_only());
    // A new filesystem starts as asked; one mounted already stays as it is.
    // Before its state is set: the last record of the disk's previous
    // filesystem may yet drop, and take the state with it.
    let (hold, first) = path::MntFlags::hold(dev);
    if ty.starts_with("ext") || first {
        path::set_sb_ro(dev, ro);
    }
    Ok((root, dev, ro, hold))
}

pub fn sys_umount2(target: u64, flags: u32) -> KResult<u64> {
    if flags & !(MNT_DETACH | 1 | 4 | 8) != 0 {
        return Err(EINVAL);
    }
    admin()?;
    let tpath = uaccess::read_cstr(target, 4096)?;
    let mut t = lookup_at(AT_FDCWD, &tpath, true)?;
    // The topmost mount there (pivot_root(".", ".") stacks the old root).
    t.node = path::topmost(t.node, &t.mnt);
    path::mount_of(&t.node).ok_or(EINVAL)?;
    let at = path::abs_path(&path::root_path(), &t.path);
    let detach = flags & MNT_DETACH != 0;
    if !detach {
        path::umount_check(&t.node, &at)?;
        if path::mount_busy(&t.node, &at) {
            return Err(EBUSY);
        }
    }
    // Still mounted in another namespace: only this one's entry goes.
    let elsewhere = path::mounted_elsewhere(&t.node);
    if let Some(fs) = ext2::fs_of(&t.node).filter(|_| !elsewhere) {
        if flags & MNT_DETACH == 0 {
            // Root referenced by the mount table and `t` only.
            if fs.busy(2) {
                return Err(EBUSY);
            }
            // Flush before detaching: on failure the volume stays mounted.
            fs.unmount()?;
        }
        // A lazily detached volume is flushed when its last reference goes
        // (Fs::drop); until then the disk cannot be mounted again.
    }
    if detach {
        path::umount_tree(&t.node, &at)?;
    } else {
        path::umount(&t.node, &at)?;
    }
    Ok(0)
}

/// pivot_root(2).
pub fn sys_pivot_root(new: u64, old: u64) -> KResult<u64> {
    admin()?;
    let n = lookup_at(AT_FDCWD, &uaccess::read_cstr(new, 4096)?, true)?;
    let o = lookup_at(AT_FDCWD, &uaccess::read_cstr(old, 4096)?, true)?;
    if n.node.kind() != Kind::Dir || o.node.kind() != Kind::Dir {
        return Err(ENOTDIR);
    }
    let (root, rp) = {
        let f = crate::task::current().fs();
        let c = f.lock();
        (c.root.clone(), c.root_path.clone())
    };
    let (na, oa) = (path::abs_path(&rp, &n.path), path::abs_path(&rp, &o.path));
    path::pivot_root(&root, &rp, &n.node, &na, o, &oa)?;
    Ok(0)
}

pub fn sys_sync() -> KResult<u64> {
    ext2::sync_all();
    Ok(0)
}

pub fn sys_syncfs(fd: i32) -> KResult<u64> {
    io_file(fd)?.node.syncfs()?;
    Ok(0)
}

pub fn sys_fsync(fd: i32) -> KResult<u64> {
    io_file(fd)?.node.fsync()?;
    Ok(0)
}

pub fn statfs_of(node: &Arc<dyn Node>) -> StatFs {
    // Pseudo filesystems report no blocks or inodes (simple_statfs).
    let simple = |magic| StatFs {
        magic,
        bsize: 4096,
        namelen: 255,
        ..Default::default()
    };
    let st = node.stat();
    let magic = match st.dev {
        crate::fs::procfs::PROC_DEV => 0x9fa0, // PROC_SUPER_MAGIC
        crate::ns::NSFS_DEV => 0x6e73_6673,    // NSFS_MAGIC
        8 => 0x534f_434b,                      // SOCKFS_MAGIC
        9 => 0x5049_5045,                      // PIPEFS_MAGIC
        10 if node.as_any().is::<crate::pidfd::PidFd>() => 0x5049_4446, // PID_FS_MAGIC
        10 => 0x0904_1934,                     // ANON_INODE_FS_MAGIC
        _ if crate::pty::is_devpts(&st) => 0x1cd1, // DEVPTS_SUPER_MAGIC
        _ => 0,
    };
    if magic != 0 {
        return simple(magic);
    }
    node.statfs().unwrap_or_else(|| {
        let (free, total) = crate::mm::frame::stats();
        StatFs {
            magic: 0x0102_1994, // TMPFS_MAGIC
            bsize: 4096,
            blocks: total as u64,
            bfree: free as u64,
            bavail: free as u64,
            files: 1 << 20,
            ffree: 1 << 19,
            namelen: 255,
            flags: 0,
        }
    })
}

/// `mnt`: the mount the caller got to `node` by.
fn put_statfs(node: &Arc<dyn Node>, mnt: &path::MntFlags, buf: u64) -> KResult<u64> {
    let mut s = statfs_of(node);
    if mnt.get() & path::ATTR_INTERNAL != 0 && s.magic == 0x0102_1994 {
        // The kernel's own tmpfs mount (memfds) has no limits to show.
        s = StatFs {
            magic: s.magic,
            bsize: s.bsize,
            namelen: s.namelen,
            ..Default::default()
        };
    }
    let mut b = [0u8; 120];
    let mut put = |off: usize, v: u64| b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    put(0, s.magic);
    put(8, s.bsize);
    put(16, s.blocks);
    put(24, s.bfree);
    put(32, s.bavail);
    put(40, s.files);
    put(48, s.ffree);
    // f_fsid: the device, or for these a random UUID's.
    let dev = mnt.seen_dev(node.stat().dev);
    const UUID: [u64; 3] = [0x0102_1994, 0x6265_6572, 0x6367_7270]; // tmpfs, sysfs, cgroup2
    let fsid = if UUID.contains(&s.magic) {
        dev.wrapping_mul(0x9e37_79b9_7f4a_7c15)
    } else {
        dev
    };
    put(56, fsid);
    put(64, s.namelen);
    put(72, s.bsize); // f_frsize
    const ST_VALID: u64 = 0x20;
    let mnt = path::attr_statfs(mnt.get());
    put(80, s.flags | mnt | ST_VALID);
    uaccess::write_bytes(buf, &b)?;
    Ok(0)
}

pub fn sys_statfs(p: u64, buf: u64) -> KResult<u64> {
    let s = uaccess::read_cstr(p, 4096)?;
    let n = lookup_at(AT_FDCWD, &s, true)?;
    put_statfs(&n.node, &n.mnt, buf)
}

pub fn sys_fstatfs(fd: i32, buf: u64) -> KResult<u64> {
    let f = file(fd)?;
    put_statfs(&f.node, &f.mnt(), buf)
}

/// reboot(2): power off / restart / halt end the VM after flushing filesystems.
pub fn sys_reboot(magic1: u32, magic2: u32, cmd: u32) -> KResult<u64> {
    if magic1 != 0xfee1_dead || ![672274793, 85072278, 369367448, 537993216].contains(&magic2) {
        return Err(EINVAL);
    }
    match cmd {
        0x4321_fedc | 0x0123_4567 | 0xcdef_0123 => {
            crate::kprintln!(
                "reboot: {}",
                if cmd == 0x0123_4567 {
                    "restarting"
                } else {
                    "power off"
                }
            );
            ext2::shutdown();
            crate::qemu::exit(crate::qemu::EXIT_SUCCESS);
        }
        0x89ab_cdef | 0 => Ok(0), // Ctrl-Alt-Del on/off
        _ => Err(EINVAL),
    }
}

/// The caller's IPC namespace's queues (mqueue is per IPC namespace).
fn t_ipc_mq() -> alloc::sync::Arc<crate::mqueue::Fs> {
    crate::task::current().process.ns.lock().ipc.mq.clone()
}

const MNT_ID_REQ_SIZE_VER0: u32 = 24;
const MNT_ID_REQ_SIZE_VER1: u32 = 32;
const LSMT_ROOT: u64 = u64::MAX;
const LISTMOUNT_REVERSE: u32 = 1;
const STATMOUNT_BY_FD: u32 = 1;

const STATMOUNT_SB_BASIC: u64 = 0x0001;
const STATMOUNT_MNT_BASIC: u64 = 0x0002;
const STATMOUNT_MNT_ROOT: u64 = 0x0008;
const STATMOUNT_MNT_POINT: u64 = 0x0010;
const STATMOUNT_FS_TYPE: u64 = 0x0020;
const STATMOUNT_MNT_NS_ID: u64 = 0x0040;
const STATMOUNT_SB_SOURCE: u64 = 0x0200;
const STATMOUNT_SUPPORTED_MASK: u64 = 0x1000;
const STATMOUNT_SUPPORTED: u64 = STATMOUNT_SB_BASIC
    | STATMOUNT_MNT_BASIC
    | STATMOUNT_MNT_ROOT
    | STATMOUNT_MNT_POINT
    | STATMOUNT_FS_TYPE
    | STATMOUNT_MNT_NS_ID
    | STATMOUNT_SB_SOURCE
    | STATMOUNT_SUPPORTED_MASK;

struct MntIdReq {
    mnt_fd: u32,
    mnt_id: u64,
    param: u64,
    mnt_ns_id: u64,
}

fn read_mnt_id_req(ptr: u64) -> KResult<MntIdReq> {
    let size: u32 = uaccess::read(ptr)?;
    if size < MNT_ID_REQ_SIZE_VER0 {
        return Err(EINVAL);
    }
    if size > 4096 {
        return Err(E2BIG);
    }
    let raw = uaccess::read_vec(ptr, size as usize)?;
    if raw.len() > MNT_ID_REQ_SIZE_VER1 as usize
        && raw[MNT_ID_REQ_SIZE_VER1 as usize..].iter().any(|&b| b != 0)
    {
        return Err(E2BIG);
    }
    let u32le = |o: usize| u32::from_le_bytes(raw[o..o + 4].try_into().unwrap());
    let u64le = |o: usize| u64::from_le_bytes(raw[o..o + 8].try_into().unwrap());
    Ok(MntIdReq {
        mnt_fd: u32le(4),
        mnt_id: u64le(8),
        param: u64le(16),
        mnt_ns_id: if size >= MNT_ID_REQ_SIZE_VER1 {
            u64le(24)
        } else {
            0
        },
    })
}

/// The mount namespace a request names (Linux grab_requested_mnt_ns): by
/// nsfs fd (`fd`, the request's mnt_ns_fd), by mnt_ns_id, or the caller's.
/// The flag: named by id, not the caller's, and the caller lacks
/// CAP_SYS_ADMIN over it (listmount then says ENOENT, statmount EPERM;
/// an fd needs no capability).
fn requested_ns(req: &MntIdReq, fd: u32) -> KResult<(Arc<path::MntNs>, bool)> {
    let own = crate::task::current().process.ns.lock().mnt.clone();
    if fd != 0 && req.mnt_ns_id != 0 {
        return Err(EINVAL);
    }
    if fd != 0 {
        let f = file(fd as i32)?;
        return Ok((crate::ns::mnt_ns_of(&f.node).ok_or(EINVAL)?, false));
    }
    if req.mnt_ns_id == 0 {
        return Ok((own, false));
    }
    let ns = path::mnt_namespaces()
        .into_iter()
        .find(|n| crate::ns::ns_id(n.id) == req.mnt_ns_id)
        .ok_or(ENOENT)?;
    let denied = !Arc::ptr_eq(&ns, &own)
        && !crate::task::cred::ns_capable(&ns.owner, crate::ns::CAP_SYS_ADMIN);
    Ok((ns, denied))
}

/// listmount(2): list unique mount IDs under `req.mnt_id` (or `LSMT_ROOT`).
pub fn sys_listmount(req_ptr: u64, mnt_ids: u64, nr_mnt_ids: usize, flags: u32) -> KResult<u64> {
    if flags & !LISTMOUNT_REVERSE != 0 {
        return Err(EINVAL);
    }
    let req = read_mnt_id_req(req_ptr)?;
    let (ns, denied) = requested_ns(&req, req.mnt_fd)?;
    if denied {
        return Err(ENOENT);
    }
    let entries = path::mount_entries_in(&ns);
    // Unique ids only: old ones (at or below the offset) are EINVAL.
    let old = |id: u64| id <= path::MNT_UNIQUE_ID_OFFSET;
    if (req.mnt_id != LSMT_ROOT && old(req.mnt_id)) || (req.param != 0 && old(req.param)) {
        return Err(EINVAL);
    }
    let mut ids: alloc::vec::Vec<u64> = if req.mnt_id == LSMT_ROOT {
        entries.iter().map(|e| e.id).collect()
    } else {
        let Some(base) = entries
            .iter()
            .find(|e| path::unique_mnt_id(e.id) == req.mnt_id)
        else {
            return Err(ENOENT);
        };
        let target = base.info.target.clone();
        entries
            .iter()
            .filter(|e| {
                e.id == base.id
                    || target == "/"
                    || (e.info.target.starts_with(target.as_str())
                        && e.info.target.as_bytes().get(target.len()) == Some(&b'/'))
            })
            .map(|e| e.id)
            .collect()
    };
    // In id order (descending with LISTMOUNT_REVERSE), after `param`, the
    // last id of a previous call (any id will do).
    for id in ids.iter_mut() {
        *id = path::unique_mnt_id(*id);
    }
    ids.sort_unstable();
    let rev = flags & LISTMOUNT_REVERSE != 0;
    if rev {
        ids.reverse();
    }
    let start = if req.param == 0 {
        0
    } else {
        ids.iter()
            .position(|&id| if rev { id < req.param } else { id > req.param })
            .unwrap_or(ids.len())
    };
    let slice = &ids[start..];
    let n = slice.len().min(nr_mnt_ids);
    for (i, &id) in slice[..n].iter().enumerate() {
        uaccess::write::<u64>(mnt_ids + i as u64 * 8, id)?;
    }
    Ok(n as u64)
}

/// statmount(2): return structured metadata for a mount by ID or fd.
pub fn sys_statmount(req_ptr: u64, buf: u64, bufsize: usize, flags: u32) -> KResult<u64> {
    if flags & !STATMOUNT_BY_FD != 0 {
        return Err(EINVAL);
    }
    let req = read_mnt_id_req(req_ptr)?;
    let by_fd = flags & STATMOUNT_BY_FD != 0;
    // With STATMOUNT_BY_FD the fd names a mount (in the caller's
    // namespace; naming a namespace too is EINVAL, as Linux 7.0),
    // otherwise a namespace.
    if by_fd && req.mnt_ns_id != 0 {
        return Err(EINVAL);
    }
    let (ns, denied) = requested_ns(&req, if by_fd { 0 } else { req.mnt_fd })?;
    if denied {
        return Err(EPERM);
    }
    let entries = path::mount_entries_in(&ns);
    let entry = if by_fd {
        if req.mnt_id != 0 {
            return Err(EINVAL);
        }
        let f = file(req.mnt_fd as i32)?;
        if f.node.is_stream() || f.path.is_empty() {
            return Err(EINVAL);
        }
        let fp = f.cur_path();
        let fdev = f.mnt().dev();
        entries
            .iter()
            .rev()
            .find(|e| {
                e.info.dev == fdev
                    || e.info.target == "/"
                    || fp == e.info.target
                    || (fp.starts_with(e.info.target.as_str())
                        && fp.as_bytes().get(e.info.target.len()) == Some(&b'/'))
            })
            .ok_or(EINVAL)?
    } else if req.mnt_id == LSMT_ROOT {
        entries.first().ok_or(EINVAL)?
    } else if req.mnt_id <= path::MNT_UNIQUE_ID_OFFSET {
        return Err(EINVAL);
    } else {
        entries
            .iter()
            .find(|e| path::unique_mnt_id(e.id) == req.mnt_id)
            .ok_or(ENOENT)?
    };

    const HDR: usize = 512;
    let mut out = alloc::vec![0u8; HDR];
    let mut strs = alloc::vec::Vec::<u8>::new();
    let mut push_str = |s: &str| -> u32 {
        let off = strs.len() as u32;
        strs.extend_from_slice(s.as_bytes());
        strs.push(0);
        off
    };
    let put32 = |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    let put64 = |b: &mut [u8], o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());

    let mask = req.param & STATMOUNT_SUPPORTED;
    put64(&mut out, 8, mask);
    if mask & STATMOUNT_SB_BASIC != 0 {
        let dev = entry.info.dev;
        let major = ((dev >> 8) & 0xfff | (dev >> 32) & !0xfff) as u32;
        let minor = (dev & 0xff | (dev >> 12) & !0xff) as u32;
        let sf = statfs_of(&entry.root);
        put32(&mut out, 16, major);
        put32(&mut out, 20, minor);
        put64(&mut out, 24, sf.magic);
        put32(&mut out, 32, if entry.info.ro { 1 } else { 0 });
    }
    if mask & STATMOUNT_MNT_BASIC != 0 {
        let attr = entry.info.attrs | entry.info.ro as u64;
        put64(&mut out, 40, path::unique_mnt_id(entry.id));
        put64(&mut out, 48, path::unique_mnt_id(entry.parent_id));
        put32(&mut out, 56, entry.id as u32);
        put32(&mut out, 60, entry.parent_id as u32);
        put64(&mut out, 64, attr);
        put64(&mut out, 72, 1 << 18); // MS_PRIVATE
    }
    if mask & STATMOUNT_MNT_ROOT != 0 {
        let o = push_str(&entry.info.root);
        put32(&mut out, 104, o);
    }
    if mask & STATMOUNT_MNT_POINT != 0 {
        let o = push_str(&entry.info.target);
        put32(&mut out, 108, o);
    }
    if mask & STATMOUNT_FS_TYPE != 0 {
        let o = push_str(&entry.info.fstype);
        put32(&mut out, 36, o);
    }
    if mask & STATMOUNT_MNT_NS_ID != 0 {
        put64(&mut out, 112, entry.ns_id);
    }
    if mask & STATMOUNT_SB_SOURCE != 0 {
        let o = push_str(&entry.info.source);
        put32(&mut out, 124, o);
    }
    if mask & STATMOUNT_SUPPORTED_MASK != 0 {
        put64(&mut out, 144, STATMOUNT_SUPPORTED);
    }

    let total = HDR + strs.len();
    if total > bufsize {
        return Err(EOVERFLOW);
    }
    put32(&mut out, 0, total as u32);
    out.extend_from_slice(&strs);
    uaccess::write_bytes(buf, &out)?;
    Ok(0)
}
