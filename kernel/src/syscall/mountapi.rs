//! The new mount API: fsopen/fsconfig/fsmount build a filesystem and a
//! detached mount, open_tree clones one (or opens a path), move_mount
//! attaches or moves it, fspick reconfigures an existing one, and
//! mount_setattr changes mount attributes. A detached mount is an O_PATH
//! file on its root, remembered here until move_mount attaches it.
use super::fs::{AT_EMPTY_PATH, AT_FDCWD, file, install_fd, lookup_at};
use super::mount::{FsOpts, admin, fs_param, new_fs};
use crate::errno::*;
use crate::fd::{File, O_CLOEXEC, O_PATH};
use crate::fs::ext2;
use crate::fs::path::{self, MntFlags, MountInfo, Resolved};
use crate::fs::*;
use crate::sync::SpinLock;
use crate::uaccess;
use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
const AT_NO_AUTOMOUNT: u32 = 0x800;
const AT_RECURSIVE: u32 = 0x8000;
/// RDONLY, NOSUID, NODEV, NOEXEC, the atime field, NODIRATIME,
/// NOSYMFOLLOW.
const MOUNT_ATTR_KNOWN: u64 = 0x1 | 0x2 | 0x4 | 0x8 | 0x70 | 0x80 | 0x20_0000;

/// Mounts made by fsmount/open_tree(OPEN_TREE_CLONE), not yet attached.
static DETACHED: SpinLock<Vec<(Weak<File>, MountInfo)>> = SpinLock::new(Vec::new());

fn detached_info(f: &Arc<File>) -> Option<MountInfo> {
    let mut d = DETACHED.lock();
    d.retain(|(w, _)| w.strong_count() > 0);
    d.iter()
        .find(|(w, _)| core::ptr::eq(w.as_ptr(), Arc::as_ptr(f)))
        .map(|(_, i)| i.clone())
}

fn set_detached(f: &Arc<File>, info: Option<MountInfo>) {
    let mut d = DETACHED.lock();
    d.retain(|(w, _)| w.strong_count() > 0 && !core::ptr::eq(w.as_ptr(), Arc::as_ptr(f)));
    if let Some(i) = info {
        d.push((Arc::downgrade(f), i));
    }
}

/// A detached mount: an O_PATH file on its root whose path places it
/// under no mount point (path::detached_path), so that what is opened
/// through it is known to be in that mount.
fn detached_file(root: Arc<dyn Node>, info: MountInfo, flags: Arc<MntFlags>) -> Arc<File> {
    let id = path::new_mnt_ref(flags);
    let f = File::new(root, O_PATH, path::detached_path(id));
    set_detached(&f, Some(info));
    f
}

/// The namespace path of a path from `resolve` (None: in a mount that is
/// still detached).
pub(super) fn ns_path(p: &str) -> Option<String> {
    if path::detached_id(p).is_some() {
        path::attached_path(p)
    } else {
        Some(path::abs_path(&path::root_path(), p))
    }
}

/// A path argument, or with `empty` and "" the file `dfd`: the node, its
/// path as the caller's root sees it (for a file, the one it was opened
/// by, which names the mount it holds), and the file when it came from one.
fn resolve(dfd: i32, p: u64, empty: bool, follow: bool) -> KResult<(Resolved, Option<Arc<File>>)> {
    let s = uaccess::read_cstr(p, 4096)?;
    if s.is_empty() {
        if !empty {
            return Err(ENOENT);
        }
        if dfd == AT_FDCWD {
            let base = crate::task::current().fs().lock().cwd.clone();
            return Ok((path::resolve(&path::root(), &base, ".", true)?, None));
        }
        let f = file(dfd)?;
        let r = Resolved {
            node: f.node.clone(),
            path: f.path.clone(),
            parent: None,
            mnt: f.mnt(),
        };
        return Ok((r, Some(f)));
    }
    Ok((lookup_at(dfd, &s, follow)?, None))
}

/// The entry of a copy of the mount that `rel` (at namespace path `from`,
/// None if in a mount still detached) with flags `mnt` is on, without its
/// target.
pub(super) fn clone_info(from: Option<String>, rel: &str, dev: u64, mnt: &MntFlags) -> MountInfo {
    match from {
        Some(abs) => MountInfo::bind_of(&abs, String::new(), dev),
        None => MountInfo {
            root: "/".into(),
            source: path::display_path(rel),
            target: String::new(),
            fstype: "none".into(),
            ro: false,
            attrs: 0,
            dev,
        },
    }
    .flagged(mnt)
}

// ---------------------------------------------------------------- fs context

struct Ctx {
    fstype: String,
    source: Option<String>,
    /// ro/rw given (None: unchanged on reconfigure).
    ro: Option<bool>,
    made: Option<(Arc<dyn Node>, u64, bool)>,
    /// Parameters for the filesystem to create.
    opts: FsOpts,
    /// fspick: the filesystem being reconfigured, and its number.
    pick: Option<(Arc<dyn Node>, u64)>,
    /// Keeps the filesystem made or picked, and its state.
    hold: Option<Arc<MntFlags>>,
    failed: bool,
    /// Messages for read(2) ("e ...", "w ...", "i ...").
    log: VecDeque<String>,
}

pub struct FsContext {
    st: SpinLock<Ctx>,
}

impl Node for FsContext {
    fn stat(&self) -> Stat {
        Stat {
            dev: 10,
            mode: 0o600,
            nlink: 1,
            ..Default::default()
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn can_poll(&self) -> bool {
        false
    }
    fn is_stream(&self) -> bool {
        true
    }
    fn read_at(&self, _off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        let mut s = self.st.lock();
        let m = s.log.front().ok_or(ENODATA)?;
        if m.len() > buf.len() {
            return Err(EMSGSIZE);
        }
        let m = s.log.pop_front().unwrap();
        buf[..m.len()].copy_from_slice(m.as_bytes());
        Ok(m.len())
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// The fs context file `fd` (EINVAL for any other file).
fn ctx_of(fd: i32) -> KResult<Arc<File>> {
    let f = file(fd)?;
    if f.node.as_any().downcast_ref::<FsContext>().is_none() {
        return Err(EINVAL);
    }
    Ok(f)
}

fn ctx(f: &File) -> &FsContext {
    f.node.as_any().downcast_ref::<FsContext>().unwrap()
}

fn new_ctx(c: Ctx, cloexec: bool) -> KResult<u64> {
    let node: Arc<dyn Node> = Arc::new(FsContext {
        st: SpinLock::new(c),
    });
    install_fd(File::new(node, crate::fd::O_RDWR, String::new()), cloexec)
}

/// Filesystem parameters each type takes (any for ext*), besides the
/// superblock flags every filesystem takes.
pub(super) fn known_param(ty: &str, key: &str) -> bool {
    const SB: &[&str] = &[
        "source",
        "ro",
        "rw",
        "sync",
        "async",
        "dirsync",
        "lazytime",
        "nolazytime",
        "mand",
        "nomand",
        "silent",
        "posixacl",
        "noposixacl",
    ];
    if SB.contains(&key) {
        return true;
    }
    let own: &[&str] = match ty {
        "tmpfs" => &[
            "size",
            "nr_blocks",
            "nr_inodes",
            "mode",
            "uid",
            "gid",
            "huge",
            "mpol",
            "inode32",
            "inode64",
            "noswap",
            "quota",
            "usrquota",
            "grpquota",
        ],
        "proc" => &["hidepid", "gid", "subset", "pidns"],
        "devpts" => &["uid", "gid", "mode", "ptmxmode", "newinstance", "max"],
        "cgroup2" => &[
            "nsdelegate",
            "favordynmods",
            "memory_localevents",
            "memory_recursiveprot",
            "memory_hugetlb_accounting",
            "pids_localevents",
        ],
        "ext2" | "ext3" | "ext4" => return true,
        _ => &[],
    };
    own.contains(&key)
}

const FS_TYPES: &[&str] = &[
    "ext2",
    "ext3",
    "ext4",
    "tmpfs",
    "proc",
    "sysfs",
    "cgroup2",
    "devpts",
    "binfmt_misc",
];

/// fsopen(2).
pub fn sys_fsopen(name: u64, flags: u32) -> KResult<u64> {
    admin()?;
    if flags & !1 != 0 {
        return Err(EINVAL);
    }
    let ty = uaccess::read_cstr(name, 256)?;
    if !FS_TYPES.contains(&ty.as_str()) {
        return Err(ENODEV);
    }
    // Linux loads the binfmt_misc module here (get_fs_type).
    if ty == "binfmt_misc" {
        crate::fs::binfmt_misc::LOADED.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    new_ctx(
        Ctx {
            fstype: ty,
            source: None,
            ro: None,
            made: None,
            hold: None,
            opts: FsOpts::default(),
            pick: None,
            failed: false,
            log: VecDeque::new(),
        },
        flags & 1 != 0,
    )
}

/// fspick(2): a context for reconfiguring the filesystem mounted at a path.
pub fn sys_fspick(dfd: i32, p: u64, flags: u32) -> KResult<u64> {
    admin()?;
    if flags & !0xf != 0 {
        return Err(EINVAL);
    }
    let (r, f) = resolve(dfd, p, flags & 8 != 0, flags & 2 == 0)?;
    let node = r.node;
    let info = match f.as_ref().and_then(detached_info) {
        Some(i) => i,
        None if !r.mnt.is_root(&node) => return Err(EINVAL),
        // By node for a mount of another namespace.
        None => path::mount_with_flags(&r.mnt)
            .or_else(|| path::mount_or_root(&node))
            .ok_or(EINVAL)?,
    };
    new_ctx(
        Ctx {
            fstype: info.fstype.clone(),
            source: Some(info.source),
            ro: None,
            made: None,
            hold: Some(MntFlags::kernel(r.mnt.dev())),
            opts: FsOpts::default(),
            pick: Some((node, r.mnt.dev())),
            failed: false,
            log: VecDeque::new(),
        },
        flags & 1 != 0,
    )
}

const FSCONFIG_SET_FLAG: u32 = 0;
const FSCONFIG_SET_STRING: u32 = 1;
const FSCONFIG_SET_FD: u32 = 5;
const FSCONFIG_CMD_CREATE: u32 = 6;
const FSCONFIG_CMD_RECONFIGURE: u32 = 7;
const FSCONFIG_CMD_CREATE_EXCL: u32 = 8;

/// fsconfig(2).
pub fn sys_fsconfig(fd: i32, cmd: u32, key: u64, value: u64, aux: i32) -> KResult<u64> {
    // Linux checks the arguments for each command before the descriptor.
    if fd < 0 {
        return Err(EINVAL);
    }
    let bad = match cmd {
        FSCONFIG_SET_FLAG => key == 0 || value != 0 || aux != 0,
        FSCONFIG_SET_STRING => key == 0 || value == 0 || aux != 0,
        2 => key == 0 || value == 0 || aux <= 0 || aux > 1024 * 1024, // SET_BINARY
        3 | 4 => key == 0 || value == 0 || (aux != AT_FDCWD && aux < 0), // SET_PATH(_EMPTY)
        FSCONFIG_SET_FD => key == 0 || value != 0 || aux < 0,
        FSCONFIG_CMD_CREATE | FSCONFIG_CMD_RECONFIGURE | FSCONFIG_CMD_CREATE_EXCL => {
            key != 0 || value != 0 || aux != 0
        }
        _ => return Err(EOPNOTSUPP),
    };
    if bad {
        return Err(EINVAL);
    }
    let f = ctx_of(fd)?;
    let c = ctx(&f);
    let init = admin()?;
    match cmd {
        FSCONFIG_SET_FLAG..=FSCONFIG_SET_FD => {
            if key == 0 {
                return Err(EINVAL);
            }
            match cmd {
                FSCONFIG_SET_FLAG if value != 0 || aux != 0 => return Err(EINVAL),
                FSCONFIG_SET_STRING if value == 0 || aux != 0 => return Err(EINVAL),
                FSCONFIG_SET_FD if value != 0 || aux < 0 => return Err(EINVAL),
                _ => {}
            }
            let k = uaccess::read_cstr(key, 256)?;
            let v = if cmd == FSCONFIG_SET_STRING || cmd == 3 || cmd == 4 {
                Some(uaccess::read_cstr(value, 4096)?)
            } else {
                None
            };
            let mut s = c.st.lock();
            if s.failed || s.made.is_some() {
                return Err(EBUSY);
            }
            if !known_param(&s.fstype, &k) {
                let m = format!("e {}: Unknown parameter '{}'\n", s.fstype, k);
                s.log.push_back(m);
                return Err(EINVAL);
            }
            match k.as_str() {
                "source" => {
                    if s.pick.is_none() && s.source.is_some() {
                        s.log.push_back("e Multiple sources\n".to_string());
                        return Err(EINVAL);
                    }
                    s.source = Some(v.ok_or(EINVAL)?);
                }
                "ro" => s.ro = Some(true),
                "rw" => s.ro = Some(false),
                // Reconfiguring tmpfs takes new size and inode limits and
                // inode32/inode64 (mode and owners are accepted and
                // ignored, as Linux's shmem_reconfigure).
                _ if s.pick.is_some() && s.fstype == "tmpfs" => {
                    let mut o = s.opts.clone();
                    if let Err(m) = fs_param("tmpfs", &k, v.as_deref(), &mut o) {
                        s.log.push_back(format!("e {m}\n"));
                        return Err(EINVAL);
                    }
                    s.opts.pages = o.pages;
                    s.opts.inodes = o.inodes;
                    s.opts.inode64 = o.inode64;
                }
                // Otherwise reconfiguring changes only ro/rw (and devpts and
                // proc options); anything else that would change the
                // filesystem is refused, not ignored.
                _ if s.pick.is_some() && !matches!(s.fstype.as_str(), "devpts" | "proc") => {
                    if fs_param(&s.fstype, &k, v.as_deref(), &mut FsOpts::default()).is_err()
                        || matches!(
                            k.as_str(),
                            "mode" | "uid" | "gid" | "size" | "nr_blocks" | "ptmxmode"
                        )
                    {
                        let m = format!("e {}: Cannot change '{}' on reconfigure\n", s.fstype, k);
                        s.log.push_back(m);
                        return Err(EINVAL);
                    }
                }
                _ => {
                    let (ty, mut o) = (s.fstype.clone(), s.opts.clone());
                    if let Err(m) = fs_param(&ty, &k, v.as_deref(), &mut o) {
                        s.log.push_back(format!("e {m}\n"));
                        return Err(EINVAL);
                    }
                    s.opts = o;
                }
            }
            Ok(0)
        }
        FSCONFIG_CMD_CREATE | FSCONFIG_CMD_CREATE_EXCL | FSCONFIG_CMD_RECONFIGURE => {
            if key != 0 || value != 0 || aux != 0 {
                return Err(EINVAL);
            }
            let mut s = c.st.lock();
            if s.failed || s.made.is_some() {
                return Err(EBUSY);
            }
            if cmd == FSCONFIG_CMD_RECONFIGURE {
                let (node, dev) = s.pick.clone().ok_or(EBUSY)?;
                // Refuse the transition before changing any filesystem options.
                if let Some(ro) = s.ro {
                    path::sb_admin(dev)?;
                    if ro && !path::sb_ro(dev) && path::sb_busy_for_ro(dev) {
                        return Err(EBUSY);
                    }
                }
                if s.fstype == "tmpfs"
                    && (s.opts.pages.is_some()
                        || s.opts.inodes.is_some()
                        || s.opts.inode64.is_some())
                {
                    path::sb_admin(dev)?;
                    let r = crate::fs::tmpfs::reconfigure(
                        dev,
                        s.opts.pages,
                        s.opts.inodes,
                        s.opts.inode64,
                    );
                    if let Err(m) = r {
                        s.log.push_back(format!("e tmpfs: {m}\n"));
                        return Err(EINVAL);
                    }
                }
                // devpts takes the options set here, defaults for the rest.
                if s.fstype == "devpts" {
                    path::sb_admin(dev)?;
                    crate::pty::reconfigure(dev, s.opts.pts);
                }
                // proc takes the options set here and keeps the rest.
                if s.fstype == "proc" {
                    path::sb_admin(dev)?;
                    crate::fs::procfs::reconfigure(dev, s.opts.proc);
                }
                if let Some(ro) = s.ro {
                    if let Some(fs) = ext2::fs_of(&node) {
                        fs.remount(ro)?;
                    }
                    path::set_sb_ro(dev, ro);
                }
                return Ok(0);
            }
            if s.pick.is_some() {
                return Err(EBUSY);
            }
            let ty = s.fstype.clone();
            let src = s.source.clone().unwrap_or_default();
            if ty.starts_with("ext") && src.is_empty() {
                s.log.push_back(format!("e {ty}: Need source\n"));
                return Err(EINVAL);
            }
            match new_fs(&ty, &src, s.ro.unwrap_or(false), init, &s.opts) {
                Ok((root, dev, ro, hold)) => {
                    s.hold = Some(hold);
                    s.made = Some((root, dev, ro));
                    Ok(0)
                }
                Err(e) => {
                    s.failed = true;
                    Err(e)
                }
            }
        }
        _ => Err(EOPNOTSUPP),
    }
}

/// fsmount(2): a detached mount of the context's filesystem.
pub fn sys_fsmount(fd: i32, flags: u32, attrs: u64) -> KResult<u64> {
    admin()?;
    if flags & !1 != 0 || attrs & !MOUNT_ATTR_KNOWN != 0 || !atime_ok(attrs) {
        return Err(EINVAL);
    }
    let cf = ctx_of(fd)?;
    let s = ctx(&cf).st.lock();
    let (root, dev, ro) = s.made.clone().ok_or(EINVAL)?;
    let info = MountInfo {
        root: "/".into(),
        source: s.source.clone().unwrap_or_else(|| "none".into()),
        target: String::new(),
        fstype: s.fstype.clone(),
        ro: ro || attrs & path::ATTR_RDONLY != 0,
        attrs: attrs & !path::ATTR_RDONLY,
        dev,
    };
    drop(s);
    let mnt = MntFlags::of(&info, &root);
    install_fd(detached_file(root, info, mnt), flags & 1 != 0)
}

/// open_tree(2): an O_PATH file, or with OPEN_TREE_CLONE a detached copy of
/// the mount there (submounts are not copied).
pub fn sys_open_tree(dfd: i32, p: u64, flags: u32) -> KResult<u64> {
    const CLONE: u32 = 1;
    let known =
        CLONE | O_CLOEXEC | AT_EMPTY_PATH | AT_NO_AUTOMOUNT | AT_RECURSIVE | AT_SYMLINK_NOFOLLOW;
    if flags & !known != 0 || (flags & AT_RECURSIVE != 0 && flags & CLONE == 0) {
        return Err(EINVAL);
    }
    if flags & CLONE != 0 {
        admin()?;
    }
    let (r, src) = resolve(
        dfd,
        p,
        flags & AT_EMPTY_PATH != 0,
        flags & AT_SYMLINK_NOFOLLOW == 0,
    )?;
    let cloexec = flags & O_CLOEXEC != 0;
    if flags & CLONE == 0 {
        return install_fd(File::new_on(r.node, O_PATH, r.path, r.mnt), cloexec);
    }
    let from = ns_path(&r.path);
    if !path::is_ours(&r.mnt) {
        return Err(EINVAL);
    }
    if flags & AT_RECURSIVE == 0 && from.as_deref().is_some_and(path::has_locked_below) {
        return Err(EINVAL);
    }
    let dev = r.mnt.dev();
    let info = match src.as_ref().and_then(detached_info) {
        Some(i) => MountInfo {
            target: String::new(),
            dev,
            ..i
        },
        None => clone_info(from, &r.path, dev, &r.mnt),
    };
    let mnt = r.mnt.copy(&r.node);
    install_fd(detached_file(r.node, info, mnt), cloexec)
}

/// move_mount(2): attach a detached mount, or move an attached one.
pub fn sys_move_mount(fdfd: i32, fp: u64, tdfd: i32, tp: u64, flags: u32) -> KResult<u64> {
    const F_SYMLINKS: u32 = 1;
    const F_EMPTY_PATH: u32 = 4;
    const T_SYMLINKS: u32 = 0x10;
    const T_EMPTY_PATH: u32 = 0x40;
    const BENEATH: u32 = 0x200;
    if flags & !0x377 != 0 {
        return Err(EINVAL);
    }
    if flags & BENEATH != 0 {
        return Err(EINVAL); // not supported
    }
    admin()?;
    let (s, sfile) = resolve(fdfd, fp, flags & F_EMPTY_PATH != 0, flags & F_SYMLINKS != 0)?;
    let (snode, srel) = (s.node, s.path);
    let (t, _) = resolve(tdfd, tp, flags & T_EMPTY_PATH != 0, flags & T_SYMLINKS != 0)?;
    if t.node.kind() != Kind::Dir {
        return Err(ENOTDIR);
    }
    // Onto a mount that is itself still detached: not supported.
    let tabs = ns_path(&t.path).ok_or(EINVAL)?;
    if let Some(f) = sfile.as_ref()
        && let Some(mut info) = detached_info(f)
    {
        info.target = tabs.clone();
        path::mount_with(t.node, snode, info, s.mnt, t.mnt);
        set_detached(f, None);
        if let Some((id, _)) = path::detached_id(&f.path) {
            path::mnt_ref_attached(id, tabs);
        }
        return Ok(0);
    }
    if !path::is_ours(&s.mnt) {
        return Err(EINVAL);
    }
    path::mount_of(&snode).ok_or(EINVAL)?;
    // The mount the path or file names (clones share their root node).
    let from = ns_path(&srel).ok_or(EINVAL)?;
    path::move_mount(&snode, &t, &from, &tabs)?;
    if let Some((id, _)) = sfile.as_ref().and_then(|f| path::detached_id(&f.path)) {
        path::mnt_ref_attached(id, tabs);
    }
    Ok(0)
}

/// The access time field holds one of its values.
fn atime_ok(a: u64) -> bool {
    matches!(
        a & path::ATTR_ATIME,
        0 | path::ATTR_NOATIME | path::ATTR_STRICTATIME
    )
}

/// The access time field changes only as a whole: all of it cleared, then
/// one value set (Linux build_mount_kattr).
fn atime_change_ok(set: u64, clr: u64) -> bool {
    match clr & path::ATTR_ATIME {
        0 => set & path::ATTR_ATIME == 0,
        path::ATTR_ATIME => atime_ok(set),
        _ => false,
    }
}

/// A mount's read-only state and flags with `clr` cleared, then `set` set.
fn apply_attrs(m: &MountInfo, set: u64, clr: u64) -> (bool, u64) {
    let a = (m.attrs | m.ro as u64) & !clr | set;
    (a & path::ATTR_RDONLY != 0, a & !path::ATTR_RDONLY)
}

/// mount_setattr(2); propagation types are accepted.
pub fn sys_mount_setattr(dfd: i32, p: u64, flags: u32, uattr: u64, size: usize) -> KResult<u64> {
    if flags & !(AT_EMPTY_PATH | AT_RECURSIVE | AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT) != 0 {
        return Err(EINVAL);
    }
    if size < 32 {
        return Err(EINVAL);
    }
    if size > 4096 {
        return Err(E2BIG);
    }
    let mut b = alloc::vec![0u8; size];
    uaccess::read_bytes(uattr, &mut b)?;
    if b[32..].iter().any(|&x| x != 0) {
        return Err(E2BIG);
    }
    let w = |i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    let (set, clr, prop) = (w(0), w(1), w(2));
    if (set | clr) & !MOUNT_ATTR_KNOWN != 0 || !atime_change_ok(set, clr) {
        return Err(EINVAL);
    }
    if prop != 0 && ![1 << 17, 1 << 18, 1 << 19, 1 << 20].contains(&prop) {
        return Err(EINVAL);
    }
    admin()?;
    let (r, f) = resolve(
        dfd,
        p,
        flags & AT_EMPTY_PATH != 0,
        flags & AT_SYMLINK_NOFOLLOW == 0,
    )?;
    if let Some(f) = f.as_ref()
        && let Some(mut info) = detached_info(f)
    {
        let (ro, attrs) = apply_attrs(&info, set, clr);
        if ro && !info.ro && path::mount_has_writers(&r.mnt) {
            return Err(EBUSY);
        }
        r.mnt.set(ro, attrs)?;
        (info.ro, info.attrs) = (ro, attrs);
        set_detached(f, Some(info));
        return Ok(0);
    }
    if !path::is_ours(&r.mnt) {
        return Err(EINVAL);
    }
    if !r.mnt.is_root(&r.node) {
        return Err(EINVAL);
    }
    let cur = path::mount_with_flags(&r.mnt).ok_or(EINVAL)?;
    let (ro, attrs) = apply_attrs(&cur, set, clr);
    if ro && !cur.ro && path::mount_has_writers(&r.mnt) {
        return Err(EBUSY);
    }
    path::set_mount_flags(&r.mnt, ro, attrs)?;
    Ok(0)
}

/// open_tree_attr(2): open_tree(2) plus atomic mount_setattr on a cloned tree.
pub fn sys_open_tree_attr(dfd: i32, p: u64, flags: u32, uattr: u64, size: usize) -> KResult<u64> {
    // Linux: a null attr with a size is EINVAL; a null attr is plain open_tree.
    if uattr == 0 {
        if size != 0 {
            return Err(EINVAL);
        }
        return sys_open_tree(dfd, p, flags);
    }
    // Linux opens the tree first (flags, permission, path), then checks the
    // attributes (wants_mount_setattr); on an error the new fd is dropped.
    let fd = sys_open_tree(dfd, p, flags)?;
    let attrs = (|| -> KResult<(u64, u64, u64)> {
        if size > 4096 {
            return Err(E2BIG);
        }
        if size < 32 {
            return Err(EINVAL);
        }
        admin()?;
        let mut b = alloc::vec![0u8; size];
        uaccess::read_bytes(uattr, &mut b)?;
        if b[32..].iter().any(|&x| x != 0) {
            return Err(E2BIG);
        }
        let w = |i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
        let (set, clr, prop) = (w(0), w(1), w(2));
        if set | clr | prop == 0 {
            return Ok((0, 0, 0));
        }
        if (set | clr) & !MOUNT_ATTR_KNOWN != 0 || !atime_change_ok(set, clr) {
            return Err(EINVAL);
        }
        if prop != 0 && ![1 << 17, 1 << 18, 1 << 19, 1 << 20].contains(&prop) {
            return Err(EINVAL);
        }
        if flags & 1 == 0 {
            return Err(EBUSY);
        }
        Ok((set, clr, prop))
    })();
    let (set, clr, _prop) = match attrs {
        Ok(a) => a,
        Err(e) => {
            let _ = crate::task::current().files().lock().close(fd as i32);
            return Err(e);
        }
    };
    if flags & 1 == 0 {
        return Ok(fd);
    }
    if let Ok(f) = file(fd as i32)
        && let Some(mut info) = detached_info(&f)
    {
        (info.ro, info.attrs) = apply_attrs(&info, set, clr);
        if let Err(e) = f.mnt().set(info.ro, info.attrs) {
            let _ = crate::task::current().files().lock().close(fd as i32);
            return Err(e);
        }
        set_detached(&f, Some(info));
    }
    Ok(fd)
}
