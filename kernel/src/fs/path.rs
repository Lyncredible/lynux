//! Path resolution with mount points and symlinks.
use super::*;
use crate::sync::SpinLock;
use alloc::collections::VecDeque;
use alloc::string::ToString;

/// What /proc/mounts shows for a mount.
#[derive(Clone)]
pub struct MountInfo {
    pub source: String,
    pub target: String,
    pub fstype: String,
    pub ro: bool,
    /// st_dev of the mounted filesystem.
    pub dev: u64,
}

#[derive(Clone)]
struct Mount {
    point: Arc<dyn Node>,
    root: Arc<dyn Node>,
    info: MountInfo,
    /// Inherited by a less privileged namespace (Linux MNT_LOCKED): it
    /// can't be unmounted there, so nothing it covers is revealed.
    locked: bool,
    /// Read-only when locked: it can't be made writable (MNT_LOCK_READONLY).
    lock_ro: bool,
}

/// A mount namespace: its own mount table (mounts are private; there is no
/// propagation between namespaces). The root filesystem itself is global.
pub struct MntNs {
    pub id: u64,
    /// The user namespace whose CAP_SYS_ADMIN governs mounting here.
    pub owner: Arc<crate::userns::UserNs>,
    mounts: SpinLock<Vec<Mount>>,
}

/// Every live mount namespace (for "still mounted elsewhere" checks).
static ALL_MNT: SpinLock<Vec<alloc::sync::Weak<MntNs>>> = SpinLock::new(Vec::new());
static INIT_MNT: SpinLock<Option<Arc<MntNs>>> = SpinLock::new(None);

impl MntNs {
    fn with(id: u64, owner: Arc<crate::userns::UserNs>, mounts: Vec<Mount>) -> Arc<MntNs> {
        let ns = Arc::new(MntNs {
            id,
            owner,
            mounts: SpinLock::new(mounts),
        });
        let mut all = ALL_MNT.lock();
        all.retain(|w| w.strong_count() > 0);
        all.push(Arc::downgrade(&ns));
        ns
    }
    /// A new namespace owned by `owner`, starting with a copy of this one's
    /// mounts; copied into a different user namespace, they are locked.
    pub fn copy(&self, owner: Arc<crate::userns::UserNs>) -> Arc<MntNs> {
        let mut m = self.mounts.lock().clone();
        if !Arc::ptr_eq(&owner, &self.owner) {
            for x in m.iter_mut() {
                x.lock_ro |= !x.locked && x.info.ro;
                x.locked = true;
            }
        }
        MntNs::with(crate::ns::new_id(), owner, m)
    }
}

/// The initial mount namespace.
pub fn init_mnt() -> Arc<MntNs> {
    INIT_MNT
        .lock()
        .get_or_insert_with(|| {
            MntNs::with(crate::ns::INIT_MNT_ID, crate::userns::init(), Vec::new())
        })
        .clone()
}

/// The caller's mount namespace (the initial one for the kernel itself).
fn table() -> Arc<MntNs> {
    if crate::task::has_current() {
        crate::task::current().process.ns.lock().mnt.clone()
    } else {
        init_mnt()
    }
}

/// Whether a mount of `root` exists in a namespace other than the caller's.
pub fn mounted_elsewhere(root: &Arc<dyn Node>) -> bool {
    let me = table();
    let k = key(root);
    let all: Vec<Arc<MntNs>> = ALL_MNT.lock().iter().filter_map(|w| w.upgrade()).collect();
    all.iter()
        .filter(|ns| !Arc::ptr_eq(ns, &me))
        .any(|ns| ns.mounts.lock().iter().any(|m| key(&m.root) == k))
}
static ROOT_INFO: SpinLock<Option<MountInfo>> = SpinLock::new(None);

pub fn set_root_info(i: MountInfo) {
    *ROOT_INFO.lock() = Some(i);
}

/// The root filesystem's entry (None: initramfs rootfs).
pub fn root_info() -> Option<MountInfo> {
    ROOT_INFO.lock().clone()
}
static ROOT: SpinLock<Option<Arc<dyn Node>>> = SpinLock::new(None);

pub fn set_root(r: Arc<dyn Node>) {
    *ROOT.lock() = Some(r);
}

pub fn root() -> Arc<dyn Node> {
    ROOT.lock().clone().expect("no root fs")
}

/// Mount `fs_root` on top of directory `point`.
pub fn mount(point: Arc<dyn Node>, fs_root: Arc<dyn Node>, info: MountInfo) {
    table().mounts.lock().push(Mount {
        point,
        root: fs_root,
        info,
        locked: false,
        lock_ro: false,
    });
}

/// The mount whose root is `root` (the node a path to a mount point resolves to).
pub fn mount_of(root: &Arc<dyn Node>) -> Option<MountInfo> {
    let k = key(root);
    table()
        .mounts
        .lock()
        .iter()
        .rev()
        .find(|m| key(&m.root) == k)
        .map(|m| m.info.clone())
}

fn umount_index(m: &[Mount], root: &Arc<dyn Node>) -> KResult<usize> {
    let k = key(root);
    let i = m.iter().rposition(|x| key(&x.root) == k).ok_or(EINVAL)?;
    if m[i].locked {
        return Err(EINVAL);
    }
    let t = &m[i].info.target;
    let below = |x: &Mount| {
        x.info.target.len() > t.len()
            && x.info.target.starts_with(t.as_str())
            && (t == "/" || x.info.target.as_bytes()[t.len()] == b'/')
    };
    if m[i + 1..].iter().any(below) {
        return Err(EBUSY);
    }
    Ok(i)
}

/// EBUSY if something is mounted below the mount whose root is `root`.
pub fn umount_check(root: &Arc<dyn Node>) -> KResult<()> {
    umount_index(&table().mounts.lock(), root).map(|_| ())
}

/// Detach the topmost mount whose root is `root`.
pub fn umount(root: &Arc<dyn Node>) -> KResult<MountInfo> {
    let t = table();
    let mut m = t.mounts.lock();
    let i = umount_index(&m, root)?;
    Ok(m.remove(i).info)
}

/// Change a mount's read-only flag; a locked read-only mount stays so.
pub fn set_mount_ro(root: &Arc<dyn Node>, ro: bool) -> KResult<()> {
    let k = key(root);
    if let Some(x) = table()
        .mounts
        .lock()
        .iter_mut()
        .rev()
        .find(|x| key(&x.root) == k)
    {
        if x.lock_ro && !ro {
            return Err(EPERM);
        }
        x.info.ro = ro;
    }
    Ok(())
}

/// The caller's mount namespace.
pub fn mnt_ns() -> Arc<MntNs> {
    table()
}

pub fn mounts() -> Vec<MountInfo> {
    mounts_in(&table())
}

pub fn mounts_in(ns: &MntNs) -> Vec<MountInfo> {
    ns.mounts.lock().iter().map(|m| m.info.clone()).collect()
}

fn key(n: &Arc<dyn Node>) -> (u64, u64) {
    let s = n.stat();
    (s.dev, s.ino)
}

fn mounted_on(n: &Arc<dyn Node>) -> Option<Arc<dyn Node>> {
    let k = key(n);
    table()
        .mounts
        .lock()
        .iter()
        .rev()
        .find(|m| key(&m.point) == k)
        .map(|m| m.root.clone())
}

/// Where the mount rooted at `root` is attached. Mounts of a filesystem on
/// its own root (proc over /proc: one instance, the same nodes) are
/// skipped, giving the underlying mount's point.
fn mount_point_of(root: &Arc<dyn Node>) -> Option<Arc<dyn Node>> {
    let k = key(root);
    table()
        .mounts
        .lock()
        .iter()
        .rev()
        .find(|m| key(&m.root) == k && key(&m.point) != k)
        .map(|m| m.point.clone())
}

/// Root directory of the mount containing directory `n`: climb ".." until
/// a mounted filesystem's root or the global root.
fn mount_root(n: &Arc<dyn Node>) -> (u64, u64) {
    let top = key(&root());
    let mut n = n.clone();
    for _ in 0..4096 {
        if key(&n) == top || mount_point_of(&n).is_some() {
            break;
        }
        match n.lookup("..") {
            Ok(p) if key(&p) != key(&n) => n = p,
            _ => break,
        }
    }
    key(&n)
}

/// Whether `to` is in the same mount as directory `from`. Non-directories
/// (magic link targets) can't be climbed: compared by device instead.
fn same_mount(from: &Arc<dyn Node>, to: &Arc<dyn Node>) -> bool {
    let m = mount_root(from);
    if to.kind() == Kind::Dir {
        m == mount_root(to)
    } else {
        m.0 == to.stat().dev
    }
}

/// Where a relative lookup starts.
#[derive(Clone)]
pub struct Base {
    pub node: Arc<dyn Node>,
    pub path: String,
}

pub struct Resolved {
    pub node: Arc<dyn Node>,
    pub path: String,
    /// Directory holding the final entry, when it has one (for inotify).
    pub parent: Option<Arc<dyn Node>>,
}

fn split(p: &str) -> impl Iterator<Item = &str> {
    p.split('/').filter(|c| !c.is_empty())
}

fn join(comps: &[String]) -> String {
    if comps.is_empty() {
        return "/".to_string();
    }
    let mut s = String::new();
    for c in comps {
        s.push('/');
        s.push_str(c);
    }
    s
}

pub const RESOLVE_NO_XDEV: u64 = 0x01;
pub const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
pub const RESOLVE_NO_SYMLINKS: u64 = 0x04;
pub const RESOLVE_BENEATH: u64 = 0x08;
pub const RESOLVE_IN_ROOT: u64 = 0x10;
pub const RESOLVE_CACHED: u64 = 0x20;

/// openat2(2) resolution restrictions. With BENEATH or IN_ROOT the walk is
/// anchored at the starting directory (`base`): BENEATH fails with EXDEV on
/// escaping it, IN_ROOT treats it as the root.
#[derive(Clone, Copy)]
pub struct Restrict {
    pub flags: u64,
}

impl Restrict {
    fn has(r: Option<Restrict>, f: u64) -> bool {
        r.is_some_and(|r| r.flags & f != 0)
    }
}

/// Walk `path` from `base` (or `root` if absolute).
/// Returns the parent directory, canonical components of the parent,
/// and the final component (None if the path names the start dir or root);
/// when resolving fully, the node, its components and the directory holding
/// its final entry (None for ".", "..", "/" and magic links).
type Walked = (
    Arc<dyn Node>,
    Vec<String>,
    Option<String>,
    Option<Arc<dyn Node>>,
);

fn walk(
    root: &Arc<dyn Node>,
    base: &Base,
    path: &str,
    follow_last: bool,
    stop_before_last: bool,
    r: Option<Restrict>,
) -> KResult<Walked> {
    if path.is_empty() {
        return Err(ENOENT);
    }
    if path.len() > 4096 {
        return Err(ENAMETOOLONG);
    }
    let has = |f| Restrict::has(r, f);
    let beneath = has(RESOLVE_BENEATH);
    let anchored = beneath || has(RESOLVE_IN_ROOT);
    // Anchored walks treat the starting directory as the root.
    let (root, root_comps): (Arc<dyn Node>, Vec<String>) = if anchored {
        (
            base.node.clone(),
            split(&base.path).map(|s| s.to_string()).collect(),
        )
    } else {
        (root.clone(), Vec::new())
    };
    let root = &root;
    // RESOLVE_NO_XDEV: the walk stays in the mount it starts in (the root's
    // for absolute paths); any mount transition fails.
    let no_xdev = has(RESOLVE_NO_XDEV);
    let jump = |from: &Arc<dyn Node>, to: &Arc<dyn Node>| -> KResult<()> {
        if no_xdev && !same_mount(from, to) {
            Err(EXDEV)
        } else {
            Ok(())
        }
    };
    if path.starts_with('/') && beneath {
        return Err(EXDEV);
    }
    let (mut cur, mut comps): (Arc<dyn Node>, Vec<String>) = if path.starts_with('/') {
        (root.clone(), root_comps.clone())
    } else {
        (
            base.node.clone(),
            split(&base.path).map(|s| s.to_string()).collect(),
        )
    };
    let trailing_slash = path.ends_with('/');
    let mut queue: VecDeque<String> = split(path).map(|s| s.to_string()).collect();
    let mut links = 0;
    while let Some(c) = queue.pop_front() {
        let last = queue.is_empty();
        if cur.kind() != Kind::Dir {
            return Err(ENOTDIR);
        }
        // Search permission on every directory walked through.
        super::perm::check(&*cur, super::perm::MAY_EXEC)?;
        if last && stop_before_last && c != "." && c != ".." {
            return Ok((cur, comps, Some(c), None));
        }
        if c == "." {
            continue;
        }
        if c == ".." {
            if key(&cur) == key(root) {
                if beneath {
                    return Err(EXDEV);
                }
                continue;
            }
            if no_xdev && mount_point_of(&cur).is_some() {
                return Err(EXDEV); // ".." out of a mount's root
            }
            let mut n = cur.clone();
            while let Some(p) = mount_point_of(&n) {
                n = p;
            }
            cur = n.lookup("..")?;
            comps.pop();
            continue;
        }
        let mut child = cur.lookup(&c)?;
        if child.kind() == Kind::Symlink && (!last || follow_last || trailing_slash) {
            if has(RESOLVE_NO_SYMLINKS) {
                return Err(ELOOP);
            }
            if let Some((target, tpath)) = child.magic_link() {
                if has(RESOLVE_NO_MAGICLINKS) || anchored {
                    // Magic links can jump anywhere (Linux: ELOOP / EXDEV).
                    return Err(if anchored && !has(RESOLVE_NO_MAGICLINKS) {
                        EXDEV
                    } else {
                        ELOOP
                    });
                }
                jump(&cur, &target)?;
                links += 1;
                if links > 40 {
                    return Err(ELOOP);
                }
                comps = split(&tpath).map(|s| s.to_string()).collect();
                if queue.is_empty() {
                    return Ok((target, comps, None, None));
                }
                cur = target;
                continue;
            }
            links += 1;
            if links > 40 {
                return Err(ELOOP);
            }
            // Only a trailing symlink is checked (as Linux).
            if last {
                super::perm::may_follow(&*cur, &*child)?;
            }
            let target = child.readlink()?;
            let mut front: Vec<String> = split(&target).map(|s| s.to_string()).collect();
            while let Some(f) = front.pop() {
                queue.push_front(f);
            }
            if target.starts_with('/') {
                if beneath {
                    return Err(EXDEV);
                }
                jump(&cur, root)?;
                cur = root.clone();
                comps = root_comps.clone();
            }
            if queue.is_empty() {
                // symlink to "/" or "."
                break;
            }
            continue;
        }
        while let Some(m) = mounted_on(&child) {
            if no_xdev {
                return Err(EXDEV); // into a mount
            }
            if key(&m) == key(&child) {
                break; // stacked on itself
            }
            child = m;
        }
        if last && !stop_before_last {
            comps.push(c);
            return Ok((child, comps, None, Some(cur)));
        }
        comps.push(c);
        cur = child;
    }
    Ok((cur, comps, None, None))
}

/// Resolve a path to a node.
pub fn resolve(root: &Arc<dyn Node>, base: &Base, path: &str, follow: bool) -> KResult<Resolved> {
    resolve_with(root, base, path, follow, None)
}

pub fn resolve_with(
    root: &Arc<dyn Node>,
    base: &Base,
    path: &str,
    follow: bool,
    r: Option<Restrict>,
) -> KResult<Resolved> {
    let (n, comps, _, parent) = walk(root, base, path, follow, false, r)?;
    if path.ends_with('/') && n.kind() != Kind::Dir {
        return Err(ENOTDIR);
    }
    Ok(Resolved {
        node: n,
        path: join(&comps),
        parent,
    })
}

/// Resolve all but the last component. Returns (dir, dir_path, last_name).
/// `last_name` is "." when the path names a directory itself (e.g. "/" or "a/..").
pub fn resolve_parent(
    root: &Arc<dyn Node>,
    base: &Base,
    path: &str,
) -> KResult<(Arc<dyn Node>, String, String)> {
    resolve_parent_with(root, base, path, None)
}

pub fn resolve_parent_with(
    root: &Arc<dyn Node>,
    base: &Base,
    path: &str,
    r: Option<Restrict>,
) -> KResult<(Arc<dyn Node>, String, String)> {
    let (dir, comps, last, _) = walk(root, base, path, true, true, r)?;
    if dir.kind() != Kind::Dir {
        return Err(ENOTDIR);
    }
    Ok((dir, join(&comps), last.unwrap_or_else(|| ".".to_string())))
}

pub fn path_join(dir: &str, name: &str) -> String {
    if dir == "/" {
        alloc::format!("/{}", name)
    } else {
        alloc::format!("{}/{}", dir, name)
    }
}
