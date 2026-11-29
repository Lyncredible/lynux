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

struct Mount {
    point: Arc<dyn Node>,
    root: Arc<dyn Node>,
    info: MountInfo,
}

static MOUNTS: SpinLock<Vec<Mount>> = SpinLock::new(Vec::new());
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
    MOUNTS.lock().push(Mount {
        point,
        root: fs_root,
        info,
    });
}

/// The mount whose root is `root` (the node a path to a mount point resolves to).
pub fn mount_of(root: &Arc<dyn Node>) -> Option<MountInfo> {
    let k = key(root);
    MOUNTS
        .lock()
        .iter()
        .rev()
        .find(|m| key(&m.root) == k)
        .map(|m| m.info.clone())
}

/// Detach the topmost mount whose root is `root`; EBUSY if something is mounted on top of it.
pub fn umount(root: &Arc<dyn Node>) -> KResult<MountInfo> {
    let k = key(root);
    let mut m = MOUNTS.lock();
    let i = m.iter().rposition(|x| key(&x.root) == k).ok_or(EINVAL)?;
    let target = m[i].info.target.clone();
    if m[i + 1..]
        .iter()
        .any(|x| x.info.target.starts_with(&target) && x.info.target != target)
    {
        return Err(EBUSY);
    }
    Ok(m.remove(i).info)
}

pub fn set_mount_ro(root: &Arc<dyn Node>, ro: bool) {
    let k = key(root);
    if let Some(x) = MOUNTS.lock().iter_mut().rev().find(|x| key(&x.root) == k) {
        x.info.ro = ro;
    }
}

pub fn mounts() -> Vec<MountInfo> {
    MOUNTS.lock().iter().map(|m| m.info.clone()).collect()
}

fn key(n: &Arc<dyn Node>) -> (u64, u64) {
    let s = n.stat();
    (s.dev, s.ino)
}

fn mounted_on(n: &Arc<dyn Node>) -> Option<Arc<dyn Node>> {
    let k = key(n);
    MOUNTS
        .lock()
        .iter()
        .rev()
        .find(|m| key(&m.point) == k)
        .map(|m| m.root.clone())
}

fn mount_point_of(root: &Arc<dyn Node>) -> Option<Arc<dyn Node>> {
    let k = key(root);
    MOUNTS
        .lock()
        .iter()
        .rev()
        .find(|m| key(&m.root) == k)
        .map(|m| m.point.clone())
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

/// Walk `path` from `base` (or `root` if absolute).
/// Returns the parent directory, canonical components of the parent,
/// and the final component (None if the path names the start dir or root).
fn walk(
    root: &Arc<dyn Node>,
    base: &Base,
    path: &str,
    follow_last: bool,
    stop_before_last: bool,
) -> KResult<(Arc<dyn Node>, Vec<String>, Option<String>)> {
    if path.is_empty() {
        return Err(ENOENT);
    }
    if path.len() > 4096 {
        return Err(ENAMETOOLONG);
    }
    let (mut cur, mut comps): (Arc<dyn Node>, Vec<String>) = if path.starts_with('/') {
        (root.clone(), Vec::new())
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
        if last && stop_before_last && c != "." && c != ".." {
            return Ok((cur, comps, Some(c)));
        }
        if c == "." {
            continue;
        }
        if c == ".." {
            if key(&cur) == key(root) {
                continue;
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
            if let Some((target, tpath)) = child.magic_link() {
                links += 1;
                if links > 40 {
                    return Err(ELOOP);
                }
                comps = split(&tpath).map(|s| s.to_string()).collect();
                if queue.is_empty() {
                    return Ok((target, comps, None));
                }
                cur = target;
                continue;
            }
            links += 1;
            if links > 40 {
                return Err(ELOOP);
            }
            let target = child.readlink()?;
            let mut front: Vec<String> = split(&target).map(|s| s.to_string()).collect();
            while let Some(f) = front.pop() {
                queue.push_front(f);
            }
            if target.starts_with('/') {
                cur = root.clone();
                comps.clear();
            }
            if queue.is_empty() {
                // symlink to "/" or "."
                break;
            }
            continue;
        }
        while let Some(r) = mounted_on(&child) {
            child = r;
        }
        if last && !stop_before_last {
            comps.push(c);
            return Ok((child, comps, None));
        }
        comps.push(c);
        cur = child;
    }
    Ok((cur, comps, None))
}

/// Resolve a path to a node.
pub fn resolve(root: &Arc<dyn Node>, base: &Base, path: &str, follow: bool) -> KResult<Resolved> {
    let (n, comps, _) = walk(root, base, path, follow, false)?;
    if path.ends_with('/') && n.kind() != Kind::Dir {
        return Err(ENOTDIR);
    }
    Ok(Resolved {
        node: n,
        path: join(&comps),
    })
}

/// Resolve all but the last component. Returns (dir, dir_path, last_name).
/// `last_name` is "." when the path names a directory itself (e.g. "/" or "a/..").
pub fn resolve_parent(
    root: &Arc<dyn Node>,
    base: &Base,
    path: &str,
) -> KResult<(Arc<dyn Node>, String, String)> {
    let (dir, comps, last) = walk(root, base, path, true, true)?;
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
