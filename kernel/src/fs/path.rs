//! Path resolution with mount points and symlinks.
use super::*;
use crate::sync::SpinLock;
use alloc::collections::VecDeque;
use alloc::string::ToString;

// Mount flags (MOUNT_ATTR_*).
pub const ATTR_RDONLY: u64 = 1;
pub const ATTR_NOSUID: u64 = 2;
pub const ATTR_NODEV: u64 = 4;
pub const ATTR_NOEXEC: u64 = 8;
/// The access time field: relatime (0), noatime or strictatime.
pub const ATTR_ATIME: u64 = 0x70;
pub const ATTR_NOATIME: u64 = 0x10;
pub const ATTR_STRICTATIME: u64 = 0x20;
pub const ATTR_NODIRATIME: u64 = 0x80;
pub const ATTR_NOSYMFOLLOW: u64 = 0x20_0000;

/// Flags ever given to a mount: lookups and reads that only matter with a
/// rare one (nosymfollow, strictatime) need not look for it before.
static ATTRS_USED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn attr_used(a: u64) -> bool {
    ATTRS_USED.load(core::sync::atomic::Ordering::Relaxed) & a != 0
}

fn note_attrs(a: u64) {
    ATTRS_USED.fetch_or(a, core::sync::atomic::Ordering::Relaxed);
}

/// Each flag's name in /proc/mounts and statfs bit, in Linux's order.
const ATTR_NAMES: [(u64, &str, u64); 5] = [
    (ATTR_NOSUID, ",nosuid", 2),
    (ATTR_NODEV, ",nodev", 4),
    (ATTR_NOEXEC, ",noexec", 8),
    (ATTR_NOATIME, ",noatime", 0x400),
    (ATTR_NODIRATIME, ",nodiratime", 0x800),
];

fn shown_attrs(attrs: u64) -> impl Iterator<Item = (&'static str, u64)> {
    ATTR_NAMES
        .into_iter()
        .filter(move |x| attrs & x.0 != 0)
        .map(|x| (x.1, x.2))
        .chain((attrs & ATTR_ATIME == 0).then_some((",relatime", 0x1000)))
        .chain((attrs & ATTR_NOSYMFOLLOW != 0).then_some((",nosymfollow", 0x2000)))
}

/// The flags as /proc/mounts lists them (after "rw" or "ro").
pub fn attr_opts(attrs: u64) -> String {
    shown_attrs(attrs).map(|x| x.0).collect()
}

/// The flags as statfs's f_flags has them.
pub fn attr_statfs(attrs: u64) -> u64 {
    if attrs & ATTR_INTERNAL != 0 {
        return 0;
    }
    attrs & ATTR_RDONLY | shown_attrs(attrs).map(|x| x.1).sum::<u64>()
}

/// What /proc/mounts shows for a mount.
#[derive(Clone)]
pub struct MountInfo {
    pub source: String,
    pub target: String,
    pub fstype: String,
    pub ro: bool,
    /// Its other flags, as MOUNT_ATTR_ bits.
    pub attrs: u64,
    /// Which filesystem (superblock) is mounted: its st_dev; mounts of the
    /// same one share it.
    pub dev: u64,
    /// The directory of the filesystem mounted here ("/" unless a bind of
    /// a subdirectory): mountinfo's root field.
    pub root: String,
}

impl MountInfo {
    /// A bind mount of namespace path `abs` at `target`: the source,
    /// filesystem type and root of the mount `abs` is on, as Linux reports
    /// a bind (it shares that mount's superblock and starts with its flags).
    pub fn bind_of(abs: &str, target: String, dev: u64) -> MountInfo {
        let m = mount_entry_at(abs).info;
        let rel = beneath(abs, &m.target).unwrap_or_else(|| "/".into());
        MountInfo {
            root: abs_path(&m.root, &rel),
            source: m.source,
            fstype: m.fstype,
            target,
            ro: m.ro,
            attrs: m.attrs,
            dev,
        }
    }
}

/// A mount's flags now. Files and directories opened on the mount share
/// the record, so they know its flags wherever the mount is moved, after it
/// is unmounted, and whatever root or namespace their holder has by then.
pub struct MntFlags {
    /// MOUNT_ATTR_* bits, or ATTR_INTERNAL.
    bits: core::sync::atomic::AtomicU64,
    /// Those that can't be dropped (MNT_LOCK_*), from when a less privileged
    /// user namespace got the mount; the access time field stands for all
    /// the access time flags, which can't change at all. Copies keep them.
    locks: u64,
    /// MountInfo.dev; 0 if internal.
    dev: u64,
    /// The mount's root directory; None if internal.
    top: Option<Top>,
}

/// A mount's root directory.
#[derive(Clone, Copy)]
struct Top {
    key: (u64, u64),
    /// It is its filesystem's root, so nothing can be moved out of it.
    whole: bool,
}

impl Top {
    fn of(root: &Arc<dyn Node>) -> Top {
        let key = key(root);
        let whole = root.kind() != Kind::Dir
            || match root.lookup("..") {
                Ok(up) => self::key(&up) == key,
                // Some of the kernel's own have no entry for it.
                Err(e) => e == ENOENT,
            };
        Top { key, whole }
    }
}

/// A kernel-internal mount (memfds, pipes, sockets): no flags to show.
pub const ATTR_INTERNAL: u64 = 1 << 63;
const TIMES: u64 = ATTR_ATIME | ATTR_NODIRATIME;

impl MntFlags {
    fn new(bits: u64, locks: u64, dev: u64, top: Option<Top>) -> Arc<MntFlags> {
        MntFlags::counted(bits, locks, dev, top).0
    }
    /// The record, and whether it is its filesystem's first.
    fn counted(bits: u64, locks: u64, dev: u64, top: Option<Top>) -> (Arc<MntFlags>, bool) {
        note_attrs(bits);
        let mut first = false;
        if dev != 0 {
            let mut u = SB_USERS.lock();
            let n = u.entry(dev).or_insert(0);
            first = *n == 0;
            *n += 1;
        }
        let f = MntFlags {
            bits: bits.into(),
            locks,
            dev,
            top,
        };
        (Arc::new(f), first)
    }
    pub fn of(i: &MountInfo, root: &Arc<dyn Node>) -> Arc<MntFlags> {
        MntFlags::new(i.attrs | i.ro as u64, 0, i.dev, Some(Top::of(root)))
    }
    /// The kernel's own mount of filesystem `dev`, which keeps it alive.
    pub fn kernel(dev: u64) -> Arc<MntFlags> {
        MntFlags::hold(dev).0
    }
    /// The same, and whether nothing used it before.
    pub fn hold(dev: u64) -> (Arc<MntFlags>, bool) {
        MntFlags::counted(ATTR_INTERNAL, 0, dev, None)
    }
    /// `n`, on this mount, is its root.
    pub fn is_root(&self, n: &Arc<dyn Node>) -> bool {
        self.top.is_some_and(|t| t.key == key(n))
    }
    pub fn internal() -> Arc<MntFlags> {
        MntFlags::new(ATTR_INTERNAL, 0, 0, None)
    }
    /// For a mount that is gone: the safest.
    pub fn gone() -> Arc<MntFlags> {
        MntFlags::new(ATTR_NOSUID | ATTR_NODEV | ATTR_NOEXEC, 0, 0, None)
    }
    /// The mount's own flags, whatever its superblock's.
    fn own(&self) -> u64 {
        self.bits.load(core::sync::atomic::Ordering::Relaxed)
    }
    pub fn dev(&self) -> u64 {
        self.dev
    }
    /// st_dev of a file found on this mount to have `dev`: every proc mount
    /// is a filesystem of its own, over the same files.
    pub fn seen_dev(&self, dev: u64) -> u64 {
        if dev == super::procfs::PROC_DEV && self.dev != 0 {
            self.dev
        } else {
            dev
        }
    }
    /// The flags in effect: read-only too if the superblock is.
    pub fn get(&self) -> u64 {
        self.own() | sb_ro(self.dev) as u64
    }
    /// A copy for a bind of the directory `root`.
    pub fn copy(&self, root: &Arc<dyn Node>) -> Arc<MntFlags> {
        let a = self.own() & !ATTR_INTERNAL;
        MntFlags::new(a, self.locks, self.dev, Some(Top::of(root)))
    }
    /// The same mount's in another namespace.
    fn again(&self) -> Arc<MntFlags> {
        MntFlags::new(self.own() & !ATTR_INTERNAL, self.locks, self.dev, self.top)
    }
    /// The same, locked as it is now.
    fn copy_locked(&self) -> Arc<MntFlags> {
        let a = self.own();
        let l = a & (ATTR_RDONLY | ATTR_NOSUID | ATTR_NODEV | ATTR_NOEXEC) | ATTR_ATIME;
        MntFlags::new(a & !ATTR_INTERNAL, self.locks | l, self.dev, self.top)
    }
    /// EPERM for a change to a locked flag.
    pub fn set(&self, ro: bool, attrs: u64) -> KResult<()> {
        let (old, new) = (self.own(), attrs | ro as u64);
        if self.locks & !ATTR_ATIME & !new != 0
            || self.locks & ATTR_ATIME != 0 && (old ^ new) & TIMES != 0
        {
            return Err(EPERM);
        }
        note_attrs(attrs);
        self.bits.store(new, core::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
}

/// How many mount records (`MntFlags`, which open files hold too) each
/// filesystem has; it ends with the last, as Linux's superblock.
static SB_USERS: SpinLock<alloc::collections::BTreeMap<u64, usize>> =
    SpinLock::new(alloc::collections::BTreeMap::new());

impl Drop for MntFlags {
    fn drop(&mut self) {
        if self.dev == 0 {
            return;
        }
        let mut u = SB_USERS.lock();
        if let Some(n) = u.get_mut(&self.dev) {
            *n -= 1;
            if *n == 0 {
                u.remove(&self.dev);
                // Its read-only state goes with it.
                set_sb_ro(self.dev, false);
            }
        }
    }
}

impl MountInfo {
    /// With the flags of `m`.
    pub fn flagged(mut self, m: &MntFlags) -> MountInfo {
        self.ro = m.own() & ATTR_RDONLY != 0;
        self.attrs = m.own() & !(ATTR_RDONLY | ATTR_INTERNAL);
        self
    }
}

static NEXT_MNT_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// Linux MNT_UNIQUE_ID_OFFSET: the unique 64-bit mount ids (listmount,
/// statmount, STATX_MNT_ID_UNIQUE) lie above it, the old ones (mountinfo)
/// below.
pub const MNT_UNIQUE_ID_OFFSET: u64 = 1 << 31;

/// The unique id of the mount with (old) id `id`.
pub fn unique_mnt_id(id: u64) -> u64 {
    id + MNT_UNIQUE_ID_OFFSET
}

fn next_mnt_id() -> u64 {
    NEXT_MNT_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}

#[derive(Clone)]
struct Mount {
    id: u64,
    point: Arc<dyn Node>,
    root: Arc<dyn Node>,
    info: MountInfo,
    /// Inherited by a less privileged namespace (Linux MNT_LOCKED): it
    /// can't be unmounted there, so nothing it covers is revealed.
    locked: bool,
    /// Its flags (`info` has a copy).
    flags: Arc<MntFlags>,
    /// Those of the mount that `point` is on.
    parent: Arc<MntFlags>,
}

/// The mount namespace path `abs` is on in `ns`: its root node, mount
/// point and flags; None when the table is locked by the caller.
pub fn mount_at_nowait(ns: &MntNs, abs: &str) -> Option<(Arc<dyn Node>, String, Arc<MntFlags>)> {
    {
        let ms = ns.mounts.lock_unless_held()?;
        if let Some(m) = ms
            .iter()
            .filter(|m| beneath(abs, &m.info.target).is_some())
            .max_by_key(|m| m.info.target.len())
        {
            return Some((m.root.clone(), m.info.target.clone(), m.flags.clone()));
        }
    }
    let (node, flags) = ns.root_nowait()?;
    Some((node, String::from("/"), flags))
}

/// Snapshot of a mounted filesystem for statmount(2) and listmount(2).
#[derive(Clone)]
pub struct MountEntry {
    pub id: u64,
    pub parent_id: u64,
    pub ns_id: u64,
    pub root: Arc<dyn Node>,
    pub info: MountInfo,
}

/// A mount namespace: its own mount table (mounts are private; there is no
/// propagation between namespaces). The root filesystem itself is global.
pub struct MntNs {
    pub id: u64,
    pub root_id: core::sync::atomic::AtomicU64,
    /// The user namespace whose CAP_SYS_ADMIN governs mounting here.
    pub owner: Arc<crate::userns::UserNs>,
    mounts: SpinLock<Vec<Mount>>,
    /// The namespace's root after pivot_root (None: the global root).
    root: SpinLock<Option<(Arc<dyn Node>, MountInfo)>>,
    /// The root mount's flags, once asked for.
    root_flags: SpinLock<Option<Arc<MntFlags>>>,
    /// Until `enter`: the flags of the mounts copied, and their copies'.
    copied: SpinLock<Vec<(Arc<MntFlags>, Arc<MntFlags>)>>,
    /// To its mounts (touch_mnt_namespace).
    pub changes: Arc<Changes>,
}

fn copy_of(copied: &[(Arc<MntFlags>, Arc<MntFlags>)], f: &Arc<MntFlags>) -> Option<Arc<MntFlags>> {
    copied
        .iter()
        .find(|(o, _)| Arc::ptr_eq(o, f))
        .map(|(_, n)| n.clone())
}

/// Every live mount namespace (for "still mounted elsewhere" checks).
static ALL_MNT: SpinLock<Vec<alloc::sync::Weak<MntNs>>> = SpinLock::new(Vec::new());
static INIT_MNT: SpinLock<Option<Arc<MntNs>>> = SpinLock::new(None);

impl MntNs {
    fn with(
        id: u64,
        root_id: u64,
        owner: Arc<crate::userns::UserNs>,
        mounts: Vec<Mount>,
    ) -> Arc<MntNs> {
        let ns = Arc::new(MntNs {
            id,
            root_id: core::sync::atomic::AtomicU64::new(root_id),
            owner,
            mounts: SpinLock::new(mounts),
            root: SpinLock::new(None),
            root_flags: SpinLock::new(None),
            copied: SpinLock::new(Vec::new()),
            changes: Arc::new(Changes::new()),
        });
        let mut all = ALL_MNT.lock();
        all.retain(|w| w.strong_count() > 0);
        all.push(Arc::downgrade(&ns));
        drop(all);
        crate::ns::register(&ns, crate::ns::CLONE_NEWNS, id, ns.owner.id);
        ns
    }
    /// A new namespace owned by `owner`, starting with a copy of this one's
    /// mounts; copied into a different user namespace, they are locked.
    pub fn copy(&self, owner: Arc<crate::userns::UserNs>) -> Arc<MntNs> {
        // The root is copied first, so it has the lowest id (as Linux's
        // copy_tree): listmount lists by id.
        let root_id = next_mnt_id();
        let other = !Arc::ptr_eq(&owner, &self.owner);
        let flags = |f: &MntFlags| if other { f.copy_locked() } else { f.again() };
        let mut m = self.mounts.lock().clone();
        let old_root = self.root_flags();
        let root_flags = flags(&old_root);
        let mut copied = alloc::vec![(old_root, root_flags.clone())];
        for x in m.iter_mut() {
            x.id = next_mnt_id();
            x.locked |= other;
            let new = flags(&x.flags);
            copied.push((core::mem::replace(&mut x.flags, new.clone()), new));
        }
        for x in m.iter_mut() {
            if let Some(n) = copy_of(&copied, &x.parent) {
                x.parent = n;
            }
        }
        let ns = MntNs::with(crate::ns::new_id(), root_id, owner, m);
        *ns.root.lock() = self.root.lock().clone();
        *ns.root_flags.lock() = Some(root_flags);
        *ns.copied.lock() = copied;
        ns
    }
    /// The namespace's root directory.
    pub fn root_node(&self) -> Arc<dyn Node> {
        self.root.lock().as_ref().map_or_else(root, |r| r.0.clone())
    }
    /// The task with context `c` starts in this namespace, just copied: its
    /// root and working directory move to the copies of their mounts.
    pub fn enter(&self, c: &mut crate::task::FsCtx) {
        let copied = core::mem::take(&mut *self.copied.lock());
        if let Some(n) = copy_of(&copied, &c.root_mnt) {
            c.root_mnt = n;
        }
        if let Some(n) = copy_of(&copied, &c.cwd.mnt()) {
            c.cwd.mnt = Some(n);
        }
    }
    pub fn root_flags(&self) -> Arc<MntFlags> {
        let (i, n) = (self.root_info(), self.root_node());
        self.root_flags
            .lock()
            .get_or_insert_with(|| MntFlags::of(&i, &n))
            .clone()
    }
    /// The root directory and its mount's flags; None if locked by the
    /// caller.
    fn root_nowait(&self) -> Option<(Arc<dyn Node>, Arc<MntFlags>)> {
        drop(self.root.lock_unless_held()?);
        drop(self.root_flags.lock_unless_held()?);
        Some((self.root_node(), self.root_flags()))
    }
    /// The root's /proc/mounts entry.
    pub fn root_info(&self) -> MountInfo {
        self.root.lock().as_ref().map_or_else(
            || {
                root_info().unwrap_or(MountInfo {
                    root: "/".into(),
                    source: "rootfs".into(),
                    target: "/".into(),
                    fstype: "rootfs".into(),
                    ro: false,
                    // Mounted by the kernel, so not relatime by default.
                    attrs: ATTR_STRICTATIME,
                    dev: root().stat().dev,
                })
            },
            |r| r.1.clone(),
        )
    }
}

/// The initial mount namespace.
pub fn init_mnt() -> Arc<MntNs> {
    INIT_MNT
        .lock()
        .get_or_insert_with(|| {
            MntNs::with(
                crate::ns::INIT_MNT_ID,
                next_mnt_id(),
                crate::userns::init(),
                Vec::new(),
            )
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
    *init_mnt().root_flags.lock() = None;
}

/// The root filesystem's entry (None: initramfs rootfs).
pub fn root_info() -> Option<MountInfo> {
    ROOT_INFO.lock().clone()
}
static ROOT: SpinLock<Option<Arc<dyn Node>>> = SpinLock::new(None);

pub fn set_root(r: Arc<dyn Node>) {
    *ROOT.lock() = Some(r);
    *init_mnt().root_flags.lock() = None;
}

pub fn root() -> Arc<dyn Node> {
    ROOT.lock().clone().expect("no root fs")
}

/// Mount `fs_root` on top of directory `point`.
pub fn mount(point: Arc<dyn Node>, fs_root: Arc<dyn Node>, info: MountInfo) {
    let flags = MntFlags::of(&info, &fs_root);
    let parent = flags_abs(&info.target);
    mount_with(point, fs_root, info, flags, parent);
}

/// mount, sharing the flags record `flags`; `parent`: the flags of the
/// mount that `point` is on.
pub fn mount_with(
    point: Arc<dyn Node>,
    fs_root: Arc<dyn Node>,
    info: MountInfo,
    flags: Arc<MntFlags>,
    parent: Arc<MntFlags>,
) {
    let ns = table();
    ns.mounts.lock().push(Mount {
        id: next_mnt_id(),
        point,
        root: fs_root,
        info,
        locked: false,
        flags,
        parent,
    });
    ns.changes.note();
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

/// The same, the namespace's root mount too.
pub fn mount_or_root(root: &Arc<dyn Node>) -> Option<MountInfo> {
    let ns = table();
    mount_of(root).or_else(|| (key(&ns.root_node()) == key(root)).then(|| ns.root_info()))
}

/// The caller's namespace's mount with flags `f`: the one a path or file is
/// on, whatever its path is by now.
pub fn mount_with_flags(f: &Arc<MntFlags>) -> Option<MountInfo> {
    let ns = table();
    let m = ns.mounts.lock();
    if let Some(x) = m.iter().find(|x| Arc::ptr_eq(&x.flags, f)) {
        return Some(x.info.clone());
    }
    Arc::ptr_eq(&ns.root_flags(), f).then(|| ns.root_info())
}

/// The mount rooted at `root`: the one at namespace path `at` if there is
/// one (binds share their root node), else the topmost.
fn find_mount(m: &[Mount], root: &Arc<dyn Node>, at: &str) -> KResult<usize> {
    let k = key(root);
    m.iter()
        .rposition(|x| key(&x.root) == k && x.info.target == at)
        .or_else(|| m.iter().rposition(|x| key(&x.root) == k))
        .ok_or(EINVAL)
}

fn umount_index(m: &[Mount], root: &Arc<dyn Node>, at: &str) -> KResult<usize> {
    let i = find_mount(m, root, at)?;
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
pub fn umount_check(root: &Arc<dyn Node>, at: &str) -> KResult<()> {
    umount_index(&table().mounts.lock(), root, at).map(|_| ())
}

/// The mount of `root` at `at` is in use: a file, working directory,
/// executable or mapping is on it, or a process is chrooted into it
/// (umount without MNT_DETACH: EBUSY).
pub fn mount_busy(root: &Arc<dyn Node>, at: &str) -> bool {
    let ns = table();
    if super::live::held_on(ns.id, root, at) {
        return true;
    }
    crate::task::all_processes().iter().any(|p| {
        p.ns.lock().mnt.id == ns.id
            && p.threads
                .lock()
                .iter()
                .any(|t| beneath(&t.fs().lock().root_path, at).is_some())
    })
}

/// Detach the topmost mount whose root is `root`.
pub fn umount(root: &Arc<dyn Node>, at: &str) -> KResult<MountInfo> {
    let t = table();
    let mut m = t.mounts.lock();
    let i = umount_index(&m, root, at)?;
    let info = m.remove(i).info;
    drop(m);
    t.changes.note();
    Ok(info)
}

/// Whether the mount holding namespace path `abs` is read-only.
pub fn ro_at(abs: &str) -> bool {
    flags_abs(abs).get() & ATTR_RDONLY != 0
}

/// The flags of the mount holding namespace path `abs`: the topmost of
/// those with the longest target above it, else the namespace's root. A
/// path under a mount made by the new mount API names that mount (see
/// `detached_path`), unless another is mounted below.
pub fn flags_abs(abs: &str) -> Arc<MntFlags> {
    flags_in(&table(), abs)
}

fn flags_in(ns: &MntNs, abs: &str) -> Arc<MntFlags> {
    let (abs, at) = match detached_id(abs) {
        None => (abs.to_string(), None),
        Some((id, rest)) => match MNT_REFS.lock().get(&id) {
            None => return MntFlags::gone(),
            Some(e) => match &e.0 {
                MntRef::Detached => (abs.to_string(), Some((detached_path(id), e.2.clone()))),
                MntRef::Attached(t) => (abs_path(t, &rest), Some((t.clone(), e.2.clone()))),
            },
        },
    };
    let best = ns
        .mounts
        .lock()
        .iter()
        .filter(|x| beneath(&abs, &x.info.target).is_some())
        .max_by_key(|x| x.info.target.len())
        .map(|x| (x.info.target.len(), x.flags.clone()));
    match (best, at) {
        (Some((n, f)), Some((t, _))) if n > t.len() => f,
        (_, Some((_, f))) => f,
        (Some((_, f)), None) => f,
        (None, None) => ns.root_flags(),
    }
}

/// The mount with flags `f` is in the caller's namespace or still detached
/// (Linux check_mnt, may_copy_tree): it can be copied and changed.
pub fn is_ours(f: &Arc<MntFlags>) -> bool {
    let ns = table();
    if Arc::ptr_eq(&ns.root_flags(), f) || ns.mounts.lock().iter().any(|x| Arc::ptr_eq(&x.flags, f))
    {
        return true;
    }
    MNT_REFS
        .lock()
        .values()
        .any(|e| matches!(e.0, MntRef::Detached) && Arc::ptr_eq(&e.2, f))
}

/// The flags of the mount that path `rel`, as the caller's root sees it, is
/// on. A lookup's result or an open file knows its mount better
/// (`Resolved::mnt`, `File::mnt`).
pub fn flags_at(rel: &str) -> Arc<MntFlags> {
    if detached_id(rel).is_some() {
        flags_abs(rel)
    } else {
        flags_abs(&abs_path(&root_path(), rel))
    }
}

/// A mount made by fsmount or open_tree(OPEN_TREE_CLONE): paths under it
/// start with `detached_path(id)` (it has no place in the namespace), so
/// lookups through it still know which mount they are in.
#[derive(Clone)]
pub enum MntRef {
    Detached,
    /// Attached since (move_mount) at this namespace path.
    Attached(String),
}

/// Each detached mount reference, how many names (open files, working
/// directories) are under it (it goes when the last does: fsmount + close
/// in a loop must not grow the map) and the mount's flags.
static MNT_REFS: SpinLock<alloc::collections::BTreeMap<u64, (MntRef, usize, Arc<MntFlags>)>> =
    SpinLock::new(alloc::collections::BTreeMap::new());
static NEXT_MNT_REF: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// A new detached mount reference.
pub fn new_mnt_ref(flags: Arc<MntFlags>) -> u64 {
    let id = NEXT_MNT_REF.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    MNT_REFS.lock().insert(id, (MntRef::Detached, 0, flags));
    id
}

/// The mount `id` refers to is at namespace path `at` now.
pub fn mnt_ref_attached(id: u64, at: String) {
    if let Some(e) = MNT_REFS.lock().get_mut(&id) {
        e.0 = MntRef::Attached(at);
    }
}

pub fn mnt_ref(id: u64) -> Option<MntRef> {
    MNT_REFS.lock().get(&id).map(|e| e.0.clone())
}

/// A name at `path` (LivePath): it keeps its detached mount's reference
/// alive.
pub fn mnt_ref_hold(path: &str) {
    if let Some((id, _)) = detached_id(path)
        && let Some(e) = MNT_REFS.lock().get_mut(&id)
    {
        e.1 += 1;
    }
}

/// The name at `path` is gone; the last one under a detached mount drops
/// its reference.
pub fn mnt_ref_release(path: &str) {
    if let Some((id, _)) = detached_id(path) {
        let mut m = MNT_REFS.lock();
        if let Some(e) = m.get_mut(&id) {
            e.1 = e.1.saturating_sub(1);
            if e.1 == 0 {
                m.remove(&id);
            }
        }
    }
}

const DETACHED_PREFIX: &str = "/\u{1}mnt";

/// The path of a detached mount's root.
pub fn detached_path(id: u64) -> String {
    alloc::format!("{DETACHED_PREFIX}{id}")
}

/// (id, path below the mount's root) of a path under a detached mount.
pub fn detached_id(p: &str) -> Option<(u64, String)> {
    let r = p.strip_prefix(DETACHED_PREFIX)?;
    let end = r.find('/').unwrap_or(r.len());
    let id = r[..end].parse().ok()?;
    let rest = if end == r.len() { "/" } else { &r[end..] };
    Some((id, rest.into()))
}

/// The namespace path a (possibly detached-mount) path now stands for:
/// None while the mount is still detached.
pub fn attached_path(p: &str) -> Option<String> {
    match detached_id(p) {
        None => Some(p.into()),
        Some((id, rest)) => match mnt_ref(id)? {
            MntRef::Attached(t) => Some(abs_path(&t, &rest)),
            MntRef::Detached => None,
        },
    }
}

/// The namespace path `abs` as the caller's root sees it.
fn beneath_root(abs: &str) -> String {
    beneath(abs, &root_path()).unwrap_or_else(|| abs.into())
}

/// How a path is shown (/proc/<pid>/fd): under a detached mount, relative
/// to its root.
pub fn display_path(p: &str) -> String {
    match detached_id(p) {
        Some((_, rest)) => attached_path(p).unwrap_or(rest),
        None => p.into(),
    }
}

/// The user namespace owning each filesystem instance created in a user
/// namespace (tmpfs); others belong to the initial one.
/// Entries go once the filesystem's root node is gone.
type SbOwner = (
    u64,
    alloc::sync::Weak<dyn Node>,
    alloc::sync::Weak<crate::userns::UserNs>,
);
static SB_OWNER: SpinLock<Vec<SbOwner>> = SpinLock::new(Vec::new());

pub fn set_sb_owner(dev: u64, root: &Arc<dyn Node>, owner: &Arc<crate::userns::UserNs>) {
    let mut o = SB_OWNER.lock();
    o.retain(|(d, r, _)| *d != dev && r.strong_count() > 0);
    if !owner.is_init() {
        o.push((dev, Arc::downgrade(root), Arc::downgrade(owner)));
    }
}

/// The user namespace owning filesystem `dev`; None: the initial one.
/// It may have ended, with a file or directory still open.
fn sb_owner(dev: u64) -> Option<alloc::sync::Weak<crate::userns::UserNs>> {
    let o = SB_OWNER.lock();
    let mut o = o.iter();
    o.find(|(d, r, _)| *d == dev && r.strong_count() > 0)
        .map(|(_, _, w)| w.clone())
}

/// Whether the filesystem of `dir` can record these ids as an owner
/// (fsuidgid_has_mapping); none, once its namespace has ended.
pub fn owner_known(dir: &dyn Node, uid: u32, gid: u32) -> bool {
    if SB_OWNER.lock().is_empty() {
        return true;
    }
    let Some(ns) = sb_owner(dir.stat().dev) else {
        return true;
    };
    ns.upgrade()
        .is_some_and(|ns| ns.up(uid, false).is_some() && ns.up(gid, true).is_some())
}

/// Superblock-wide changes (remount, reconfigure) need CAP_SYS_ADMIN in
/// the user namespace owning the filesystem, not only the mount namespace.
pub fn sb_admin(dev: u64) -> KResult<()> {
    let owner = sb_owner(dev).and_then(|w| w.upgrade());
    let owner = owner.unwrap_or_else(crate::userns::init);
    if crate::task::cred::ns_capable(&owner, crate::ns::CAP_SYS_ADMIN) {
        Ok(())
    } else {
        Err(EPERM)
    }
}

/// Set the flags of the caller's namespace's mount with flags `f`; EINVAL
/// if it has none, EPERM for a change to a locked one.
pub fn set_mount_flags(f: &Arc<MntFlags>, ro: bool, attrs: u64) -> KResult<()> {
    let ns = table();
    // Held to the end: a pivot_root changes the root under it.
    let mut m = ns.mounts.lock();
    if let Some(x) = m.iter_mut().find(|x| Arc::ptr_eq(&x.flags, f)) {
        f.set(ro, attrs)?;
        x.info.ro = ro;
        x.info.attrs = attrs;
        drop(m);
        ns.changes.note();
        return Ok(());
    }
    if !Arc::ptr_eq(&ns.root_flags(), f) {
        return Err(EINVAL);
    }
    let (node, mut info) = (ns.root_node(), ns.root_info());
    f.set(ro, attrs)?;
    info.ro = ro;
    info.attrs = attrs;
    *ns.root.lock() = Some((node, info));
    drop(m);
    ns.changes.note();
    Ok(())
}

/// Regular files open for writing (Linux's mount writer count): by File
/// address, the path it was opened at and its st_dev. A mount or
/// superblock with writers can't be made read-only.
static WRITERS: SpinLock<alloc::collections::BTreeMap<usize, (String, u64)>> =
    SpinLock::new(alloc::collections::BTreeMap::new());

pub fn writer_opened(key: usize, path: &str, dev: u64) {
    if (path.starts_with('/') && !path.starts_with("/memfd:")) || detached_id(path).is_some() {
        WRITERS.lock().insert(key, (path.into(), dev));
    }
}

pub fn writer_closed(key: usize) {
    WRITERS.lock().remove(&key);
}

fn writers() -> Vec<(String, u64)> {
    WRITERS.lock().values().cloned().collect()
}

/// The namespace path of a file opened at `p`; Err(id) for a file under
/// a mount made by the new mount API that is still detached.
fn writer_abs(p: &str) -> Result<String, u64> {
    match detached_id(p) {
        Some((id, rest)) => match mnt_ref(id) {
            Some(MntRef::Attached(t)) => Ok(abs_path(&t, &rest)),
            _ => Err(id),
        },
        None => Ok(abs_path(&root_path(), p)),
    }
}

/// A file on the mount at namespace path `target` is open for writing.
pub fn mount_has_writers(target: &str) -> bool {
    let id = mount_entry_at(target).id;
    writers()
        .iter()
        .any(|(p, _)| writer_abs(p).is_ok_and(|a| mount_entry_at(&a).id == id))
}

/// A file on the detached mount `id` is open for writing.
pub fn detached_has_writers(id: u64) -> bool {
    writers().iter().any(|(p, _)| writer_abs(p) == Err(id))
}

/// A file on the filesystem `dev` is open for writing.
pub fn sb_has_writers(dev: u64) -> bool {
    writers().iter().any(|&(_, d)| d == dev)
}

/// Devices whose superblock is read-only (remount ro, fspick): every
/// mount of them is, whatever its own flag.
static SB_RO: crate::sync::SpinLock<Vec<u64>> = crate::sync::SpinLock::new(Vec::new());

pub fn sb_ro(dev: u64) -> bool {
    SB_RO.lock().contains(&dev)
}

pub fn set_sb_ro(dev: u64, ro: bool) {
    let mut s = SB_RO.lock();
    s.retain(|&d| d != dev);
    if ro {
        s.push(dev);
    }
}

/// Every live mount namespace.
pub fn mnt_namespaces() -> Vec<Arc<MntNs>> {
    ALL_MNT.lock().iter().filter_map(|w| w.upgrade()).collect()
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

/// All mounts in the caller's mount namespace (root mount first) with unique IDs.
pub fn mount_entries() -> Vec<MountEntry> {
    mount_entries_in(&table())
}

/// The mounts of `ns` (root mount first) with IDs and parent IDs.
pub fn mount_entries_in(ns: &MntNs) -> Vec<MountEntry> {
    let root_id = ns.root_id.load(core::sync::atomic::Ordering::Relaxed);
    let mut out = Vec::new();
    out.push(MountEntry {
        id: root_id,
        parent_id: root_id,
        ns_id: crate::ns::ns_id(ns.id),
        root: ns.root_node(),
        info: ns.root_info(),
    });
    let ms = ns.mounts.lock();
    for m in ms.iter() {
        let mut parent_id = root_id;
        let mut best_len = 0usize;
        for cand in &out {
            let ct = &cand.info.target;
            if ct == "/" {
                if best_len == 0 {
                    parent_id = cand.id;
                    best_len = 1;
                }
            } else if m.info.target.starts_with(ct.as_str())
                && m.info.target.as_bytes().get(ct.len()) == Some(&b'/')
                && ct.len() > best_len
            {
                parent_id = cand.id;
                best_len = ct.len();
            }
        }
        out.push(MountEntry {
            id: m.id,
            parent_id,
            ns_id: crate::ns::ns_id(ns.id),
            root: m.root.clone(),
            info: m.info.clone(),
        });
    }
    out
}

/// The mount containing namespace path `abs` (the one with the longest
/// target above it).
pub fn mount_entry_at(abs: &str) -> MountEntry {
    let mut all = mount_entries();
    let best = all
        .iter()
        .enumerate()
        .filter(|(_, m)| beneath(abs, &m.info.target).is_some())
        .max_by_key(|(_, m)| m.info.target.len())
        .map_or(0, |(i, _)| i);
    all.swap_remove(best)
}

/// The mount a file is on, as statx and fdinfo report it.
pub struct FileMount {
    pub id: u64,
    pub fstype: String,
    /// The file is that mount's root (STATX_ATTR_MOUNT_ROOT).
    pub root: bool,
}

/// Kernel-internal mounts (pipefs, sockfs, anon_inodefs...): one ID per
/// st_dev, never in any mount table.
static INTERNAL: SpinLock<Vec<(u64, u64)>> = SpinLock::new(Vec::new());

/// The mount of the file `node` reached at (namespace or detached) `path`;
/// files without a path are on an internal mount of their st_dev.
pub fn file_mount(path: &str, node: &Arc<dyn Node>) -> FileMount {
    if let Some((id, rest)) = detached_id(path) {
        let fstype = mount_entries_in(&table())
            .into_iter()
            .find(|e| e.id == id)
            .map(|e| e.info.fstype)
            .unwrap_or_default();
        let root = rest.is_empty() || rest == "/";
        return FileMount { id, fstype, root };
    }
    if !path.starts_with('/') || path.starts_with("/memfd:") {
        let dev = node.stat().dev;
        let mut t = INTERNAL.lock();
        let id = match t.iter().find(|(d, _)| *d == dev) {
            Some(&(_, id)) => id,
            None => {
                let id = next_mnt_id();
                t.push((dev, id));
                id
            }
        };
        return FileMount {
            id,
            fstype: String::new(),
            root: false,
        };
    }
    let e = mount_entry_at(path);
    let root = key(&e.root) == key(node);
    FileMount {
        id: e.id,
        fstype: e.info.fstype,
        root,
    }
}

fn key(n: &Arc<dyn Node>) -> (u64, u64) {
    let s = n.stat();
    (s.dev, s.ino)
}

/// The topmost mount on directory `n` of filesystem `dev` (`MntFlags::dev`:
/// the nodes of all proc mounts look the same).
fn mounted_on(n: &Arc<dyn Node>, dev: u64) -> Option<(Arc<dyn Node>, Arc<MntFlags>)> {
    let k = key(n);
    // 0: not known.
    let on = |p: u64| p == dev || p == 0 || dev == 0;
    table()
        .mounts
        .lock()
        .iter()
        .rev()
        .find(|m| on(m.parent.dev) && key(&m.point) == k)
        .map(|m| (m.root.clone(), m.flags.clone()))
}

/// EBUSY if entry `n`, with the caller's path `path`, has something mounted
/// on it in the caller's namespace.
pub fn deny_mounted(n: &Arc<dyn Node>, path: &str) -> KResult<()> {
    let (k, dir) = (key(n), n.kind() == Kind::Dir);
    let abs = abs_path(&root_path(), path);
    // A file has other names, which nothing is mounted on.
    let on = |m: &Mount| (dir || m.info.target == abs) && key(&m.point) == k;
    if table().mounts.lock().iter().any(on) {
        return Err(EBUSY);
    }
    Ok(())
}

/// What is above a directory on the way up.
enum Above {
    /// It is not its mount's root: its parent directory.
    Parent,
    /// The directory it is mounted on, and that one's mount.
    Point(Arc<dyn Node>, Arc<MntFlags>),
    /// Nothing: its mount is no longer, or not yet, in a namespace.
    Nothing,
}

/// What is above `n`, reached through the mount with flags `mnt` (binds
/// share their nodes, so `n` alone doesn't tell).
fn above(n: &Arc<dyn Node>, mnt: &Arc<MntFlags>) -> Above {
    let Some(top) = mnt.top else {
        return mount_point_of(n).map_or(Above::Parent, |(p, f)| Above::Point(p, f));
    };
    if top.key != key(n) {
        return Above::Parent;
    }
    let find = |ns: &MntNs| {
        let ms = ns.mounts.lock();
        let m = ms.iter().find(|m| Arc::ptr_eq(&m.flags, mnt))?;
        Some(Above::Point(m.point.clone(), m.parent.clone()))
    };
    if let Some(a) = find(&table()) {
        return a;
    }
    // A directory of another namespace, held open.
    let all: Vec<Arc<MntNs>> = ALL_MNT.lock().iter().filter_map(|w| w.upgrade()).collect();
    all.iter().find_map(|ns| find(ns)).unwrap_or(Above::Nothing)
}

/// The parent directory of `n`, on the mount with flags `mnt`: ENOENT if it
/// is not below the mount's root, as `n` was moved out from under it (Linux
/// path_connected).
fn parent_within(n: &Arc<dyn Node>, mnt: &MntFlags) -> KResult<Arc<dyn Node>> {
    let p = n.lookup("..")?;
    let Some(top) = mnt.top.filter(|t| !t.whole) else {
        return Ok(p);
    };
    let mut at = p.clone();
    while key(&at) != top.key {
        let up = at.lookup("..")?;
        if key(&up) == key(&at) {
            return Err(ENOENT);
        }
        at = up;
    }
    Ok(p)
}

/// Where a mount rooted at `root` is attached: the directory and its
/// mount's flags. Mounts of a filesystem on its own root (proc over /proc:
/// one instance, the same nodes) are skipped, giving the underlying mount's
/// point.
fn mount_point_of(root: &Arc<dyn Node>) -> Option<(Arc<dyn Node>, Arc<MntFlags>)> {
    let k = key(root);
    let ns = table();
    let ms = ns.mounts.lock();
    ms.iter()
        .rev()
        .find(|m| key(&m.root) == k && key(&m.point) != k)
        .map(|m| (m.point.clone(), m.parent.clone()))
}

/// Root directory of the mount containing directory `n`: climb ".." until
/// a mounted filesystem's root or the global root.
fn mount_root(n: &Arc<dyn Node>) -> (u64, u64) {
    let top = key(&table().root_node());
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
    /// Its path, following renames.
    live: Arc<super::live::LivePath>,
    /// Its mount's flags, when known otherwise than by the path.
    mnt: Option<Arc<MntFlags>>,
}

impl Base {
    /// An open directory.
    pub fn of_file(f: &crate::fd::File) -> Base {
        match &f.live {
            Some(l) => Base {
                node: f.node.clone(),
                live: l.clone(),
                mnt: Some(f.mnt()),
            },
            None => Base::new(f.node.clone(), f.cur_path()),
        }
    }

    /// `path` on the mount of `mnt`.
    pub fn on(node: Arc<dyn Node>, path: String, mnt: Arc<MntFlags>) -> Base {
        Base {
            node,
            live: super::live::LivePath::new_on(path, mnt),
            mnt: None,
        }
    }

    /// The flags of its mount.
    pub fn mnt(&self) -> Arc<MntFlags> {
        self.mnt.clone().unwrap_or_else(|| self.live.mnt())
    }

    pub fn new(node: Arc<dyn Node>, path: String) -> Base {
        Base {
            node,
            live: super::live::LivePath::new(path),
            mnt: None,
        }
    }

    /// With the mount namespace, root and mount's flags given (callers
    /// holding the task's fs context).
    pub fn new_in(
        node: Arc<dyn Node>,
        path: String,
        ns: u64,
        root: &str,
        mnt: Arc<MntFlags>,
    ) -> Base {
        Base {
            node,
            live: super::live::LivePath::new_in(ns, root.into(), path),
            mnt: Some(mnt),
        }
    }

    pub fn path(&self) -> String {
        self.live.get()
    }

    /// The directory was removed (getcwd: ENOENT).
    pub fn deleted(&self) -> bool {
        self.live.deleted()
    }
}

pub struct Resolved {
    pub node: Arc<dyn Node>,
    pub path: String,
    /// Directory holding the final entry, when it has one (for inotify).
    pub parent: Option<Arc<dyn Node>>,
    /// The flags of the mount it is on.
    pub mnt: Arc<MntFlags>,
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

/// Counts mounts followed from one directory: ELOOP past the number there
/// are. Binds can form a loop here, as a mount covers its directory in every
/// mount that shows it.
#[derive(Default)]
struct Hops(usize);

impl Hops {
    fn next(&mut self) -> KResult<()> {
        self.0 += 1;
        if self.0 <= table().mounts.lock().len() {
            return Ok(());
        }
        // A directory held open can lead through another namespace's.
        let all: Vec<Arc<MntNs>> = ALL_MNT.lock().iter().filter_map(|w| w.upgrade()).collect();
        let n: usize = all.iter().map(|ns| ns.mounts.lock().len()).sum();
        if self.0 > n { Err(ELOOP) } else { Ok(()) }
    }
}

/// The flags of the mount `root` is on: the caller's root, or the kernel's.
fn root_flags_of(root: &Arc<dyn Node>) -> Arc<MntFlags> {
    if crate::task::has_current() {
        let fs = crate::task::current().fs();
        let c = fs.lock();
        if Arc::ptr_eq(&c.root, root) {
            return c.root_mnt.clone();
        }
    }
    flags_abs(&root_path())
}

/// Walk `path` from `base` (or `root` if absolute).
/// Returns the parent directory, canonical components of the parent,
/// and the final component (None if the path names the start dir or root);
/// when resolving fully, the node, its components and the directory holding
/// its final entry (None for ".", "..", "/" and magic links). Last, the
/// flags of the mount the returned node is on.
type Walked = (
    Arc<dyn Node>,
    Vec<String>,
    Option<String>,
    Option<Arc<dyn Node>>,
    Arc<MntFlags>,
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
            split(&base.path()).map(|s| s.to_string()).collect(),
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
            split(&base.path()).map(|s| s.to_string()).collect(),
        )
    };
    let root_mnt = || {
        if anchored {
            base.mnt()
        } else {
            root_flags_of(root)
        }
    };
    let mut mnt = if path.starts_with('/') {
        root_mnt()
    } else {
        base.mnt()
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
            return Ok((cur, comps, Some(c), None, mnt));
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
            if no_xdev && matches!(above(&cur, &mnt), Above::Point(..)) {
                return Err(EXDEV); // ".." out of a mount's root
            }
            // Up through the mounts rooted here, but never above the root,
            // which a mount may cover (Linux choose_mountpoint).
            let (mut n, mut up) = (cur.clone(), mnt.clone());
            let mut hops = Hops::default();
            let at_root = loop {
                match above(&n, &up) {
                    Above::Parent => break false,
                    Above::Nothing => break true,
                    Above::Point(p, parent) => (n, up) = (p, parent),
                }
                if key(&n) == key(root) {
                    break true;
                }
                hops.next()?;
            };
            if at_root {
                if beneath {
                    return Err(EXDEV);
                }
                continue;
            }
            cur = parent_within(&n, &up)?;
            mnt = up;
            // Out of a mount that was detached: by the path it is at now.
            if comps.len() == 1
                && let Some(at) = Some(alloc::format!("/{}", comps[0]))
                    .filter(|p| detached_id(p).is_some())
                    .and_then(|p| attached_path(&p))
            {
                let at = beneath_root(&at);
                comps = split(&at).map(|s| s.to_string()).collect();
            }
            comps.pop();
            // Into what covers it, as for any other name.
            let mut hops = Hops::default();
            while let Some((m, f)) =
                mounted_on(&cur, mnt.dev).filter(|(_, f)| !Arc::ptr_eq(f, &mnt))
            {
                if no_xdev {
                    return Err(EXDEV);
                }
                hops.next()?;
                (cur, mnt) = (m, f);
            }
            continue;
        }
        let mut child = cur.lookup(&c)?;
        if child.kind() == Kind::Symlink && (!last || follow_last || trailing_slash) {
            if has(RESOLVE_NO_SYMLINKS) {
                return Err(ELOOP);
            }
            if let Some(e) = child.follow_error() {
                return Err(e);
            }
            if mnt.get() & ATTR_NOSYMFOLLOW != 0 {
                return Err(ELOOP);
            }
            if let Some((target, tpath, tmnt)) = child.magic_link() {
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
                mnt = tmnt;
                if queue.is_empty() {
                    return Ok((target, comps, None, None, mnt));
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
            super::touch_atime(&*child, || mnt.get());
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
                mnt = root_mnt();
                comps = root_comps.clone();
            }
            if queue.is_empty() {
                // symlink to "/" or "."
                break;
            }
            continue;
        }
        let mut hops = Hops::default();
        while let Some((m, f)) = mounted_on(&child, mnt.dev) {
            if no_xdev {
                return Err(EXDEV); // into a mount
            }
            let own = f.dev == mnt.dev && key(&m) == key(&child);
            mnt = f;
            if own {
                break; // stacked on itself
            }
            hops.next()?;
            child = m;
        }
        if last && !stop_before_last {
            comps.push(c);
            return Ok((child, comps, None, Some(cur), mnt));
        }
        comps.push(c);
        cur = child;
    }
    Ok((cur, comps, None, None, mnt))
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
    let (n, comps, _, parent, mnt) = walk(root, base, path, follow, false, r)?;
    if path.ends_with('/') && n.kind() != Kind::Dir {
        return Err(ENOTDIR);
    }
    Ok(Resolved {
        node: n,
        path: join(&comps),
        parent,
        mnt,
    })
}

/// Resolve all but the last component. Returns (dir, dir_path, last_name).
/// `last_name` is "." when the path names a directory itself (e.g. "/" or "a/..").
pub fn resolve_parent(
    root: &Arc<dyn Node>,
    base: &Base,
    path: &str,
) -> KResult<(Arc<dyn Node>, String, String)> {
    let (dir, dpath, last, _) = resolve_parent_with(root, base, path, None)?;
    Ok((dir, dpath, last))
}

/// resolve_parent, with the flags of the directory's mount.
pub fn resolve_parent_with(
    root: &Arc<dyn Node>,
    base: &Base,
    path: &str,
    r: Option<Restrict>,
) -> KResult<(Arc<dyn Node>, String, String, Arc<MntFlags>)> {
    let (dir, comps, last, _, mnt) = walk(root, base, path, true, true, r)?;
    if dir.kind() != Kind::Dir {
        return Err(ENOTDIR);
    }
    let last = last.unwrap_or_else(|| ".".to_string());
    Ok((dir, join(&comps), last, mnt))
}

pub fn path_join(dir: &str, name: &str) -> String {
    if dir == "/" {
        alloc::format!("/{}", name)
    } else {
        alloc::format!("{}/{}", dir, name)
    }
}

/// `rel` (relative to a root at `root_path`) in namespace path space.
pub fn abs_path(root_path: &str, rel: &str) -> String {
    if root_path == "/" {
        rel.to_string()
    } else if rel == "/" {
        root_path.to_string()
    } else {
        alloc::format!("{root_path}{rel}")
    }
}

/// `p` relative to `base` ("/" when equal), or None when not beneath it.
pub fn beneath(p: &str, base: &str) -> Option<String> {
    if base == "/" {
        return Some(p.to_string());
    }
    if p == base {
        return Some("/".to_string());
    }
    p.strip_prefix(base)
        .filter(|r| r.starts_with('/'))
        .map(|r| r.to_string())
}

/// The caller's root in namespace path space.
pub fn root_path() -> String {
    if !crate::task::has_current() {
        return "/".into(); // the kernel itself, at boot
    }
    crate::task::current().fs().lock().root_path.clone()
}

/// The topmost mount stacked on `n`, which is on `mnt` (umount's
/// LOOKUP_MOUNTPOINT).
pub fn topmost(n: Arc<dyn Node>, mnt: &MntFlags) -> Arc<dyn Node> {
    let (mut n, mut dev) = (n, mnt.dev);
    for _ in 0..64 {
        match mounted_on(&n, dev) {
            Some((r, f)) if f.dev != dev || key(&r) != key(&n) => (n, dev) = (r, f.dev),
            _ => break,
        }
    }
    n
}

/// Every filesystem context of processes in mount namespace `ns`.
fn contexts(ns: &Arc<MntNs>) -> Vec<Arc<SpinLock<crate::task::FsCtx>>> {
    let mut v: Vec<Arc<SpinLock<crate::task::FsCtx>>> = Vec::new();
    for p in crate::task::all_processes() {
        if !Arc::ptr_eq(&p.ns.lock().mnt, ns) {
            continue;
        }
        for t in p.threads.lock().iter() {
            let f = t.fs();
            if !v.iter().any(|x| Arc::ptr_eq(x, &f)) {
                v.push(f);
            }
        }
    }
    v
}

/// Re-express every root and cwd path in `ns` through `map` (absolute
/// paths); `fix` may also replace the nodes (pivot_root).
/// Mount targets moved (`map`: old namespace path to new): update every
/// fs context in `ns`. `fix` then swaps root/cwd nodes (pivot_root) and
/// says whether it replaced the cwd; otherwise the cwd's path is recomputed
/// against the root the context ends up with.
fn rebase(
    ns: &Arc<MntNs>,
    map: &dyn Fn(&str) -> Option<String>,
    fix: &dyn Fn(&mut crate::task::FsCtx) -> bool,
) {
    for f in contexts(ns) {
        let mut c = f.lock();
        let cwd_abs = abs_path(&c.root_path, &c.cwd.path());
        let cwd = map(&cwd_abs).unwrap_or(cwd_abs);
        c.root_path = map(&c.root_path).unwrap_or_else(|| c.root_path.clone());
        if !fix(&mut c) {
            let p = beneath(&cwd, &c.root_path).unwrap_or_else(|| "/".into());
            let mnt = c.cwd.mnt();
            c.cwd = Base::new_in(c.cwd.node.clone(), p, ns.id, &c.root_path, mnt);
        }
    }
}

/// mount(MS_MOVE): move the mount rooted at `src` (at absolute `from`)
/// onto `point` (absolute `to`), with everything mounted below it.
pub fn move_mount(src: &Arc<dyn Node>, point: &Resolved, from: &str, to: &str) -> KResult<()> {
    let ns = table();
    {
        let mut m = ns.mounts.lock();
        // The mount at `from` (clones share their root node).
        let i = find_mount(&m, src, from)?;
        if m[i].locked {
            return Err(EINVAL);
        }
        if beneath(to, from).is_some() {
            return Err(ELOOP); // into itself
        }
        let t = m[i].info.target.clone();
        // The moved subtree goes last, keeping submounts after their parents.
        let mut moved = alloc::vec![m.remove(i)];
        let mut j = i;
        while j < m.len() {
            if beneath(&m[j].info.target, &t).is_some() {
                moved.push(m.remove(j));
            } else {
                j += 1;
            }
        }
        for (n, mut x) in moved.into_iter().enumerate() {
            let rest = beneath(&x.info.target, &t).unwrap();
            x.info.target = abs_path(to, &rest);
            if n == 0 {
                x.point = point.node.clone();
                x.parent = point.mnt.clone();
            }
            m.push(x);
        }
    }
    let (from, to) = (from.to_string(), to.to_string());
    rebase(
        &ns,
        &|p| beneath(p, &from).map(|r| abs_path(&to, &r)),
        &|_| false,
    );
    ns.changes.note();
    Ok(())
}

/// pivot_root(2): `new_root` (a mount root at absolute `new_abs`) becomes
/// the root of the caller's namespace and the old root (the caller's root,
/// at `old_abs`) is mounted on `put_old` (absolute `put_abs`). Processes
/// whose root or cwd was the old root move to the new one.
pub fn pivot_root(
    old_root: &Arc<dyn Node>,
    old_abs: &str,
    new_root: &Arc<dyn Node>,
    new_abs: &str,
    put_old: Resolved,
    put_abs: &str,
) -> KResult<()> {
    let ns = table();
    let ok = key(old_root);
    let nk = key(new_root);
    // Neither may be on the current root's mount.
    if ok == nk || mount_root(new_root) == ok || mount_root(&put_old.node) == ok {
        return Err(EBUSY);
    }
    let put_rel = beneath(put_abs, new_abs).ok_or(EINVAL)?;
    let new_flags;
    {
        let mut m = ns.mounts.lock();
        let ni = m
            .iter()
            .rposition(|x| key(&x.root) == nk && x.info.target == new_abs)
            .ok_or(EINVAL)?;
        if m[ni].locked {
            return Err(EINVAL);
        }
        // The old root must be a mount: the namespace root (the initramfs
        // too, as Linux since rootfs sits on nullfs) or one chrooted into.
        let (old_info, old_flags) = if old_abs == "/" && key(&ns.root_node()) == ok {
            (ns.root_info(), ns.root_flags())
        } else {
            let oi = m
                .iter()
                .rposition(|x| key(&x.root) == ok && x.info.target == old_abs)
                .ok_or(EINVAL)?;
            (m[oi].info.clone(), m[oi].flags.clone())
        };
        new_flags = m[ni].flags.clone();
        let mut new_info = m[ni].info.clone();
        new_info.target = "/".into();
        let mut out = Vec::new();
        out.push(Mount {
            id: next_mnt_id(),
            point: put_old.node,
            root: old_root.clone(),
            info: MountInfo {
                target: put_rel.clone(),
                ..old_info
            },
            locked: false,
            flags: old_flags,
            parent: put_old.mnt,
        });
        for (i, mut x) in m.drain(..).enumerate() {
            if i == ni || (key(&x.root) == ok && x.info.target == old_abs) {
                continue;
            }
            if let Some(r) = beneath(&x.info.target, new_abs) {
                x.info.target = r;
            } else if let Some(r) = beneath(&x.info.target, old_abs) {
                x.info.target = abs_path(&put_rel, &r);
            } else {
                continue; // unreachable from the new root
            }
            out.push(x);
        }
        // Submounts of the new root before those of the old one at put_old.
        let (under_old, rest): (Vec<Mount>, Vec<Mount>) = out
            .into_iter()
            .partition(|x| beneath(&x.info.target, &put_rel).is_some());
        *m = rest;
        let (first, others): (Vec<Mount>, Vec<Mount>) =
            under_old.into_iter().partition(|x| key(&x.root) == ok);
        m.extend(first);
        m.extend(others);
        *ns.root.lock() = Some((new_root.clone(), new_info));
        *ns.root_flags.lock() = Some(new_flags.clone());
    }
    let (o, n, pr) = (old_abs.to_string(), new_abs.to_string(), put_rel.clone());
    let nr = new_root.clone();
    let nsid = ns.id;
    rebase(
        &ns,
        &|p| beneath(p, &n).or_else(|| beneath(p, &o).map(|r| abs_path(&pr, &r))),
        &|c| {
            if key(&c.root) == ok {
                c.root = nr.clone();
                c.root_path = "/".into();
                c.root_mnt = new_flags.clone();
            }
            if key(&c.cwd.node) == ok {
                c.cwd = Base::new_in(nr.clone(), "/".into(), nsid, "/", new_flags.clone());
                return true;
            }
            false
        },
    );
    ns.changes.note();
    Ok(())
}

/// A locked mount is below namespace path `abs`: a copy without it would
/// reveal what it covers.
pub fn has_locked_below(abs: &str) -> bool {
    let ns = table();
    let m = ns.mounts.lock();
    m.iter()
        .any(|x| x.locked && x.info.target != abs && beneath(&x.info.target, abs).is_some())
}

/// umount2(MNT_DETACH): the mount rooted at `root` and everything below it.
pub fn umount_tree(root: &Arc<dyn Node>, at: &str) -> KResult<MountInfo> {
    let t = table();
    let mut m = t.mounts.lock();
    let i = find_mount(&m, root, at)?;
    if m[i].locked {
        return Err(EINVAL);
    }
    let target = m[i].info.target.clone();
    let info = m.remove(i).info;
    let mut j = i;
    while j < m.len() {
        if beneath(&m[j].info.target, &target).is_some() && !m[j].locked {
            m.remove(j);
        } else {
            j += 1;
        }
    }
    drop(m);
    t.changes.note();
    Ok(info)
}
