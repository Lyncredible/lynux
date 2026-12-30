//! In-memory filesystem. File data lives in page frames so it can be mmapped.
use super::*;
use crate::mm::frame::{self, PAGE_SIZE};
use crate::mm::vm::cut_file;
use crate::phys_to_virt;
use crate::sync::SpinLock;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::ToString;
use alloc::sync::Weak;
use core::sync::atomic::{AtomicU64, Ordering};

static NEXT_INO: AtomicU64 = AtomicU64::new(2);
/// Those below are fixed (procfs, pipefs, devpts, cgroup2...).
static NEXT_DEV: AtomicU64 = AtomicU64::new(0x20);

/// The st_dev of a new filesystem without a device: major number 0.
pub fn new_dev() -> u64 {
    let minor = NEXT_DEV.fetch_add(1, Ordering::Relaxed);
    minor & 0xff | (minor & !0xff) << 12
}

#[derive(Clone)]
struct Meta {
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    rdev: u64,
    atime: Timespec,
    mtime: Timespec,
    ctime: Timespec,
    btime: Timespec,
}

enum Data {
    File {
        /// The frames of the pages it has, by index.
        pages: BTreeMap<u64, u64>,
        /// Those fallocate gave it and nobody used yet: holes to lseek.
        raw: BTreeSet<u64>,
        size: u64,
    },
    Dir {
        entries: BTreeMap<String, Arc<TmpNode>>,
        parent: Weak<TmpNode>,
        /// When each entry was linked here (`link_seq`): listed newest
        /// first, as Linux's d_children.
        order: BTreeMap<String, u64>,
    },
    Symlink(String),
    Special,
}

pub struct TmpNode {
    ino: u64,
    /// i_generation (random, as shmem's), part of the file handle.
    generation: u32,
    dev: u64,
    // The sysfs tree can temporarily be unsealed during partition updates.
    sysfs: bool,
    meta: SpinLock<Meta>,
    data: SpinLock<Data>,
    /// Held while the size changes or pages go, until no mapping has them.
    sizing: SpinLock<()>,
    me: Weak<TmpNode>,
    /// Pipe backing a FIFO node, created on first open.
    pub fifo: SpinLock<Option<Arc<dyn Node>>>,
    xattrs: SpinLock<BTreeMap<String, Vec<u8>>>,
    /// Inode flags (FS_*_FL).
    iflags: core::sync::atomic::AtomicU32,
    /// An O_TMPFILE file that linkat may still give a name (I_LINKABLE).
    linkable: core::sync::atomic::AtomicBool,
    /// File seals (F_SEAL_*): F_SEAL_SEAL unless a memfd allows sealing.
    seals: core::sync::atomic::AtomicU32,
    /// Pages may be in page tables (get_page gave some).
    mapped: core::sync::atomic::AtomicBool,
    /// A writable attribute of a sealed instance (sysfs): called with what
    /// is written, which then replaces the contents.
    pub store: SpinLock<Option<Store>>,
    /// A live attribute (sysfs): read returns what this makes, not the
    /// stored contents.
    pub show: SpinLock<Option<Show>>,
}

pub type Store = Arc<dyn Fn(&[u8]) -> KResult<()> + Send + Sync>;
pub type Show = Arc<dyn Fn() -> String + Send + Sync>;

/// Every live node by (dev, ino), for file handles (shmem's ilookup5).
static BY_INO: SpinLock<BTreeMap<(u64, u64), Weak<TmpNode>>> = SpinLock::new(BTreeMap::new());

/// Linux s_remove_count: unlinked inodes that have not been evicted.
/// Even an O_PATH descriptor or a mapping can keep one around.
static REMOVED: SpinLock<BTreeMap<u64, usize>> = SpinLock::new(BTreeMap::new());

pub fn has_unlinked(dev: u64) -> bool {
    REMOVED.lock().contains_key(&dev)
}

fn forget_unlinked(dev: u64) {
    let mut removed = REMOVED.lock();
    if let Some(count) = removed.get_mut(&dev) {
        *count -= 1;
        if *count == 0 {
            removed.remove(&dev);
        }
    }
}

/// Live tmpfs inodes (fs.inode-nr and friends).
pub fn node_count() -> usize {
    BY_INO.lock().len()
}

/// The frame of page `i`, made if there is none.
fn page_of(pages: &mut BTreeMap<u64, u64>, i: u64, dev: u64) -> KResult<u64> {
    if let Some(&p) = pages.get(&i) {
        return Ok(p);
    }
    let p = alloc_page(dev)?;
    pages.insert(i, p);
    Ok(p)
}

/// Zero bytes `from` to `to` of the page in frame `p`.
fn zero(p: u64, from: usize, to: usize) {
    unsafe { core::ptr::write_bytes(phys_to_virt(p).add(from), 0, to - from) };
}

impl Drop for TmpNode {
    fn drop(&mut self) {
        if self.meta.get_mut().nlink == 0 {
            forget_unlinked(self.dev);
        }
        BY_INO.lock().remove(&(self.dev, self.ino));
        if let Some(e) = LIMITS.lock().get_mut(&self.dev) {
            e.iused = e.iused.saturating_sub(1);
        }
        if let Data::File { pages, .. } = &*self.data.lock() {
            let mut n = 0;
            for &p in pages.values() {
                frame::decref(p);
                n += 1;
            }
            uncharge(self.dev, n);
        }
    }
}

impl TmpNode {
    fn new(
        dev: u64,
        kind: Kind,
        mode: u32,
        rdev: u64,
        parent: Weak<TmpNode>,
        sysfs: bool,
    ) -> Arc<TmpNode> {
        let now = Timespec::now();
        let data = match kind {
            Kind::File => Data::File {
                pages: BTreeMap::new(),
                raw: BTreeSet::new(),
                size: 0,
            },
            Kind::Dir => Data::Dir {
                entries: BTreeMap::new(),
                parent,
                order: BTreeMap::new(),
            },
            Kind::Symlink => Data::Symlink(String::new()),
            _ => Data::Special,
        };
        let n = Arc::new_cyclic(|me| TmpNode {
            ino: next_ino(dev),
            generation: crate::dev::random_u64() as u32,
            dev,
            sysfs,
            meta: SpinLock::new(Meta {
                mode: kind.mode_bits() | (mode & 0o7777),
                uid: 0,
                gid: 0,
                nlink: if kind == Kind::Dir { 2 } else { 1 },
                rdev,
                atime: now,
                mtime: now,
                ctime: now,
                btime: now,
            }),
            data: SpinLock::new(data),
            sizing: SpinLock::new(()),
            me: me.clone(),
            fifo: SpinLock::new(None),
            linkable: core::sync::atomic::AtomicBool::new(false),
            seals: core::sync::atomic::AtomicU32::new(F_SEAL_SEAL),
            mapped: core::sync::atomic::AtomicBool::new(false),
            xattrs: SpinLock::new(BTreeMap::new()),
            iflags: core::sync::atomic::AtomicU32::new(0),
            store: SpinLock::new(None),
            show: SpinLock::new(None),
        });
        BY_INO.lock().insert((dev, n.ino), Arc::downgrade(&n));
        n
    }

    pub fn new_root() -> Arc<TmpNode> {
        Self::root(false)
    }

    pub(super) fn new_sysfs_root() -> Arc<TmpNode> {
        Self::root(true)
    }

    fn root(sysfs: bool) -> Arc<TmpNode> {
        let r = TmpNode::new(new_dev(), Kind::Dir, 0o755, 0, Weak::new(), sysfs);
        if let Data::Dir { parent, .. } = &mut *r.data.lock() {
            *parent = r.me.clone();
        }
        r
    }

    /// An unlinked regular file (backing for shared anonymous memory, memfd).
    /// Its link count is 0, as Linux's shmem_file_setup.
    pub fn new_anon_file() -> Arc<TmpNode> {
        let n = TmpNode::new(1, Kind::File, 0o600, 0, Weak::new(), false);
        n.drop_link(&mut n.meta.lock(), true);
        n
    }

    fn arc(&self) -> Arc<TmpNode> {
        self.me.upgrade().unwrap()
    }

    fn size(&self) -> u64 {
        match &*self.data.lock() {
            Data::File { size, .. } => *size,
            _ => 0,
        }
    }

    /// Set the size, freeing whole pages past it and zeroing the tail of
    /// the last partial one. With `sizing` held.
    fn resize(&self, len: u64) -> KResult<()> {
        let shrinks = {
            let mut d = self.data.lock();
            let Data::File { pages, raw, size } = &mut *d else {
                return Err(EISDIR);
            };
            let keep = len.div_ceil(PAGE_SIZE as u64);
            // Growing keeps what is reserved past the end.
            if len <= *size {
                raw.split_off(&keep);
                for p in pages.split_off(&keep).into_values() {
                    frame::decref(p);
                    uncharge(self.dev, 1);
                }
            }
            if !len.is_multiple_of(PAGE_SIZE as u64)
                && len < *size
                && let Some(&p) = pages.get(&(keep - 1))
            {
                zero(p, len as usize % PAGE_SIZE, PAGE_SIZE);
            }
            len < core::mem::replace(size, len)
        };
        if shrinks && self.mapped.load(Ordering::Relaxed) {
            cut_file(self.map_key(), len.div_ceil(PAGE_SIZE as u64), None);
        }
        self.touch_mtime();
        Ok(())
    }

    /// Give the bytes [off, end) pages (shmem_fallocate), all or none.
    fn reserve(&self, off: u64, end: u64) -> KResult<()> {
        let ps = PAGE_SIZE as u64;
        let (first, last) = (off / ps, end.div_ceil(ps));
        let max = LIMITS.lock().get(&self.dev).map_or(0, |l| l.pages);
        if max != 0 && last - first > max {
            return Err(ENOSPC);
        }
        let mut at = first;
        let r = loop {
            if at == last {
                return Ok(());
            }
            if crate::task::signal::fatal_pending(crate::task::current()) {
                break Err(EINTR);
            }
            // The locks turn interrupts off: some at a time.
            let _s = self.sizing.lock();
            let mut d = self.data.lock();
            let Data::File { pages, raw, .. } = &mut *d else {
                return Err(EISDIR);
            };
            let part = last.min(at + 64);
            let r = (at..part).try_for_each(|i| {
                at = i;
                if pages.contains_key(&i) {
                    raw.remove(&i);
                    return Ok(());
                }
                pages.insert(i, alloc_page(self.dev)?);
                raw.insert(i);
                Ok(())
            });
            match r {
                Ok(()) => at = part,
                e => break e,
            }
        };
        // Those still unused are this call's. Nothing here allocates.
        let mut more = true;
        while more {
            let mut d = self.data.lock();
            let Data::File { pages, raw, .. } = &mut *d else {
                break;
            };
            for _ in 0..64 {
                let Some(&i) = raw.range(first..at.max(first)).next() else {
                    more = false;
                    break;
                };
                raw.remove(&i);
                if let Some(p) = pages.remove(&i) {
                    frame::decref(p);
                    uncharge(self.dev, 1);
                }
            }
        }
        r
    }

    /// Zero [start, end) within the file: whole pages are freed (holes),
    /// partial ones zeroed. The size is kept. As `resize` for the lock.
    fn punch(&self, start: u64, end: u64) {
        let mut d = self.data.lock();
        let Data::File { pages, raw, size } = &mut *d else {
            return;
        };
        let ps = PAGE_SIZE as u64;
        let end = end.min(size.next_multiple_of(ps));
        // The pages wholly within, and what is cut of those at the ends.
        let (first, last) = (start.div_ceil(ps), end / ps);
        let mut gone = BTreeMap::new();
        if first < last {
            gone.extend(pages.range(first..last).map(|(&i, &p)| (i, p)));
        }
        for i in gone.keys() {
            pages.remove(i);
            raw.remove(i);
        }
        for i in [start / ps, last] {
            let (from, to) = (start.max(i * ps), end.min((i + 1) * ps));
            if from < to
                && let Some(&p) = pages.get(&i)
            {
                zero(p, (from - i * ps) as usize, (to - i * ps) as usize);
            }
        }
        drop(d);
        if !gone.is_empty() && self.mapped.load(Ordering::Relaxed) {
            cut_file(self.map_key(), first, Some(&gone));
        }
        uncharge(self.dev, gone.len() as u64);
        gone.into_values().for_each(frame::decref);
    }

    /// What of a write at `off` the seals allow: none under WRITE or
    /// FUTURE_WRITE (EPERM); under GROW, the page-sized pieces (as Linux
    /// copies them) that end within the file, EPERM if not even the first.
    fn seal_write<'a>(&self, off: u64, buf: &'a [u8]) -> KResult<&'a [u8]> {
        let seals = self.seals.load(Ordering::Relaxed);
        if seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE | F_SEAL_GROW) == 0
            || buf.is_empty()
            || self.seals().is_none()
        {
            return Ok(buf);
        }
        if seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) != 0 {
            return Err(EPERM);
        }
        let size = self.size();
        let ps = PAGE_SIZE as u64;
        let mut n = 0usize;
        while n < buf.len() {
            let pos = off + n as u64;
            let chunk = ((ps - pos % ps) as usize).min(buf.len() - n);
            if pos + chunk as u64 > size {
                break;
            }
            n += chunk;
        }
        if n == 0 {
            return Err(EPERM);
        }
        Ok(&buf[..n])
    }

    /// F_SEAL_EXEC forbids changing the execute bits (EPERM).
    pub fn check_exec_seal(&self, mode: u32) -> KResult<()> {
        let old = self.meta.lock().mode;
        if self.seals.load(Ordering::Relaxed) & F_SEAL_EXEC != 0 && (old ^ mode) & 0o111 != 0 {
            return Err(EPERM);
        }
        Ok(())
    }

    /// A memfd's initial seals.
    pub fn set_seals(&self, seals: u32) {
        self.seals.store(seals, Ordering::Relaxed);
    }

    /// This directory and those above it; they stay so under RENAMES.
    fn line(&self) -> Vec<*const TmpNode> {
        let (mut v, mut cur) = (Vec::new(), self.arc());
        loop {
            v.push(Arc::as_ptr(&cur));
            let p = match &*cur.data.lock() {
                Data::Dir { parent, .. } => parent.upgrade(),
                _ => None,
            };
            match p {
                Some(p) if !Arc::ptr_eq(&p, &cur) => cur = p,
                _ => return v,
            }
        }
    }

    /// Clear all links for a directory or new O_TMPFILE, one for unlink.
    fn drop_link(&self, m: &mut Meta, all: bool) {
        if m.nlink == 0 {
            return;
        }
        m.nlink = if all { 0 } else { m.nlink - 1 };
        if m.nlink == 0 {
            *REMOVED.lock().entry(self.dev).or_default() += 1;
        }
    }

    /// If this is a directory, nothing can be made in it from now on;
    /// ENOTEMPTY if there is something.
    fn remove_dir(&self) -> KResult<()> {
        if let Data::Dir { entries, .. } = &*self.data.lock() {
            if !entries.is_empty() {
                return Err(ENOTEMPTY);
            }
            self.drop_link(&mut self.meta.lock(), true);
        }
        Ok(())
    }

    /// Rename or exchange. Both directories stay locked throughout, so
    /// nobody finds a name missing.
    fn move_entry(
        &self,
        name: &str,
        newdir: &Arc<dyn Node>,
        newname: &str,
        how: Move,
    ) -> KResult<()> {
        let exchange = matches!(how, Move::Exchange);
        self.check_mutable()?;
        let nd = downcast(newdir).ok_or(EXDEV)?;
        if nd.dev != self.dev {
            return Err(EXDEV);
        }
        if self.kind() != Kind::Dir || nd.kind() != Kind::Dir {
            return Err(ENOTDIR);
        }
        // Dropped after the locks.
        let (src, dst);
        let _r = RENAMES.lock();
        let (up, nup) = (self.line(), nd.line());
        let same = core::ptr::eq(self, nd);
        // The upper one first, as unlink takes a directory and then its
        // child.
        let (mut first, mut second);
        let (from, to) = if same {
            first = self.data.lock();
            (&mut *first, None)
        } else if up.contains(&(nd as *const _)) {
            first = nd.data.lock();
            second = self.data.lock();
            (&mut *second, Some(&mut *first))
        } else {
            first = self.data.lock();
            second = nd.data.lock();
            (&mut *first, Some(&mut *second))
        };
        let get = |d: &Data, n: &str| match d {
            Data::Dir { entries, .. } => entries.get(n).cloned(),
            _ => None,
        };
        if nd.meta.lock().nlink == 0 {
            return Err(ENOENT); // removed
        }
        src = get(from, name).ok_or(ENOENT)?;
        dst = get(to.as_deref().unwrap_or(from), newname);
        let src_dir = src.kind() == Kind::Dir;
        // Refuse moving a directory into its own subtree.
        if nup.contains(&Arc::as_ptr(&src)) {
            return Err(EINVAL);
        }
        let dst_dir = dst.as_ref().is_some_and(|d| d.kind() == Kind::Dir);
        match &dst {
            Some(d) if Arc::ptr_eq(d, &src) => return Ok(()),
            Some(d) if up.contains(&Arc::as_ptr(d)) => {
                return Err(if exchange { EINVAL } else { ENOTEMPTY });
            }
            None if exchange => return Err(ENOENT),
            Some(_) if exchange => {}
            Some(_) if src_dir && !dst_dir => return Err(ENOTDIR),
            Some(_) if !src_dir && dst_dir => return Err(EISDIR),
            Some(d) => d.remove_dir()?,
            None => {}
        }
        if let Data::Dir { entries, order, .. } = &mut *from {
            match &dst {
                Some(d) if exchange => {
                    entries.insert(name.to_string(), d.clone());
                    order.insert(name.to_string(), link_seq());
                }
                _ if let Move::Whiteout(w) = &how => {
                    entries.insert(name.to_string(), w.clone());
                    order.insert(name.to_string(), link_seq());
                }
                _ => {
                    entries.remove(name);
                    order.remove(name);
                }
            }
        }
        if let Data::Dir { entries, order, .. } = to.unwrap_or(from) {
            entries.insert(newname.to_string(), src.clone());
            order.insert(newname.to_string(), link_seq());
        }
        // `n` goes from `a` to `b`.
        let moved = |n: &TmpNode, a: &TmpNode, b: &TmpNode| {
            if let Data::Dir { parent, .. } = &mut *n.data.lock() {
                *parent = b.me.clone();
                a.meta.lock().nlink -= 1;
                b.meta.lock().nlink += 1;
            }
        };
        if !same {
            moved(&src, self, nd);
        }
        let now = Timespec::now();
        src.meta.lock().ctime = now;
        if let Some(d) = &dst {
            if exchange && !same {
                moved(d, nd, self);
            } else if !exchange && dst_dir {
                nd.meta.lock().nlink -= 1;
            }
            let mut m = d.meta.lock();
            m.ctime = now;
            if !exchange && !dst_dir {
                d.drop_link(&mut m, false);
            }
        }
        self.touch_mtime();
        nd.touch_mtime();
        Ok(())
    }

    fn touch_mtime(&self) {
        let now = Timespec::now();
        let mut m = self.meta.lock();
        m.mtime = now;
        m.ctime = now;
    }

    pub fn rdev(&self) -> u64 {
        self.meta.lock().rdev
    }
}

/// Whether `n` is a tmpfs node (not sysfs, which shares the type).
pub fn is_tmpfs(n: &Arc<dyn Node>) -> bool {
    downcast(n).is_some_and(|t| !t.sysfs && ramfs_mode(t.dev).is_none())
}

/// ramfs instances (tmpfs nodes without limits), by device: the root and
/// its mode= option.
static RAMFS: SpinLock<BTreeMap<u64, (Weak<TmpNode>, u32)>> = SpinLock::new(BTreeMap::new());

/// Make the instance rooted at `root` a ramfs mounted with `mode`.
pub fn mark_ramfs(root: &Arc<TmpNode>, mode: u32) {
    let mut r = RAMFS.lock();
    r.retain(|_, e| e.0.strong_count() > 0);
    r.insert(root.dev, (Arc::downgrade(root), mode));
}

/// The mode= of ramfs instance `dev`, None for any other filesystem.
pub fn ramfs_mode(dev: u64) -> Option<u32> {
    RAMFS.lock().get(&dev).map(|e| e.1)
}

fn downcast(n: &Arc<dyn Node>) -> Option<&TmpNode> {
    n.as_any().downcast_ref::<TmpNode>()
}

/// Sealed tmpfs instances (by device): read-only pseudo filesystems built
/// from tmpfs nodes (sysfs). Mutations fail as on Linux sysfs for root:
/// write opens and creating files EACCES; other namespace changes EPERM;
/// truncation is a no-op; chmod, chown and utimes still work.
static SEALED: SpinLock<BTreeMap<u64, StatFs>> = SpinLock::new(BTreeMap::new());

/// Seal the tmpfs instance `dev`, reporting `fs` from statfs.
pub fn seal(dev: u64, fs: StatFs) {
    SEALED.lock().insert(dev, fs);
}

/// Limits and usage of a mounted tmpfs instance (shmem_sb_info): data
/// pages and inodes, each 0 for unlimited.
struct Limit {
    pages: u64,
    used: u64,
    inodes: u64,
    iused: u64,
    root: Weak<TmpNode>,
    /// The root mode, uid and gid given at mount time, and inode64, shown
    /// in the mount table.
    mode: u32,
    uid: u32,
    gid: u32,
    inode64: bool,
}

/// A new instance's options (limits in pages and inodes, 0: unlimited).
pub struct SbOpts {
    pub pages: u64,
    pub inodes: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub inode64: bool,
}

enum Move {
    Plain,
    Exchange,
    /// Leaving this one in the old place.
    Whiteout(Arc<TmpNode>),
}

/// Held by renames, the only ones to change a directory's parent and to
/// lock two unrelated directories.
static RENAMES: SpinLock<()> = SpinLock::new(());

/// Mounted tmpfs instances by device. An entry goes once its root is gone.
/// Instances without one (the initial root, memfd) are unlimited and
/// uncounted.
static LIMITS: SpinLock<BTreeMap<u64, Limit>> = SpinLock::new(BTreeMap::new());

/// Linux's default for both size and nr_inodes: half of RAM, in pages.
pub fn default_limit() -> u64 {
    frame::stats().1 as u64 / 2
}

/// Count the instance rooted at `root` (its root inode included), with its
/// limits and the options the mount table shows.
pub fn set_limits(root: &Arc<TmpNode>, o: SbOpts) {
    let mut l = LIMITS.lock();
    l.retain(|_, e| e.root.strong_count() > 0);
    l.insert(
        root.dev,
        Limit {
            pages: o.pages,
            used: 0,
            inodes: o.inodes,
            iused: 1,
            root: Arc::downgrade(root),
            mode: o.mode & 0o7777,
            uid: o.uid,
            gid: o.gid,
            inode64: o.inode64,
        },
    );
}

/// The instance's options for the mount table, as Linux's
/// shmem_show_options: limits, mode, uid and gid only where they differ
/// from the defaults, then inode64 (or inode32) always.
pub fn show_options(dev: u64) -> alloc::string::String {
    use alloc::format;
    let l = LIMITS.lock();
    let Some(e) = l.get(&dev) else {
        return ",inode64".into();
    };
    let half = default_limit();
    let mut s = alloc::string::String::new();
    if e.pages != half {
        s += &format!(",size={}k", e.pages * 4);
    }
    if e.inodes != half {
        s += &format!(",nr_inodes={}", e.inodes);
    }
    if e.mode != 0o1777 {
        s += &format!(",mode={:03o}", e.mode);
    }
    if e.uid != 0 {
        s += &format!(",uid={}", e.uid);
    }
    if e.gid != 0 {
        s += &format!(",gid={}", e.gid);
    }
    s += if e.inode64 { ",inode64" } else { ",inode32" };
    s
}

/// Change the limits of instance `dev` on reconfigure (None: unchanged; 0:
/// unlimited). As Linux: an unlimited instance can't be limited after the
/// fact, nor limited below what it uses. Err: the message for the log.
pub fn reconfigure(
    dev: u64,
    pages: Option<u64>,
    inodes: Option<u64>,
    inode64: Option<bool>,
) -> Result<(), &'static str> {
    let mut l = LIMITS.lock();
    let (cur_pages, used, cur_inodes, iused) = l
        .get(&dev)
        .map_or((0, 0, 0, 0), |e| (e.pages, e.used, e.inodes, e.iused));
    if let Some(p) = pages.filter(|&p| p != 0) {
        if cur_pages == 0 {
            return Err("Cannot retroactively limit size");
        }
        if used > p {
            return Err("Too small a size for current use");
        }
    }
    if let Some(i) = inodes.filter(|&i| i != 0) {
        if cur_inodes == 0 {
            return Err("Cannot retroactively limit inodes");
        }
        if iused > i {
            return Err("Too few inodes for current use");
        }
    }
    if inode64 == Some(false) && NEXT_INO.load(Ordering::Relaxed) > u32::MAX as u64 {
        return Err("Current inum too high to switch to 32-bit inums");
    }
    if let Some(e) = l.get_mut(&dev) {
        e.pages = pages.unwrap_or(e.pages);
        e.inodes = inodes.unwrap_or(e.inodes);
        e.inode64 = inode64.unwrap_or(e.inode64);
    }
    Ok(())
}

/// A new inode number for instance `dev`: under inode32 it wraps within
/// 32 bits, skipping 0, as Linux's shmem_reserve_inode.
fn next_ino(dev: u64) -> u64 {
    let n = NEXT_INO.fetch_add(1, Ordering::Relaxed);
    let inode32 = LIMITS.lock().get(&dev).is_some_and(|e| !e.inode64);
    if inode32 && n > u32::MAX as u64 {
        (n - 1) % u32::MAX as u64 + 1
    } else {
        n
    }
}

/// Charge one page to `dev`'s limit (false: full).
fn charge(dev: u64) -> bool {
    match LIMITS.lock().get_mut(&dev) {
        Some(e) if e.pages != 0 && e.used >= e.pages => false,
        Some(e) => {
            e.used += 1;
            true
        }
        None => true,
    }
}

fn uncharge(dev: u64, n: u64) {
    if let Some(e) = LIMITS.lock().get_mut(&dev) {
        e.used = e.used.saturating_sub(n);
    }
}

/// Charge a new inode to `dev` (ENOSPC past nr_inodes); the node's drop
/// gives it back.
fn charge_inode(dev: u64) -> KResult<()> {
    match LIMITS.lock().get_mut(&dev) {
        Some(e) if e.inodes != 0 && e.iused >= e.inodes => Err(ENOSPC),
        Some(e) => {
            e.iused += 1;
            Ok(())
        }
        None => Ok(()),
    }
}

/// A page for instance `dev` (ENOSPC past its size limit or out of memory).
fn alloc_page(dev: u64) -> KResult<u64> {
    // The kernel needs memory of its own, also to give this back.
    if !frame::user_reserve_ok() {
        return Err(ENOMEM);
    }
    if !charge(dev) {
        return Err(ENOSPC);
    }
    let p = frame::alloc().ok_or_else(|| {
        uncharge(dev, 1);
        ENOMEM
    })?;
    // shmem pages count in the allocating task's memory cgroup.
    crate::cgroup::charge_frame(p);
    Ok(p)
}

/// Unseal `dev` (to update it; seal again with what this returns).
pub fn unseal(dev: u64) -> Option<StatFs> {
    SEALED.lock().remove(&dev)
}

impl TmpNode {
    /// SHMEM_FL_INHERITED.
    fn inherit_flags(&self, n: &TmpNode) {
        use crate::fs::attr::{NOATIME_FL, NODUMP_FL};
        let f = self.iflags.load(Ordering::Relaxed) & (NODUMP_FL | NOATIME_FL);
        n.iflags.store(f, Ordering::Relaxed);
    }

    fn sealed(&self) -> bool {
        SEALED.lock().contains_key(&self.dev)
    }

    fn check_mutable(&self) -> KResult<()> {
        if self.sealed() { Err(EPERM) } else { Ok(()) }
    }
}

impl Node for TmpNode {
    fn can_odirect(&self) -> bool {
        self.kind() == Kind::File
    }
    fn fsync(&self) -> KResult<()> {
        // Linux kernfs attributes support fsync, but its directories do not.
        if self.sysfs && self.kind() == Kind::Dir {
            return Err(EINVAL);
        }
        Ok(())
    }
    /// shmem_encode_fh: generation, then the 64-bit inode number (type 1).
    fn file_handle(&self) -> Option<(i32, Vec<u8>)> {
        if self.sysfs {
            return None;
        }
        let mut h = Vec::with_capacity(12);
        h.extend_from_slice(&self.generation.to_le_bytes());
        h.extend_from_slice(&self.ino.to_le_bytes());
        Some((1, h))
    }
    /// shmem_fh_to_dentry: a live, linked node with that inode number and
    /// generation.
    fn decode_handle(&self, _ty: i32, fh: &[u8]) -> KResult<Arc<dyn Node>> {
        if self.sysfs || fh.len() < 12 {
            return Err(ESTALE);
        }
        let generation = u32::from_le_bytes(fh[0..4].try_into().unwrap());
        let ino = u64::from_le_bytes(fh[4..12].try_into().unwrap());
        let n = BY_INO
            .lock()
            .get(&(self.dev, ino))
            .and_then(|w| w.upgrade())
            .ok_or(ESTALE)?;
        if n.generation != generation || n.meta.lock().nlink == 0 {
            return Err(ESTALE);
        }
        Ok(n)
    }
    fn statfs(&self) -> Option<StatFs> {
        if ramfs_mode(self.dev).is_some() {
            // Linux's simple_statfs: no block or inode counts.
            return Some(StatFs {
                magic: 0x8584_58f6, // RAMFS_MAGIC
                bsize: PAGE_SIZE as u64,
                blocks: 0,
                bfree: 0,
                bavail: 0,
                files: 0,
                ffree: 0,
                namelen: 255,
                flags: 0,
            });
        }
        if let Some(e) = LIMITS.lock().get(&self.dev) {
            let free = e.pages.saturating_sub(e.used);
            return Some(StatFs {
                magic: 0x0102_1994,
                bsize: PAGE_SIZE as u64,
                blocks: e.pages,
                bfree: free,
                bavail: free,
                files: e.inodes,
                ffree: e.inodes.saturating_sub(e.iused),
                namelen: 255,
                flags: 0,
            });
        }
        SEALED.lock().get(&self.dev).cloned()
    }
    fn xattr_get(&self, name: &str) -> KResult<Vec<u8>> {
        self.xattrs.lock().get(name).cloned().ok_or(ENODATA)
    }
    fn posix_acl(&self) -> bool {
        true
    }
    fn xattr_set(&self, name: &str, value: &[u8], flags: u32) -> KResult<()> {
        if self.sealed() && name.starts_with("user.") {
            return Err(EOPNOTSUPP);
        }
        xattr_map_set(&mut self.xattrs.lock(), name, value, flags)?;
        self.meta.lock().ctime = Timespec::now();
        Ok(())
    }
    fn xattr_remove(&self, name: &str) -> KResult<()> {
        self.xattrs.lock().remove(name).ok_or(ENODATA)?;
        self.meta.lock().ctime = Timespec::now();
        Ok(())
    }
    fn xattr_list(&self) -> KResult<Vec<String>> {
        Ok(self.xattrs.lock().keys().cloned().collect())
    }
    fn seek_data(&self, off: i64, hole: bool) -> Option<KResult<u64>> {
        let d = self.data.lock();
        let Data::File { pages, raw, size } = &*d else {
            return None;
        };
        if self.sealed() || ramfs_mode(self.dev).is_some() {
            return None;
        }
        let ps = PAGE_SIZE as u64;
        let Some(off) = u64::try_from(off).ok().filter(|o| o < size) else {
            return Some(Err(ENXIO));
        };
        let i = off / ps;
        let mut used = pages.range(i..).map(|(&k, _)| k);
        let mut used = used.by_ref().filter(|k| !raw.contains(k));
        let at = if hole {
            let mut next = i;
            while used.next() == Some(next) {
                next += 1;
            }
            (next * ps).max(off).min(*size)
        } else {
            match used.next() {
                Some(k) if k * ps < *size => (k * ps).max(off),
                _ => return Some(Err(ENXIO)),
            }
        };
        Some(Ok(at))
    }
    fn cached_pages(&self, first: u64, last: u64) -> u64 {
        match &*self.data.lock() {
            Data::File { pages, raw, .. } if first <= last => {
                (pages.range(first..=last).count() - raw.range(first..=last).count()) as u64
            }
            _ => 0,
        }
    }
    /// shmem's i_crtime; sysfs (kernfs) and ramfs keep none.
    fn btime(&self) -> Option<Timespec> {
        (!self.sysfs && ramfs_mode(self.dev).is_none()).then(|| self.meta.lock().btime)
    }

    fn stat(&self) -> Stat {
        // Not held with the data: a rename takes the two the other way round.
        let m = self.meta.lock().clone();
        let (size, blocks) = match &*self.data.lock() {
            // Allocated pages only: holes in sparse files take no space.
            Data::File { .. } if self.sealed() => (4096, 0), // sysfs attribute
            Data::File { size, pages, .. } => (*size, pages.len() as u64 * 8),
            Data::Symlink(s) => (s.len() as u64, 0),
            // Only tmpfs counts entries (BOGO_DIRENT_SIZE).
            Data::Dir { .. } if self.sealed() || ramfs_mode(self.dev).is_some() => (0, 0),
            Data::Dir { entries, .. } => ((entries.len() as u64 + 2) * 20, 0),
            Data::Special => (0, 0),
        };
        Stat {
            dev: self.dev,
            ino: self.ino,
            mode: m.mode,
            nlink: m.nlink,
            uid: m.uid,
            gid: m.gid,
            rdev: m.rdev,
            size,
            blocks,
            atime: m.atime,
            mtime: m.mtime,
            ctime: m.ctime,
        }
    }

    fn sb_noexec(&self) -> bool {
        self.sysfs
    }

    fn mmap_check(&self, _off: u64, _len: u64) -> KResult<()> {
        if self.sysfs { Err(ENODEV) } else { Ok(()) }
    }

    fn kind(&self) -> Kind {
        Kind::from_mode(self.meta.lock().mode)
    }

    fn open(self: Arc<Self>, flags: u32) -> KResult<Arc<dyn Node>> {
        if self.sealed()
            && flags & 3 != 0
            && self.kind() == Kind::File
            && self.store.lock().is_none()
        {
            return Err(EACCES); // a read-only attribute
        }
        match self.kind() {
            Kind::CharDev | Kind::BlockDev => {
                let rdev = self.rdev();
                crate::dev::open(self, rdev, flags)
            }
            Kind::Fifo => crate::pipe::open_fifo(self, flags),
            Kind::Socket => Err(ENXIO),
            _ => Ok(self),
        }
    }

    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        let show = self.show.lock().clone();
        if let Some(show) = show {
            let s = show();
            let b = s.as_bytes();
            let off = (off as usize).min(b.len());
            let n = buf.len().min(b.len() - off);
            buf[..n].copy_from_slice(&b[off..off + n]);
            return Ok(n);
        }
        let d = self.data.lock();
        let Data::File { pages, size, .. } = &*d else {
            return Err(if matches!(&*d, Data::Dir { .. }) {
                EISDIR
            } else {
                EINVAL
            });
        };
        if off >= *size {
            return Ok(0);
        }
        let n = buf.len().min((*size - off) as usize);
        let mut done = 0;
        while done < n {
            let pos = off as usize + done;
            let (pi, po) = (pos / PAGE_SIZE, pos % PAGE_SIZE);
            let chunk = (PAGE_SIZE - po).min(n - done);
            let p = pages.get(&(pi as u64)).copied().unwrap_or(0);
            if p == 0 {
                buf[done..done + chunk].fill(0);
            } else {
                let src = unsafe { core::slice::from_raw_parts(phys_to_virt(p).add(po), chunk) };
                buf[done..done + chunk].copy_from_slice(src);
            }
            done += chunk;
        }
        Ok(n)
    }

    fn write_at(&self, mut off: u64, buf: &[u8], _nb: bool) -> KResult<usize> {
        let buf = self.seal_write(off, buf)?;
        if self.sealed() {
            let store = self.store.lock().clone().ok_or(EPERM)?;
            store(buf)?;
            if let Data::File { size, .. } = &mut *self.data.lock() {
                *size = 0;
            }
            off = 0;
        }
        let done = {
            let _s = self.sizing.lock();
            let mut d = self.data.lock();
            let Data::File { pages, raw, size } = &mut *d else {
                return Err(EISDIR);
            };
            let mut done = 0;
            while done < buf.len() {
                let pos = off as usize + done;
                let (pi, po) = (pos / PAGE_SIZE, pos % PAGE_SIZE);
                let chunk = (PAGE_SIZE - po).min(buf.len() - done);
                let p = match page_of(pages, pi as u64, self.dev) {
                    Ok(p) => p,
                    Err(_) if done > 0 => break,
                    Err(e) => return Err(e),
                };
                raw.remove(&(pi as u64));
                let dst =
                    unsafe { core::slice::from_raw_parts_mut(phys_to_virt(p).add(po), chunk) };
                dst.copy_from_slice(&buf[done..done + chunk]);
                done += chunk;
            }
            *size = (*size).max(off + done as u64);
            done
        };
        self.touch_mtime();
        Ok(done)
    }

    fn truncate(&self, len: u64) -> KResult<()> {
        if self.sealed() {
            return Ok(()); // as sysfs: accepted, nothing changes
        }
        let _s = self.sizing.lock();
        let seals = self.seals.load(Ordering::Relaxed);
        let size = self.size();
        if (len < size && seals & F_SEAL_SHRINK != 0) || (len > size && seals & F_SEAL_GROW != 0) {
            return Err(EPERM);
        }
        self.resize(len)
    }

    /// shmem_fallocate: KEEP_SIZE and PUNCH_HOLE (with KEEP_SIZE) only.
    fn fallocate(&self, mode: u32, off: u64, len: u64) -> KResult<()> {
        if mode & !(FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE) != 0
            || self.sysfs
            || ramfs_mode(self.dev).is_some()
        {
            return Err(EOPNOTSUPP);
        }
        super::perm::kill_priv(self);
        let seals = || self.seals.load(Ordering::Relaxed);
        if mode & FALLOC_FL_PUNCH_HOLE != 0 {
            let _s = self.sizing.lock();
            if seals() & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) != 0 {
                return Err(EPERM);
            }
            self.punch(off, off.saturating_add(len));
            self.touch_mtime();
            return Ok(());
        }
        let end = off + len;
        if seals() & F_SEAL_GROW != 0 && end > self.size() {
            return Err(EPERM);
        }
        self.reserve(off, end)?;
        let _s = self.sizing.lock();
        if mode & FALLOC_FL_KEEP_SIZE == 0 && end > self.size() {
            if seals() & F_SEAL_GROW != 0 {
                return Err(EPERM);
            }
            self.resize(end)?;
        }
        self.touch_mtime();
        Ok(())
    }

    fn seals(&self) -> Option<&core::sync::atomic::AtomicU32> {
        (self.kind() == Kind::File && !self.sysfs && !self.sealed()).then_some(&self.seals)
    }

    fn get_page(&self, idx: u64) -> KResult<crate::mm::frame::Page> {
        let mut d = self.data.lock();
        let Data::File { pages, raw, size } = &mut *d else {
            return Err(ENODEV);
        };
        if idx >= size.div_ceil(PAGE_SIZE as u64) {
            return Err(EFAULT); // cut off since
        }
        self.mapped.store(true, Ordering::Relaxed);
        let p = page_of(pages, idx, self.dev)?;
        raw.remove(&idx);
        Ok(crate::mm::frame::Page::of(p))
    }

    fn lookup(&self, name: &str) -> KResult<Arc<dyn Node>> {
        let d = self.data.lock();
        let Data::Dir {
            entries, parent, ..
        } = &*d
        else {
            return Err(ENOTDIR);
        };
        match name {
            "." | "" => Ok(self.arc()),
            ".." => Ok(parent.upgrade().unwrap_or_else(|| self.arc())),
            _ => entries
                .get(name)
                .map(|n| n.clone() as Arc<dyn Node>)
                .ok_or(ENOENT),
        }
    }

    fn create(&self, name: &str, kind: Kind, mode: u32, rdev: u64) -> KResult<Arc<dyn Node>> {
        if self.sealed() {
            return Err(if kind == Kind::File { EACCES } else { EPERM });
        }
        let n = {
            let mut d = self.data.lock();
            let Data::Dir { entries, order, .. } = &mut *d else {
                return Err(ENOTDIR);
            };
            if entries.contains_key(name) {
                return Err(EEXIST);
            }
            if name.len() > 255 {
                return Err(ENAMETOOLONG);
            }
            if self.meta.lock().nlink == 0 {
                return Err(ENOENT); // removed
            }
            charge_inode(self.dev)?;
            let n = TmpNode::new(self.dev, kind, mode, rdev, self.me.clone(), self.sysfs);
            self.inherit_flags(&n);
            entries.insert(name.to_string(), n.clone());
            order.insert(name.to_string(), link_seq());
            if kind == Kind::Dir {
                self.meta.lock().nlink += 1;
            }
            n
        };
        self.touch_mtime();
        Ok(n)
    }

    fn create_tmpfile(&self, mode: u32, linkable: bool) -> KResult<Arc<dyn Node>> {
        self.check_mutable()?;
        charge_inode(self.dev)?;
        let n = TmpNode::new(self.dev, Kind::File, mode, 0, Weak::new(), self.sysfs);
        n.drop_link(&mut n.meta.lock(), true);
        n.linkable.store(linkable, Ordering::Relaxed);
        self.inherit_flags(&n);
        Ok(n)
    }

    fn symlink(&self, name: &str, target: &str) -> KResult<Arc<dyn Node>> {
        self.check_mutable()?;
        let n = self.create(name, Kind::Symlink, 0o777, 0)?;
        if let Some(t) = downcast(&n) {
            *t.data.lock() = Data::Symlink(target.to_string());
        }
        Ok(n)
    }

    fn readlink(&self) -> KResult<String> {
        match &*self.data.lock() {
            Data::Symlink(s) => Ok(s.clone()),
            _ => Err(EINVAL),
        }
    }

    fn link(&self, name: &str, target: &Arc<dyn Node>) -> KResult<()> {
        self.check_mutable()?;
        let t = downcast(target).ok_or(EXDEV)?;
        if t.dev != self.dev {
            return Err(EXDEV);
        }
        if t.kind() == Kind::Dir {
            return Err(EPERM);
        }
        {
            let mut d = self.data.lock();
            let Data::Dir { entries, order, .. } = &mut *d else {
                return Err(ENOTDIR);
            };
            if entries.contains_key(name) {
                return Err(EEXIST);
            }
            if self.meta.lock().nlink == 0 {
                return Err(ENOENT); // removed
            }
            let mut m = t.meta.lock();
            if m.nlink == 0 {
                // Only an O_TMPFILE inode can acquire its first link.
                if !t.linkable.swap(false, Ordering::Relaxed) {
                    return Err(ENOENT);
                }
                forget_unlinked(t.dev);
            }
            m.nlink += 1;
            entries.insert(name.to_string(), t.arc());
            order.insert(name.to_string(), link_seq());
        }
        self.touch_mtime();
        Ok(())
    }

    fn unlink(&self, name: &str, dir: bool) -> KResult<()> {
        self.check_mutable()?;
        if name == "." || name == ".." {
            return Err(if dir { EINVAL } else { EISDIR });
        }
        let victim = {
            let mut d = self.data.lock();
            let Data::Dir { entries, order, .. } = &mut *d else {
                return Err(ENOTDIR);
            };
            let v = entries.get(name).ok_or(ENOENT)?.clone();
            let is_dir = v.kind() == Kind::Dir;
            if dir && !is_dir {
                return Err(ENOTDIR);
            }
            if !dir && is_dir {
                return Err(EISDIR);
            }
            v.remove_dir()?;
            entries.remove(name);
            order.remove(name);
            if dir {
                self.meta.lock().nlink -= 1;
            }
            v
        };
        if !dir {
            victim.drop_link(&mut victim.meta.lock(), false);
        }
        self.touch_mtime();
        Ok(())
    }

    fn rename(&self, name: &str, newdir: &Arc<dyn Node>, newname: &str) -> KResult<()> {
        self.move_entry(name, newdir, newname, Move::Plain)
    }

    fn exchange(&self, name: &str, newdir: &Arc<dyn Node>, newname: &str) -> KResult<()> {
        self.move_entry(name, newdir, newname, Move::Exchange)
    }

    fn rename_whiteout(
        &self,
        name: &str,
        newdir: &Arc<dyn Node>,
        newname: &str,
    ) -> KResult<Arc<dyn Node>> {
        self.check_mutable()?;
        if ramfs_mode(self.dev).is_some() {
            return Err(EINVAL);
        }
        charge_inode(self.dev)?;
        let w = TmpNode::new(self.dev, Kind::CharDev, 0, 0, self.me.clone(), self.sysfs);
        self.inherit_flags(&w);
        self.move_entry(name, newdir, newname, Move::Whiteout(w.clone()))?;
        Ok(w)
    }

    /// tmpfs lists newest entries first; sysfs (kernfs) by name hash.
    fn readdir(&self) -> KResult<Vec<DirEntry>> {
        let d = self.data.lock();
        let Data::Dir { entries, order, .. } = &*d else {
            return Err(ENOTDIR);
        };
        if self.meta.lock().nlink == 0 {
            return Err(ENOENT); // removed
        }
        Ok(entries
            .iter()
            .map(|(k, v)| DirEntry {
                name: k.clone(),
                ino: v.ino,
                kind: v.kind(),
                cookie: if self.sysfs {
                    kernfs_name_hash(k)
                } else {
                    u64::MAX - order.get(k).copied().unwrap_or(0)
                },
            })
            .collect())
    }

    fn inode_flags(&self) -> u32 {
        self.iflags.load(Ordering::Relaxed)
    }
    fn has_fileattr(&self) -> bool {
        matches!(self.kind(), Kind::File | Kind::Dir)
            && !self.sysfs
            && ramfs_mode(self.dev).is_none()
    }
    fn set_inode_flags(&self, flags: u32) -> KResult<()> {
        use crate::fs::attr::{APPEND_FL, IMMUTABLE_FL, NOATIME_FL, NODUMP_FL};
        if flags & !(IMMUTABLE_FL | APPEND_FL | NODUMP_FL | NOATIME_FL) != 0 {
            return Err(EOPNOTSUPP);
        }
        self.iflags.store(flags, Ordering::Relaxed);
        self.meta.lock().ctime = Timespec::now();
        Ok(())
    }
    fn set_mode(&self, mode: u32) -> KResult<()> {
        self.check_exec_seal(mode)?;
        let mut m = self.meta.lock();
        m.mode = (m.mode & S_IFMT) | (mode & 0o7777);
        m.ctime = Timespec::now();
        Ok(())
    }

    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> KResult<()> {
        let mut m = self.meta.lock();
        if let Some(u) = uid {
            m.uid = u;
        }
        if let Some(g) = gid {
            m.gid = g;
        }
        Ok(())
    }

    fn set_times(&self, atime: Option<Timespec>, mtime: Option<Timespec>) -> KResult<()> {
        let mut m = self.meta.lock();
        if let Some(a) = atime {
            m.atime = a;
        }
        if let Some(t) = mtime {
            m.mtime = t;
        }
        m.ctime = Timespec::now();
        Ok(())
    }

    fn access_times(&self) -> Option<[Timespec; 3]> {
        let m = self.meta.lock();
        (!self.sysfs && self.inode_flags() & crate::fs::attr::NOATIME_FL == 0)
            .then_some([m.atime, m.mtime, m.ctime])
    }
    fn set_atime(&self, now: Timespec) {
        self.meta.lock().atime = now;
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

static LINK_SEQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

fn link_seq() -> u64 {
    LINK_SEQ.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}

/// kernfs_name_hash (no namespace): sysfs directories list in its order.
fn kernfs_name_hash(name: &str) -> u64 {
    let mut h: u64 = 0;
    for &c in name.as_bytes() {
        h = h
            .wrapping_add((c as u64) << 4)
            .wrapping_add((c as u64) >> 4)
            .wrapping_mul(11);
    }
    let mut h = (h.wrapping_mul(0x61C8_8646_80B5_83EB) >> 32) & 0x7fff_ffff;
    if h < 2 {
        h += 2;
    }
    if h >= 0x7fff_ffff {
        h = 0x7fff_fffe;
    }
    h
}
