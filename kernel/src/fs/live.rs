//! Paths that follow renames (Linux keeps a dentry; d_path walks it): the
//! names of open files, working directories, executables and file
//! mappings.
//!
//! Each holder records the mount its name is on (that mount's root node
//! and where it is mounted in the holder's namespace) and its path. A
//! rename or removal names its entry the same way, so it reaches the
//! holders of that entry on the same filesystem tree in every mount
//! namespace, and none on a filesystem mounted over the same path. A
//! rename rewrites holders at or below the old name; unlink, rmdir and a
//! rename over an entry mark holders of exactly that name deleted
//! (" (deleted)", getcwd ENOENT), and those never change again.
//!
//! A name resolved before a rename but registered after it is caught up
//! from a short log of recent events (those since the registering
//! syscall began).
use super::Node;
use super::path::MntFlags;
use crate::sync::SpinLock;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// The mount a name is on: its root node, mount point and flags.
#[derive(Clone)]
struct Mnt {
    root: Weak<dyn Node>,
    target: String,
    flags: Arc<MntFlags>,
}

impl Mnt {
    fn same(&self, o: &Mnt) -> bool {
        Weak::ptr_eq(&self.root, &o.root)
    }
}

pub struct LivePath {
    /// Mount namespace (to match holders whose mount is unknown).
    ns: u64,
    /// The holder's root in the namespace ("/" unless chrooted).
    root: String,
    mnt: Option<Mnt>,
    /// The flags of its mount, when given rather than found by the path.
    flags: Option<Arc<MntFlags>>,
    /// The path given names a detached mount, which this keeps alive.
    detached: Option<String>,
    /// Namespace-wide path.
    abs: SpinLock<String>,
    deleted: AtomicBool,
}

static ALL: SpinLock<Vec<Weak<LivePath>>> = SpinLock::new(Vec::new());

/// Whether a live name (an open file, a working directory, an executable
/// or a file mapping) in mount namespace `ns` is on the mount of `root` at
/// `target` (umount's EBUSY).
pub fn held_on(ns: u64, root: &Arc<dyn Node>, target: &str) -> bool {
    let w = Arc::downgrade(root);
    let held: Vec<Arc<LivePath>> = ALL.lock().iter().filter_map(|l| l.upgrade()).collect();
    held.iter().any(|l| {
        l.ns == ns
            && l.mnt
                .as_ref()
                .is_some_and(|m| Weak::ptr_eq(&m.root, &w) && m.target == target)
    })
}

/// A rename or removal, as seen by whoever did it.
#[derive(Clone)]
struct Event {
    seq: u64,
    ns: u64,
    mnt: Option<Mnt>,
    old: String,
    /// None: removed. Some((new, exchange)): renamed.
    new: Option<(String, bool)>,
}

/// Generation of the last event, and the most recent events.
static GEN: AtomicU64 = AtomicU64::new(0);
static LOG: SpinLock<VecDeque<Event>> = SpinLock::new(VecDeque::new());
const LOG_LEN: usize = 32;

/// Note the event generation at syscall entry: names registered during
/// the syscall replay what happened since.
pub fn syscall_entry(t: &crate::task::Task) {
    t.live_gen
        .store(GEN.load(Ordering::Relaxed), Ordering::Relaxed);
}

/// The caller's mount namespace id, the namespace itself and its root
/// (namespace 0 when unknown: a caller already holding them; such
/// holders don't follow renames).
fn context() -> (u64, Option<Arc<super::path::MntNs>>, String) {
    let none = || (0, None, String::from("/"));
    if !crate::task::has_current() {
        return none();
    }
    let t = crate::task::current();
    let Some(ns) = t.process.ns.lock_unless_held().map(|n| n.mnt.clone()) else {
        return none();
    };
    let fs = t.fs();
    let Some(root) = fs.lock_unless_held().map(|f| f.root_path.clone()) else {
        return none();
    };
    (ns.id, Some(ns), root)
}

/// The mount namespace path `abs` is on (None if that can't be told
/// without blocking).
fn mount_of(ns: &Option<Arc<super::path::MntNs>>, abs: &str) -> Option<Mnt> {
    let (root, target, flags) = super::path::mount_at_nowait(ns.as_ref()?, abs)?;
    Some(Mnt {
        root: Arc::downgrade(&root),
        target,
        flags,
    })
}

/// The parent directory of `abs` ("/" for top-level names).
fn parent(abs: &str) -> &str {
    match abs.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &abs[..i],
    }
}

impl LivePath {
    /// `path` as the caller sees it (relative to its root).
    pub fn new(path: String) -> Arc<LivePath> {
        let (id, ns, root) = context();
        Self::make(id, ns, root, path, None)
    }

    /// The same, on the mount of `flags`.
    pub fn new_on(path: String, flags: Arc<MntFlags>) -> Arc<LivePath> {
        let (id, ns, root) = context();
        Self::make(id, ns, root, path, Some(flags))
    }

    /// The flags of the mount it is on. `here`: if found by the path, of
    /// that path in the caller's namespace.
    pub fn mnt(&self, here: bool) -> Arc<MntFlags> {
        if let Some(f) = &self.flags {
            return f.clone();
        }
        if let Some(d) = &self.detached {
            return super::path::flags_abs(d);
        }
        match &self.mnt {
            Some(m) if !here || self.ns == super::path::mnt_ns().id => m.flags.clone(),
            _ => super::path::flags_abs(&self.abs.lock().clone()),
        }
    }

    pub fn new_in(ns: u64, root: String, path: String) -> Arc<LivePath> {
        Self::make(ns, None, root, path, None)
    }

    fn make(
        id: u64,
        ns: Option<Arc<super::path::MntNs>>,
        root: String,
        path: String,
        flags: Option<Arc<MntFlags>>,
    ) -> Arc<LivePath> {
        let detached = super::path::detached_id(&path).map(|_| path.clone());
        if let Some(d) = &detached {
            super::path::mnt_ref_hold(d);
        }
        let abs = super::path::abs_path(&root, &path);
        let l = Arc::new(LivePath {
            ns: id,
            mnt: mount_of(&ns, &abs),
            flags,
            detached,
            root,
            abs: SpinLock::new(abs),
            deleted: AtomicBool::new(false),
        });
        // Only absolute names can follow renames.
        if path.starts_with('/') {
            {
                let mut all = ALL.lock();
                if all.len() >= 64 && all.len().is_power_of_two() {
                    all.retain(|w| w.strong_count() > 0);
                }
                all.push(Arc::downgrade(&l));
            }
            l.catch_up();
        }
        l
    }

    /// Apply the events since the registering syscall began.
    fn catch_up(&self) {
        if !crate::task::has_current() {
            return;
        }
        let since = crate::task::current().live_gen.load(Ordering::Relaxed);
        if GEN.load(Ordering::Relaxed) == since {
            return;
        }
        let evs: Vec<Event> = LOG
            .lock()
            .iter()
            .filter(|e| e.seq > since)
            .cloned()
            .collect();
        for e in &evs {
            self.apply(e);
        }
    }

    /// The path as the holder sees it.
    pub fn get(&self) -> String {
        let a = self.abs.lock().clone();
        super::path::beneath(&a, &self.root).unwrap_or(a)
    }

    pub fn deleted(&self) -> bool {
        self.deleted.load(Ordering::Relaxed)
    }

    /// Event `e`'s names as this holder spells them (in its namespace), if
    /// they can be about its entry.
    fn names(&self, e: &Event, p: &str) -> Option<String> {
        match (&self.mnt, &e.mnt) {
            (Some(a), Some(b)) => {
                if !a.same(b) {
                    return None;
                }
                let rel = super::path::beneath(p, &b.target)?;
                Some(super::path::abs_path(&a.target, &rel))
            }
            // Not known: same namespace, same text.
            _ => (self.ns == e.ns).then(|| String::from(p)),
        }
    }

    fn apply(&self, e: &Event) {
        if self.deleted() {
            return;
        }
        let Some(o) = self.names(e, &e.old) else {
            return;
        };
        let mut a = self.abs.lock();
        match &e.new {
            None => {
                if *a == o {
                    self.deleted.store(true, Ordering::Relaxed);
                }
            }
            Some((new, exchange)) => {
                let Some(n) = self.names(e, new) else {
                    return;
                };
                let to = if let Some(rest) = under(&a, &o) {
                    alloc::format!("{n}{rest}")
                } else if let Some(rest) = under(&a, &n).filter(|_| *exchange) {
                    alloc::format!("{o}{rest}")
                } else {
                    return;
                };
                *a = to;
            }
        }
    }
}

impl Drop for LivePath {
    fn drop(&mut self) {
        if let Some(d) = &self.detached {
            super::path::mnt_ref_release(d);
        }
    }
}

/// `p` relative to `base` ("" for `base` itself), if at or below it.
fn under<'a>(p: &'a str, base: &str) -> Option<&'a str> {
    if p == base {
        return Some("");
    }
    if base == "/" {
        return p.strip_prefix('/').map(|_| p);
    }
    p.strip_prefix(base).filter(|r| r.starts_with('/'))
}

/// Record and apply an event on the caller's name `old`.
fn event(old: &str, new: Option<(&str, bool)>) {
    let (id, ns, root) = context();
    let o = super::path::abs_path(&root, old);
    // The entry is on its parent directory's mount (a mount point itself
    // can't be renamed or removed).
    let mnt = mount_of(&ns, parent(&o));
    let e = {
        let mut log = LOG.lock();
        let e = Event {
            seq: GEN.fetch_add(1, Ordering::Relaxed) + 1,
            ns: id,
            mnt,
            new: new.map(|(n, x)| (super::path::abs_path(&root, n), x)),
            old: o,
        };
        if log.len() == LOG_LEN {
            log.pop_front();
        }
        log.push_back(e.clone());
        e
    };
    let live: Vec<Arc<LivePath>> = ALL.lock().iter().filter_map(Weak::upgrade).collect();
    for l in &live {
        l.apply(&e);
    }
}

/// Entry `old` was renamed to `new` (the caller's view); `exchange`:
/// RENAME_EXCHANGE, the two swapped.
pub fn renamed(old: &str, new: &str, exchange: bool) {
    event(old, Some((new, exchange)));
}

/// Entry `path` (the caller's view) was removed.
pub fn removed(path: &str) {
    event(path, None);
}
