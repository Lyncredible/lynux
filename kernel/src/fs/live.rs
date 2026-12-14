//! Paths that follow renames (Linux keeps a dentry; d_path walks it): the
//! names of open files, working directories, executables and file
//! mappings. Each holder keeps its namespace-wide path; a rename rewrites
//! the holders at or below the old name, in the renamer's mount
//! namespace; unlink, rmdir and a rename over an entry mark holders of
//! exactly that name deleted (" (deleted)", getcwd ENOENT), and those
//! never change again.
use crate::sync::SpinLock;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

pub struct LivePath {
    /// Mount namespace.
    ns: u64,
    /// The holder's root in the namespace ("/" unless chrooted).
    root: String,
    /// Namespace-wide path.
    abs: SpinLock<String>,
    deleted: AtomicBool,
}

static ALL: SpinLock<Vec<Weak<LivePath>>> = SpinLock::new(Vec::new());

/// The caller's mount namespace and root (namespace 0 when unknown: a
/// caller already holding them; such holders don't follow renames).
fn context() -> (u64, String) {
    let none = || (0, String::from("/"));
    if !crate::task::has_current() {
        return none();
    }
    let t = crate::task::current();
    let Some(ns) = t.process.ns.lock_unless_held().map(|n| n.mnt.id) else {
        return none();
    };
    let fs = t.fs();
    let Some(root) = fs.lock_unless_held().map(|f| f.root_path.clone()) else {
        return none();
    };
    (ns, root)
}

impl LivePath {
    /// `path` as the caller sees it (relative to its root).
    pub fn new(path: String) -> Arc<LivePath> {
        let (ns, root) = context();
        Self::new_in(ns, root, path)
    }

    pub fn new_in(ns: u64, root: String, path: String) -> Arc<LivePath> {
        let abs = super::path::abs_path(&root, &path);
        let l = Arc::new(LivePath {
            ns,
            root,
            abs: SpinLock::new(abs),
            deleted: AtomicBool::new(false),
        });
        // Only absolute names can follow renames.
        if path.starts_with('/') {
            let mut all = ALL.lock();
            if all.len() >= 64 && all.len().is_power_of_two() {
                all.retain(|w| w.strong_count() > 0);
            }
            all.push(Arc::downgrade(&l));
        }
        l
    }

    /// The path as the holder sees it.
    pub fn get(&self) -> String {
        let a = self.abs.lock().clone();
        super::path::beneath(&a, &self.root).unwrap_or(a)
    }

    pub fn deleted(&self) -> bool {
        self.deleted.load(Ordering::Relaxed)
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

fn each(f: impl Fn(&LivePath)) {
    let (ns, _) = context();
    let live: Vec<Arc<LivePath>> = ALL.lock().iter().filter_map(Weak::upgrade).collect();
    for l in live.iter().filter(|l| l.ns == ns && !l.deleted()) {
        f(l);
    }
}

/// Entry `old` was renamed to `new` (the caller's view); `exchange`:
/// RENAME_EXCHANGE, the two swapped.
pub fn renamed(old: &str, new: &str, exchange: bool) {
    let (_, root) = context();
    let (o, n) = (
        super::path::abs_path(&root, old),
        super::path::abs_path(&root, new),
    );
    each(|l| {
        let mut a = l.abs.lock();
        let to = if let Some(rest) = under(&a, &o) {
            alloc::format!("{n}{rest}")
        } else if let Some(rest) = under(&a, &n).filter(|_| exchange) {
            alloc::format!("{o}{rest}")
        } else {
            return;
        };
        *a = to;
    });
}

/// Entry `path` (the caller's view) was removed.
pub fn removed(path: &str) {
    let (_, root) = context();
    let p = super::path::abs_path(&root, path);
    each(|l| {
        if *l.abs.lock() == p {
            l.deleted.store(true, Ordering::Relaxed);
        }
    });
}
