//! User namespaces (Linux user_namespace.c): id maps between a namespace's
//! uids/gids and kernel ids, written once through /proc/<pid>/{uid,gid}_map,
//! and the namespace tree that scopes capabilities. Credentials hold kernel
//! ids; syscalls translate at the boundary.
use crate::errno::*;
use crate::sync::SpinLock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// An id with no mapping (Linux INVALID_UID).
pub const INVALID: u32 = u32::MAX;
/// What an unmapped id reads as (/proc/sys/kernel/overflowuid).
pub const OVERFLOW: u32 = 65534;
/// Nesting limit: namespaces below level 32 may have children.
const MAX_PARENT_LEVEL: u32 = 32;
const MAX_EXTENTS: usize = 340;

/// `count` ids from `first` in the namespace map to kernel ids from `lower`.
#[derive(Clone, Copy)]
struct Extent {
    first: u32,
    lower: u32,
    count: u32,
}

struct State {
    /// uid, gid and projid maps; None until written.
    maps: [Option<Vec<Extent>>; 3],
    /// setgroups(2) allowed ("allow" in /proc/<pid>/setgroups).
    setgroups: bool,
}

pub struct UserNs {
    pub id: u64,
    pub parent: Option<Arc<UserNs>>,
    pub level: u32,
    /// The creator's effective uid and gid (kernel ids).
    pub owner: u32,
    pub group: u32,
    st: SpinLock<State>,
}

static INIT: SpinLock<Option<Arc<UserNs>>> = SpinLock::new(None);

/// The id maps: /proc/PID/{uid,gid,projid}_map.
pub const UID: usize = 0;
pub const GID: usize = 1;
pub const PROJID: usize = 2;

/// The initial user namespace (identity maps).
pub fn init() -> Arc<UserNs> {
    INIT.lock()
        .get_or_insert_with(|| {
            let ns = Arc::new(UserNs {
                id: crate::ns::INIT_USER_ID,
                parent: None,
                level: 0,
                owner: 0,
                group: 0,
                st: SpinLock::new(State {
                    maps: [None, None, None],
                    setgroups: true,
                }),
            });
            crate::ns::register(&ns, crate::ns::CLONE_NEWUSER, ns.id, 0);
            ns
        })
        .clone()
}

/// The caller's user namespace.
pub fn current() -> Arc<UserNs> {
    if crate::task::has_current() {
        crate::task::current().process.ns.lock().user.clone()
    } else {
        init()
    }
}

/// Map `id` in the caller's namespace to a kernel id (None: unmapped).
pub fn down(id: u32, gid: bool) -> Option<u32> {
    current().down(id, gid)
}

/// A kernel id as the caller sees it (OVERFLOW when unmapped).
pub fn munge(kid: u32, gid: bool) -> u32 {
    current().munge(kid, gid)
}

/// A set*id/chown argument: -1 is `keep`, otherwise it must be mapped.
pub fn arg(id: u32, gid: bool, keep: u32) -> KResult<u32> {
    if id == INVALID {
        Ok(keep)
    } else {
        down(id, gid).ok_or(EINVAL)
    }
}

impl UserNs {
    pub fn is_init(&self) -> bool {
        self.parent.is_none()
    }

    /// The kernel id range for `count` (>= 1) ids from `id` if one extent
    /// contains all of it.
    fn down_range(&self, id: u32, count: u32, k: usize) -> Option<u32> {
        if self.is_init() {
            return Some(id);
        }
        let st = self.st.lock();
        st.maps[k]
            .as_ref()?
            .iter()
            .find(|e| {
                let off = id.wrapping_sub(e.first);
                off < e.count && e.count.checked_sub(count).is_some_and(|room| off <= room)
            })
            .map(|e| e.lower + (id - e.first))
    }

    pub fn down(&self, id: u32, gid: bool) -> Option<u32> {
        if id == INVALID {
            return None;
        }
        self.down_range(id, 1, gid as usize)
    }

    pub fn up(&self, kid: u32, gid: bool) -> Option<u32> {
        self.up_k(kid, gid as usize)
    }

    /// `up` for map `k` (UID, GID or PROJID).
    fn up_k(&self, kid: u32, k: usize) -> Option<u32> {
        if kid == INVALID {
            return None;
        }
        if self.is_init() {
            return Some(kid);
        }
        let st = self.st.lock();
        st.maps[k]
            .as_ref()?
            .iter()
            .find(|e| kid.wrapping_sub(e.lower) < e.count)
            .map(|e| e.first + (kid - e.lower))
    }

    pub fn munge(&self, kid: u32, gid: bool) -> u32 {
        self.up(kid, gid).unwrap_or(OVERFLOW)
    }

    /// The kernel uid of this namespace's root (INVALID if unmapped).
    pub fn root(&self) -> u32 {
        self.down(0, false).unwrap_or(INVALID)
    }

    /// The closest of this and its ancestors where both ids are mapped.
    pub fn having(self: &Arc<Self>, uid: u32, gid: u32) -> Arc<UserNs> {
        let mut n = self;
        while let Some(p) = &n.parent {
            if n.up(uid, false).is_some() && n.up(gid, true).is_some() {
                break;
            }
            n = p;
        }
        n.clone()
    }

    /// Whether this is `ns` or one of its ancestors.
    pub fn covers(&self, ns: &UserNs) -> bool {
        let mut n = ns;
        loop {
            if core::ptr::eq(n, self) {
                return true;
            }
            match &n.parent {
                Some(p) => n = p,
                None => return false,
            }
        }
    }

    /// setgroups(2) is possible: always in the initial namespace, elsewhere
    /// once the gid map is written and "deny" wasn't.
    pub fn may_setgroups(&self) -> bool {
        let st = self.st.lock();
        self.is_init() || (st.maps[1].is_some() && st.setgroups)
    }

    /// A child namespace owned by `owner`/`group` (kernel ids), which must
    /// be mapped here.
    pub fn create(self: &Arc<Self>, owner: u32, group: u32) -> KResult<Arc<UserNs>> {
        if self.level > MAX_PARENT_LEVEL {
            return Err(ENOSPC);
        }
        if self.up(owner, false).is_none() || self.up(group, true).is_none() {
            return Err(EPERM);
        }
        let setgroups = self.st.lock().setgroups;
        let ns = Arc::new(UserNs {
            id: crate::ns::new_id(),
            parent: Some(self.clone()),
            level: self.level + 1,
            owner,
            group,
            st: SpinLock::new(State {
                maps: [None, None, None],
                setgroups,
            }),
        });
        crate::ns::register(&ns, crate::ns::CLONE_NEWUSER, ns.id, self.id);
        Ok(ns)
    }

    /// /proc/<pid>/{uid,gid}_map as read from namespace `reader`: lower ids
    /// are shown in the reader's namespace, or the parent's when the reader
    /// is in this one.
    /// `k` is UID, GID or PROJID.
    pub fn show_map(&self, k: usize, reader: &Arc<UserNs>) -> String {
        let lower_ns: &UserNs = match &self.parent {
            Some(p) if core::ptr::eq(reader.as_ref(), self) => p,
            _ => reader,
        };
        let ext: Vec<Extent> = if self.is_init() {
            alloc::vec![Extent {
                first: 0,
                lower: 0,
                count: INVALID
            }]
        } else {
            self.st.lock().maps[k].clone().unwrap_or_default()
        };
        let mut s = String::new();
        for e in ext {
            let lower = lower_ns.up_k(e.lower, k).unwrap_or(INVALID);
            s += &alloc::format!("{:>10} {:>10} {:>10}\n", e.first, lower, e.count);
        }
        s
    }

    /// /proc/<pid>/setgroups contents.
    pub fn show_setgroups(&self) -> &'static str {
        if self.st.lock().setgroups {
            "allow\n"
        } else {
            "deny\n"
        }
    }

    /// Write /proc/<pid>/setgroups: "deny" before the gid map is written,
    /// or "allow" while not denied. Needs CAP_SYS_ADMIN in this namespace.
    pub fn write_setgroups(&self, off: u64, text: &[u8]) -> KResult<usize> {
        if off != 0 {
            return Err(EINVAL);
        }
        let s = core::str::from_utf8(text).map_err(|_| EINVAL)?.trim_end();
        let allow = match s {
            "allow" => true,
            "deny" => false,
            _ => return Err(EINVAL),
        };
        if !crate::task::cred::ns_capable(self, crate::ns::CAP_SYS_ADMIN) {
            return Err(EPERM);
        }
        let mut st = self.st.lock();
        if allow && !st.setgroups || !allow && st.maps[1].is_some() {
            return Err(EPERM);
        }
        st.setgroups = allow;
        Ok(text.len())
    }

    /// Write a map ("first lower count" lines, lower ids in the parent
    /// namespace), once, from this namespace or its parent. Without
    /// CAP_SET[UG]ID in the parent only the owner may map its own effective
    /// id (a gid only after setgroups is denied).
    /// Project ids (PROJID) need no capability beyond that.
    pub fn write_map(&self, k: usize, off: u64, text: &[u8]) -> KResult<usize> {
        let gid = k == GID;
        let parent = self.parent.as_ref().ok_or(EPERM)?;
        if off != 0 || text.len() >= 4096 {
            return Err(EINVAL);
        }
        let me = current();
        if !core::ptr::eq(me.as_ref(), self) && !core::ptr::eq(me.as_ref(), parent.as_ref()) {
            return Err(EPERM);
        }
        if !crate::task::cred::ns_capable(self, crate::ns::CAP_SYS_ADMIN) {
            return Err(EPERM);
        }
        let s = core::str::from_utf8(text).map_err(|_| EINVAL)?;
        let mut ext: Vec<Extent> = Vec::new();
        for line in s.split('\n').filter(|l| !l.trim().is_empty()) {
            let v: Vec<u32> = line
                .split_ascii_whitespace()
                .map(|w| w.parse::<u32>().map_err(|_| EINVAL))
                .collect::<KResult<_>>()?;
            let [first, lower, count] = v[..] else {
                return Err(EINVAL);
            };
            let end_ok = |a: u32| a.checked_add(count).is_some_and(|e| e != 0);
            if count == 0 || !end_ok(first) || !end_ok(lower) {
                return Err(EINVAL);
            }
            // Neither the ids nor the lower ids of two extents may overlap.
            if ext.iter().any(|e| {
                first < e.first + e.count && e.first < first + count
                    || lower < e.lower + e.count && e.lower < lower + count
            }) {
                return Err(EINVAL);
            }
            ext.push(Extent {
                first,
                lower,
                count,
            });
        }
        if ext.is_empty() || ext.len() > MAX_EXTENTS {
            return Err(EINVAL);
        }
        // Lower ids are the writer's parent-namespace ids: to kernel ids.
        for e in ext.iter_mut() {
            e.lower = parent.down_range(e.lower, e.count, k).ok_or(EPERM)?;
        }
        let (c, _) = crate::task::cred::current_cred();
        let cap = if gid {
            crate::task::cred::CAP_SETGID
        } else {
            crate::task::cred::CAP_SETUID
        };
        let own = ext.len() == 1
            && ext[0].count == 1
            && c.euid == self.owner
            && if gid {
                ext[0].lower == c.egid
            } else {
                ext[0].lower == c.euid
            };
        let privileged = crate::task::cred::ns_capable(parent, cap);
        let mut st = self.st.lock();
        if st.maps[k].is_some() {
            return Err(EPERM);
        }
        if k != PROJID && !privileged && !(own && (!gid || !st.setgroups)) {
            return Err(EPERM);
        }
        st.maps[k] = Some(ext);
        Ok(text.len())
    }
}
