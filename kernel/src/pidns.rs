//! PID namespaces (Linux pid_namespace.c). Processes and threads keep their
//! global (initial-namespace) ids internally; each other namespace numbers
//! the tasks created in it or below from 1, and syscalls and /proc translate
//! between the caller's numbers and global ids. The task numbered 1 is the
//! namespace's init: it reaps orphans there, and the namespace dies with it.
use crate::errno::*;
use crate::sync::SpinLock;
use crate::task::{self, Process, Task};
use crate::userns::UserNs;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Nesting limit (Linux MAX_PID_NS_LEVEL).
pub const MAX_LEVEL: u32 = 32;

struct State {
    next: u32,
    /// local number -> global id, and back.
    to_global: BTreeMap<u32, u32>,
    to_local: BTreeMap<u32, u32>,
    /// The init process died: no new tasks (fork fails with ENOMEM).
    dead: bool,
}

pub struct PidNs {
    pub id: u64,
    pub parent: Option<Arc<PidNs>>,
    pub level: u32,
    /// The user namespace whose CAP_SYS_ADMIN governs it.
    pub owner: Arc<UserNs>,
    st: SpinLock<State>,
}

static INIT: SpinLock<Option<Arc<PidNs>>> = SpinLock::new(None);

fn state() -> State {
    State {
        next: 1,
        to_global: BTreeMap::new(),
        to_local: BTreeMap::new(),
        dead: false,
    }
}

/// The initial PID namespace (local numbers are the global ids).
pub fn init() -> Arc<PidNs> {
    INIT.lock()
        .get_or_insert_with(|| {
            let ns = Arc::new(PidNs {
                id: crate::ns::INIT_PID_ID,
                parent: None,
                level: 0,
                owner: crate::userns::init(),
                st: SpinLock::new(state()),
            });
            crate::ns::register(&ns, crate::ns::CLONE_NEWPID, ns.id, ns.owner.id);
            ns
        })
        .clone()
}

/// The caller's PID namespace (its own, not the one for its children).
pub fn current() -> Arc<PidNs> {
    if task::has_current() {
        task::current().process.ns.lock().pid.clone()
    } else {
        init()
    }
}

impl PidNs {
    pub fn is_init(&self) -> bool {
        self.parent.is_none()
    }

    /// A child namespace owned by `owner`.
    pub fn create(self: &Arc<Self>, owner: Arc<UserNs>) -> KResult<Arc<PidNs>> {
        if self.level >= MAX_LEVEL {
            return Err(ENOSPC);
        }
        let ns = Arc::new(PidNs {
            id: crate::ns::new_id(),
            parent: Some(self.clone()),
            level: self.level + 1,
            owner,
            st: SpinLock::new(state()),
        });
        crate::ns::register(&ns, crate::ns::CLONE_NEWPID, ns.id, ns.owner.id);
        Ok(ns)
    }

    /// The number of global id `g` here (0: not visible).
    pub fn nr(&self, g: u32) -> u32 {
        if self.is_init() {
            return g;
        }
        self.st.lock().to_local.get(&g).copied().unwrap_or(0)
    }

    /// The global id of number `nr` here.
    pub fn global(&self, nr: u32) -> Option<u32> {
        if self.is_init() {
            return Some(nr);
        }
        self.st.lock().to_global.get(&nr).copied()
    }

    /// Whether this is `ns` or one of its ancestors.
    pub fn covers(&self, ns: &PidNs) -> bool {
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

    /// kernel.ns_last_pid read in this namespace: the cursor less one (the
    /// last number given, or what a write set).
    pub fn last(&self) -> u32 {
        if self.is_init() {
            return task::last_tid();
        }
        self.st.lock().next.saturating_sub(1)
    }

    /// Writing kernel.ns_last_pid here: numbering resumes after `last`.
    pub fn set_last(&self, last: u32) {
        if self.is_init() {
            task::set_last_tid(last);
        } else {
            self.st.lock().next = last + 1;
        }
    }

    /// Whether its init, or an ancestor's, has died.
    pub fn dying(&self) -> bool {
        let mut n = Some(self);
        while let Some(x) = n {
            if x.st.lock().dead {
                return true;
            }
            n = x.parent.as_deref();
        }
        false
    }

    /// The namespace's init process (number 1), if alive.
    pub fn reaper(&self) -> Option<Arc<Process>> {
        task::find_process(self.global(1)?).filter(|p| p.zombie.lock().is_none())
    }
}

/// A new task's global id, for `ns`: free, or the one `want` has for the
/// initial namespace. `want` (clone3's set_tid): numbers for `ns` and its
/// ancestors in turn, checked here; `attach` takes them (alloc_pid).
pub fn choose(ns: &Arc<PidNs>, want: &[i32]) -> KResult<task::NewTid> {
    if want.len() > ns.level as usize + 1 {
        return Err(EINVAL);
    }
    let max = task::PID_MAX.load(core::sync::atomic::Ordering::Relaxed);
    let mut n: &PidNs = ns;
    for &nr in want {
        // The first of a namespace is its init.
        if nr < 1 || nr as u32 >= max || nr != 1 && n.global(1).is_none() {
            return Err(EINVAL);
        }
        use crate::task::cred::{CAP_CHECKPOINT_RESTORE, CAP_SYS_ADMIN, ns_capable};
        if !ns_capable(&n.owner, CAP_CHECKPOINT_RESTORE) && !ns_capable(&n.owner, CAP_SYS_ADMIN) {
            return Err(EPERM);
        }
        if n.is_init() {
            return task::NewTid::exactly(nr as u32);
        }
        n = n.parent.as_deref().unwrap();
    }
    Ok(task::NewTid::any())
}

/// Number global id `g` in `ns` and each ancestor (a new task there), as
/// `want` says if it does (EEXIST). ENOMEM once the namespace's init has
/// died, as Linux.
pub fn attach(ns: &Arc<PidNs>, g: u32, want: &[i32]) -> KResult<()> {
    let mut done: Vec<&PidNs> = Vec::new();
    let mut n: &PidNs = ns;
    while !n.is_init() {
        {
            let mut st = n.st.lock();
            if st.dead {
                drop(st);
                for d in done {
                    unattach_one(d, g);
                }
                return Err(ENOMEM);
            }
            if let Some(&nr) = want.get(done.len()) {
                let nr = nr as u32;
                if st.to_global.contains_key(&nr) {
                    drop(st);
                    for d in done {
                        unattach_one(d, g);
                    }
                    return Err(EEXIST);
                }
                st.to_global.insert(nr, g);
                st.to_local.insert(g, nr);
                drop(st);
                done.push(n);
                n = n.parent.as_deref().unwrap();
                continue;
            }
            // As alloc_pid's idr_alloc_cyclic: the first free number from
            // the cursor, wrapping at pid_max to 300 (or 1 if the cursor
            // never passed 300).
            let max = task::PID_MAX
                .load(core::sync::atomic::Ordering::Relaxed)
                .max(2);
            let min = if st.next > 300 { 300 } else { 1 };
            let mut nr = st.next;
            let mut tries = 0;
            while nr >= max || st.to_global.contains_key(&nr) {
                nr = if nr >= max { min } else { nr + 1 };
                tries += 1;
                if tries > max {
                    drop(st);
                    for d in done {
                        unattach_one(d, g);
                    }
                    return Err(EAGAIN);
                }
            }
            st.next = nr + 1;
            st.to_global.insert(nr, g);
            st.to_local.insert(g, nr);
        }
        done.push(n);
        n = n.parent.as_deref().unwrap();
    }
    Ok(())
}

fn detach_one(n: &PidNs, g: u32) {
    let mut st = n.st.lock();
    if let Some(nr) = st.to_local.remove(&g) {
        st.to_global.remove(&nr);
    }
}

/// Undo a just-made allocation: the number is handed out again if it was
/// the last one (so a namespace whose first task failed still gets 1).
fn unattach_one(n: &PidNs, g: u32) {
    let mut st = n.st.lock();
    if let Some(nr) = st.to_local.remove(&g) {
        st.to_global.remove(&nr);
        if st.next == nr + 1 {
            st.next = nr;
        }
    }
}

/// Release the numbers of global id `g` (the task is gone).
pub fn detach(ns: &PidNs, g: u32) {
    let mut n = Some(ns);
    while let Some(x) = n {
        if !x.is_init() {
            detach_one(x, g);
        }
        n = x.parent.as_deref();
    }
}

/// The init of `ns` died: no more tasks there, and every process in it
/// (and below) is killed.
pub fn kill_all(ns: &Arc<PidNs>) {
    ns.st.lock().dead = true;
    for p in task::all_processes() {
        let pns = p.ns.lock().pid.clone();
        if ns.covers(&pns) && p.zombie.lock().is_none() {
            crate::task::signal::send_process(&p, crate::task::signal::SIGKILL);
        }
    }
}

/// Global id `g` as the caller sees it (0 if outside its namespace).
pub fn vnr(g: u32) -> u32 {
    current().nr(g)
}

/// The process numbered `nr` in the caller's namespace.
pub fn find_process(nr: u32) -> Option<Arc<Process>> {
    if nr == 0 {
        return None;
    }
    task::find_process(current().global(nr)?)
}

/// The task (thread) numbered `nr` in the caller's namespace.
pub fn find_task(nr: u32) -> Option<Arc<Task>> {
    if nr == 0 {
        return None;
    }
    task::find_task(current().global(nr)?)
}

/// Every process visible in the caller's namespace.
pub fn visible_processes() -> Vec<Arc<Process>> {
    let ns = current();
    task::all_processes()
        .into_iter()
        .filter(|p| ns.nr(p.pid) != 0)
        .collect()
}

/// A process group or session id from the caller (its number) as a global
/// id; 0 if no such number.
pub fn global_id(nr: u32) -> u32 {
    current().global(nr).unwrap_or(0)
}
