//! Namespaces. User, UTS, mount, IPC, PID and network namespaces are per process
//! (unshare, clone CLONE_NEW*, setns); each non-user namespace is owned by
//! the user namespace it was created in, which scopes CAP_SYS_ADMIN over
//! it. A process's PID namespace is fixed; unshare/setns change the one
//! its children are created in. Cgroup and time namespaces exist only as
//! the initial ones.
use crate::errno::*;
use crate::fs::path::{self, MntNs};
use crate::fs::{Kind, Node, Stat, Timespec};
use crate::sync::SpinLock;
use crate::task::cred::{self, ns_capable};
use crate::userns::{self, UserNs};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

pub const CLONE_NEWTIME: u64 = 0x80;
pub const CLONE_NEWNS: u64 = 0x2_0000;
pub const CLONE_NEWCGROUP: u64 = 0x200_0000;
pub const CLONE_NEWUTS: u64 = 0x400_0000;
pub const CLONE_NEWIPC: u64 = 0x800_0000;
pub const CLONE_NEWUSER: u64 = 0x1000_0000;
pub const CLONE_NEWPID: u64 = 0x2000_0000;
pub const CLONE_NEWNET: u64 = 0x4000_0000;
/// Namespaces that can be created.
pub const SUPPORTED: u64 =
    CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET;
/// Namespaces owned by a user namespace (all supported but the user one).
const OWNED: u64 = CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWPID | CLONE_NEWNET;
/// Every namespace flag.
pub const ALL: u64 =
    SUPPORTED | CLONE_NEWTIME | CLONE_NEWCGROUP | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET;

/// Initial namespace inode numbers (as Linux: PROC_*_INIT_INO).
pub const INIT_MNT_ID: u64 = 0xF000_0000;
const INIT_IPC_ID: u64 = 0xEFFF_FFFF;
const INIT_UTS_ID: u64 = 0xEFFF_FFFE;
const INIT_CGROUP_ID: u64 = 0xEFFF_FFFB;
const INIT_TIME_ID: u64 = 0xEFFF_FFFA;
pub const INIT_NET_ID: u64 = 0xF000_0098;
/// st_dev of namespace files (nsfs).
pub const NSFS_DEV: u64 = 4;

static NEXT_ID: AtomicU64 = AtomicU64::new(0xF000_0100);

pub fn new_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

pub struct Uts {
    pub id: u64,
    pub owner: Arc<UserNs>,
    /// (nodename, domainname): raw bytes, at most 64 each.
    pub names: SpinLock<(Vec<u8>, Vec<u8>)>,
}

pub struct Ipc {
    pub id: u64,
    pub owner: Arc<UserNs>,
    /// System V objects.
    pub sysv: crate::ipc::State,
}

/// A process's namespaces.
#[derive(Clone)]
pub struct Namespaces {
    pub user: Arc<UserNs>,
    pub uts: Arc<Uts>,
    pub mnt: Arc<MntNs>,
    pub ipc: Arc<Ipc>,
    /// The process's own PID namespace, and the one for its children.
    pub pid: Arc<crate::pidns::PidNs>,
    pub pid_children: Arc<crate::pidns::PidNs>,
    pub net: Arc<crate::net::NetNs>,
}

static INIT: SpinLock<Option<Namespaces>> = SpinLock::new(None);

/// The initial namespaces.
pub fn init() -> Namespaces {
    INIT.lock()
        .get_or_insert_with(|| Namespaces {
            user: userns::init(),
            uts: Arc::new(Uts {
                id: INIT_UTS_ID,
                owner: userns::init(),
                names: SpinLock::new((b"lynux".to_vec(), b"(none)".to_vec())),
            }),
            mnt: path::init_mnt(),
            ipc: Arc::new(Ipc {
                id: INIT_IPC_ID,
                owner: userns::init(),
                sysv: crate::ipc::State::new(),
            }),
            pid: crate::pidns::init(),
            pid_children: crate::pidns::init(),
            net: crate::net::init_ns(),
        })
        .clone()
}

impl Namespaces {
    /// New UTS/mount/IPC namespaces for those bits in `flags`, owned by
    /// this set's user namespace; others shared.
    pub fn copy(&self, flags: u64) -> Namespaces {
        let mut n = self.clone();
        let owner = &self.user;
        if flags & CLONE_NEWUTS != 0 {
            n.uts = Arc::new(Uts {
                id: new_id(),
                owner: owner.clone(),
                names: SpinLock::new(self.uts.names.lock().clone()),
            });
        }
        if flags & CLONE_NEWNS != 0 {
            n.mnt = self.mnt.copy(owner.clone());
        }
        if flags & CLONE_NEWIPC != 0 {
            n.ipc = Arc::new(Ipc {
                id: new_id(),
                owner: owner.clone(),
                sysv: crate::ipc::State::new(),
            });
        }
        if flags & CLONE_NEWNET != 0 {
            n.net = crate::net::NetNs::create(owner.clone());
        }
        n
    }

    /// The namespace set after creating the CLONE_NEW* namespaces in
    /// `flags` for a process with credentials `c` in this set. A new user
    /// namespace comes first and owns the others; creating those needs
    /// CAP_SYS_ADMIN in the (new) user namespace. Returns whether a user
    /// namespace was created (the credentials then enter it).
    fn create(&self, flags: u64, c: &cred::Cred) -> KResult<(Namespaces, bool)> {
        let mut n = self.clone();
        let user = flags & CLONE_NEWUSER != 0;
        if user {
            n.user = self.user.create(c.euid, c.egid)?;
        } else if flags & OWNED != 0 && !c.capable(CAP_SYS_ADMIN) {
            return Err(EPERM);
        }
        if flags & CLONE_NEWPID != 0 {
            // Once per process: its children's namespace must still be its own.
            if !Arc::ptr_eq(&self.pid, &self.pid_children) {
                return Err(EINVAL);
            }
            n.pid_children = self.pid_children.create(n.user.clone())?;
        }
        Ok((n.copy(flags & OWNED), user))
    }
}

/// The caller's namespaces.
pub fn current() -> Namespaces {
    if crate::task::has_current() {
        crate::task::current().process.ns.lock().clone()
    } else {
        init()
    }
}

/// Namespace types, in /proc/<pid>/ns order.
pub const KINDS: [&str; 9] = [
    "cgroup",
    "ipc",
    "mnt",
    "net",
    "pid",
    "pid_for_children",
    "time",
    "user",
    "uts",
];

fn flag_of(kind: &str) -> u64 {
    match kind {
        "cgroup" => CLONE_NEWCGROUP,
        "ipc" => CLONE_NEWIPC,
        "mnt" => CLONE_NEWNS,
        "net" => CLONE_NEWNET,
        "pid" | "pid_for_children" => CLONE_NEWPID,
        "time" => CLONE_NEWTIME,
        "user" => CLONE_NEWUSER,
        _ => CLONE_NEWUTS,
    }
}

fn id_of(ns: &Namespaces, kind: &str) -> u64 {
    match kind {
        "cgroup" => INIT_CGROUP_ID,
        "ipc" => ns.ipc.id,
        "mnt" => ns.mnt.id,
        "net" => ns.net.id,
        "pid" => ns.pid.id,
        "pid_for_children" => ns.pid_children.id,
        "time" => INIT_TIME_ID,
        "user" => ns.user.id,
        _ => ns.uts.id,
    }
}

/// An open namespace file (/proc/<pid>/ns/<kind>): pins that namespace.
pub struct NsFile {
    kind: &'static str,
    ns: Namespaces,
}

impl NsFile {
    pub fn node(kind: &'static str, ns: Namespaces) -> Arc<dyn Node> {
        Arc::new(NsFile { kind, ns })
    }
    /// The readlink text, e.g. "uts:[4026531838]".
    pub fn name(kind: &str, ns: &Namespaces) -> String {
        let k = if kind == "pid_for_children" {
            "pid"
        } else {
            kind
        };
        alloc::format!("{}:[{}]", k, id_of(ns, kind))
    }
}

impl Node for NsFile {
    fn stat(&self) -> Stat {
        let t = Timespec::default();
        Stat {
            dev: NSFS_DEV,
            ino: id_of(&self.ns, self.kind),
            mode: crate::fs::S_IFREG | 0o444,
            nlink: 1,
            uid: 0,
            gid: 0,
            rdev: 0,
            size: 0,
            blocks: 0,
            atime: t,
            mtime: t,
            ctime: t,
        }
    }
    fn kind(&self) -> Kind {
        Kind::File
    }
    fn read_at(&self, _off: u64, _buf: &mut [u8], _nb: bool) -> KResult<usize> {
        Err(EINVAL)
    }
    fn open(self: Arc<Self>, _flags: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

fn single_threaded() -> bool {
    crate::task::current().process.threads.lock().len() == 1
}

pub const CAP_SYS_ADMIN: u32 = 21;

/// The caller's root is not its mount namespace's root (Linux
/// current_chrooted).
fn chrooted() -> bool {
    let root = crate::task::current().fs().lock().root.clone();
    !Arc::ptr_eq(&root, &path::root())
}

/// clone(2): validate the namespace bits of `flags` and build the child's
/// namespaces; true if the child enters a new user namespace.
pub fn for_clone(flags: u64) -> KResult<(Namespaces, bool)> {
    let me = current();
    let new = flags & ALL;
    if new == 0 {
        return Ok((me, false));
    }
    if new & !SUPPORTED != 0 {
        return Err(EINVAL);
    }
    // A new mount or user namespace can't share the fs context (root/cwd).
    if new & (CLONE_NEWNS | CLONE_NEWUSER) != 0 && flags & 0x200 != 0 {
        return Err(EINVAL);
    }
    if new & CLONE_NEWUSER != 0 && chrooted() {
        return Err(EPERM);
    }
    me.create(new, &crate::task::current().process.cred.lock())
}

/// unshare(2) for the namespace bits. Namespaces belong to the process, so
/// the caller must be single-threaded (the fs context is unshared by the
/// caller for CLONE_NEWUSER and CLONE_NEWNS).
pub fn unshare(flags: u64) -> KResult<()> {
    let new = flags & ALL;
    if new == 0 {
        return Ok(());
    }
    if new & !SUPPORTED != 0 || !single_threaded() {
        return Err(EINVAL);
    }
    if new & CLONE_NEWUSER != 0 && chrooted() {
        return Err(EPERM);
    }
    let p = &crate::task::current().process;
    let c = *p.cred.lock();
    let old = current();
    let (n, user) = old.create(new, &c)?;
    *p.ns.lock() = n;
    if new & CLONE_NEWIPC != 0 {
        crate::ipc::leave(p.pid, &old.ipc);
    }
    if user {
        let mut c = p.cred.lock();
        cred::enter_ns(&mut c);
    }
    Ok(())
}

/// setns(2) with a namespace file: join that namespace.
pub fn setns_file(f: &NsFile, nstype: u64) -> KResult<()> {
    let flag = flag_of(f.kind);
    if nstype != 0 && nstype != flag {
        return Err(EINVAL);
    }
    if f.kind == "pid" {
        let mut ns = f.ns.clone();
        ns.pid_children = ns.pid.clone();
        return join(&ns, flag);
    }
    join(&f.ns, flag)
}

/// setns(2) with a pidfd: join the given namespaces of that process.
pub fn setns_process(target: &crate::task::Process, nstype: u64) -> KResult<()> {
    if nstype == 0 || nstype & !ALL != 0 {
        return Err(EINVAL);
    }
    let mut ns = target.ns.lock().clone();
    ns.pid_children = ns.pid.clone(); // a pidfd names the process's own
    join(&ns, nstype)
}

/// Join the namespaces of `src` selected by `flags` (Linux setns with
/// commit-or-nothing semantics). A user namespace is joined first: it must
/// differ from the caller's, and the caller needs CAP_SYS_ADMIN in it; the
/// credentials then hold every capability there. Each other namespace needs
/// CAP_SYS_ADMIN in its owner and in the caller's (new) user namespace; a
/// mount namespace also CAP_SYS_CHROOT.
fn join(src: &Namespaces, flags: u64) -> KResult<()> {
    let cur = current();
    let t = crate::task::current();
    if flags & (CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWNET) != 0
        && !single_threaded()
    {
        return Err(EINVAL);
    }
    // Joining a mount or user namespace changes root/cwd or the credentials
    // of the fs context: it must not be shared with another task
    // (clone(CLONE_FS) without CLONE_THREAD).
    if flags & (CLONE_NEWNS | CLONE_NEWUSER) != 0 && Arc::strong_count(&t.inner.lock().fs) > 1 {
        return Err(EINVAL);
    }
    let mut n = cur.clone();
    let mut c = *t.process.cred.lock();
    let user = flags & CLONE_NEWUSER != 0 && !Arc::ptr_eq(&src.user, &cur.user);
    if flags & CLONE_NEWUSER != 0 {
        if !user {
            return Err(EINVAL); // already a member
        }
        if !cred::cred_ns_capable(&c, &cur.user, &src.user, CAP_SYS_ADMIN) {
            return Err(EPERM);
        }
        n.user = src.user.clone();
        cred::enter_ns(&mut c);
    }
    // Checks against the (possibly new) credentials and user namespace.
    let may = |owner: &UserNs, cap: u32| {
        cred::cred_ns_capable(&c, &n.user, owner, cap) && c.capable(CAP_SYS_ADMIN)
    };
    if flags & CLONE_NEWUTS != 0 {
        if !may(&src.uts.owner, CAP_SYS_ADMIN) {
            return Err(EPERM);
        }
        n.uts = src.uts.clone();
    }
    if flags & CLONE_NEWIPC != 0 {
        if !may(&src.ipc.owner, CAP_SYS_ADMIN) {
            return Err(EPERM);
        }
        n.ipc = src.ipc.clone();
    }
    if flags & CLONE_NEWNET != 0 {
        if !may(&src.net.owner, CAP_SYS_ADMIN) {
            return Err(EPERM);
        }
        n.net = src.net.clone();
    }
    if flags & CLONE_NEWNS != 0 {
        if !may(&src.mnt.owner, CAP_SYS_ADMIN) || !c.capable(cred::CAP_SYS_CHROOT) {
            return Err(EPERM);
        }
        n.mnt = src.mnt.clone();
    }
    if flags & CLONE_NEWPID != 0 {
        // Children may go into our own PID namespace or one below it.
        let target = &src.pid_children;
        if !cur.pid.covers(target) {
            return Err(EINVAL);
        }
        if !may(&target.owner, CAP_SYS_ADMIN) {
            return Err(EPERM);
        }
        n.pid_children = target.clone();
    }
    let left_ipc = !Arc::ptr_eq(&cur.ipc, &n.ipc);
    *t.process.ns.lock() = n;
    if left_ipc {
        crate::ipc::leave(t.process.pid, &cur.ipc);
    }
    if user {
        *t.process.cred.lock() = c;
    }
    if flags & CLONE_NEWNS != 0 {
        // As Linux: root and cwd move to the namespace's root.
        let root = path::root();
        let fs = t.fs();
        let mut f = fs.lock();
        f.root = root.clone();
        f.cwd = path::Base {
            node: root,
            path: "/".into(),
        };
    }
    Ok(())
}

/// sethostname / setdomainname.
pub fn set_name(name: &[u8], domain: bool) -> KResult<()> {
    let ns = current();
    if !ns_capable(&ns.uts.owner, CAP_SYS_ADMIN) {
        return Err(EPERM);
    }
    if name.len() > 64 {
        return Err(EINVAL);
    }
    let mut n = ns.uts.names.lock();
    if domain {
        n.1 = name.to_vec()
    } else {
        n.0 = name.to_vec()
    }
    Ok(())
}
