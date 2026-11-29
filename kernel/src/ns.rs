//! Namespaces. UTS, mount and IPC namespaces are per process (unshare,
//! clone CLONE_NEW*, setns). User, PID, network, cgroup and time namespaces
//! exist only as the initial ones.
use crate::errno::*;
use crate::fs::path::{self, MntNs};
use crate::fs::{Kind, Node, Stat, Timespec};
use crate::sync::SpinLock;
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
pub const SUPPORTED: u64 = CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC;
/// Every namespace flag.
pub const ALL: u64 =
    SUPPORTED | CLONE_NEWTIME | CLONE_NEWCGROUP | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET;

/// Initial namespace inode numbers (as Linux: PROC_*_INIT_INO).
pub const INIT_MNT_ID: u64 = 0xF000_0000;
const INIT_IPC_ID: u64 = 0xEFFF_FFFF;
const INIT_UTS_ID: u64 = 0xEFFF_FFFE;
const INIT_USER_ID: u64 = 0xEFFF_FFFD;
const INIT_PID_ID: u64 = 0xEFFF_FFFC;
const INIT_CGROUP_ID: u64 = 0xEFFF_FFFB;
const INIT_TIME_ID: u64 = 0xEFFF_FFFA;
const INIT_NET_ID: u64 = 0xF000_0098;
/// st_dev of namespace files (nsfs).
pub const NSFS_DEV: u64 = 4;

static NEXT_ID: AtomicU64 = AtomicU64::new(0xF000_0100);

pub fn new_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

pub struct Uts {
    pub id: u64,
    /// (nodename, domainname): raw bytes, at most 64 each.
    pub names: SpinLock<(Vec<u8>, Vec<u8>)>,
}

pub struct Ipc {
    pub id: u64,
}

/// A process's namespaces.
#[derive(Clone)]
pub struct Namespaces {
    pub uts: Arc<Uts>,
    pub mnt: Arc<MntNs>,
    pub ipc: Arc<Ipc>,
}

static INIT: SpinLock<Option<Namespaces>> = SpinLock::new(None);

/// The initial namespaces.
pub fn init() -> Namespaces {
    INIT.lock()
        .get_or_insert_with(|| Namespaces {
            uts: Arc::new(Uts {
                id: INIT_UTS_ID,
                names: SpinLock::new((b"lynux".to_vec(), b"(none)".to_vec())),
            }),
            mnt: path::init_mnt(),
            ipc: Arc::new(Ipc { id: INIT_IPC_ID }),
        })
        .clone()
}

impl Namespaces {
    /// New namespaces for the CLONE_NEW* bits in `flags`; others shared.
    pub fn copy(&self, flags: u64) -> Namespaces {
        let mut n = self.clone();
        if flags & CLONE_NEWUTS != 0 {
            n.uts = Arc::new(Uts {
                id: new_id(),
                names: SpinLock::new(self.uts.names.lock().clone()),
            });
        }
        if flags & CLONE_NEWNS != 0 {
            n.mnt = self.mnt.copy();
        }
        if flags & CLONE_NEWIPC != 0 {
            n.ipc = Arc::new(Ipc { id: new_id() });
        }
        n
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
pub const KINDS: [&str; 8] = ["cgroup", "ipc", "mnt", "net", "pid", "time", "user", "uts"];

fn flag_of(kind: &str) -> u64 {
    match kind {
        "cgroup" => CLONE_NEWCGROUP,
        "ipc" => CLONE_NEWIPC,
        "mnt" => CLONE_NEWNS,
        "net" => CLONE_NEWNET,
        "pid" => CLONE_NEWPID,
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
        "net" => INIT_NET_ID,
        "pid" => INIT_PID_ID,
        "time" => INIT_TIME_ID,
        "user" => INIT_USER_ID,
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
        alloc::format!("{}:[{}]", kind, id_of(ns, kind))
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

fn admin() -> KResult<()> {
    if crate::task::cred::capable(CAP_SYS_ADMIN) {
        Ok(())
    } else {
        Err(EPERM)
    }
}

pub const CAP_SYS_ADMIN: u32 = 21;

/// clone(2): validate the namespace bits of `flags` and build the child's
/// namespaces.
pub fn for_clone(flags: u64) -> KResult<Namespaces> {
    let me = current();
    let new = flags & ALL;
    if new == 0 {
        return Ok(me);
    }
    if new & !SUPPORTED != 0 {
        return Err(EINVAL);
    }
    // A new mount namespace can't share the fs context (root/cwd).
    if new & CLONE_NEWNS != 0 && flags & 0x200 != 0 {
        return Err(EINVAL);
    }
    admin()?;
    Ok(me.copy(new))
}

/// unshare(2) for the namespace bits. Namespaces belong to the process, so
/// the caller must be single-threaded.
pub fn unshare(flags: u64) -> KResult<()> {
    let new = flags & ALL;
    if new == 0 {
        return Ok(());
    }
    if new & !SUPPORTED != 0 || !single_threaded() {
        return Err(EINVAL);
    }
    admin()?;
    let p = &crate::task::current().process;
    let copied = p.ns.lock().copy(new);
    *p.ns.lock() = copied;
    Ok(())
}

/// setns(2) with a namespace file: join that namespace.
pub fn setns_file(f: &NsFile, nstype: u64) -> KResult<()> {
    let flag = flag_of(f.kind);
    if nstype != 0 && nstype != flag {
        return Err(EINVAL);
    }
    join(&f.ns, flag)
}

/// setns(2) with a pidfd: join the given namespaces of that process.
pub fn setns_process(target: &crate::task::Process, nstype: u64) -> KResult<()> {
    if nstype == 0 || nstype & !ALL != 0 {
        return Err(EINVAL);
    }
    let ns = target.ns.lock().clone();
    join(&ns, nstype)
}

fn join(src: &Namespaces, flags: u64) -> KResult<()> {
    admin()?;
    let cur = current();
    // Only the initial user/pid/net/cgroup/time namespaces exist: joining
    // them is a no-op (joining one's own user namespace is EINVAL).
    if flags & CLONE_NEWUSER != 0 {
        return Err(EINVAL);
    }
    if flags & (CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC) != 0 && !single_threaded() {
        return Err(EINVAL);
    }
    // Joining a mount namespace resets root/cwd: the fs context must not be
    // shared with another task (clone(CLONE_FS) without CLONE_THREAD).
    let t = crate::task::current();
    if flags & CLONE_NEWNS != 0 && Arc::strong_count(&t.inner.lock().fs) > 1 {
        return Err(EINVAL);
    }
    let mut n = cur.clone();
    if flags & CLONE_NEWUTS != 0 {
        n.uts = src.uts.clone();
    }
    if flags & CLONE_NEWIPC != 0 {
        n.ipc = src.ipc.clone();
    }
    if flags & CLONE_NEWNS != 0 {
        if !crate::task::cred::capable(crate::task::cred::CAP_SYS_CHROOT) {
            return Err(EPERM);
        }
        n.mnt = src.mnt.clone();
    }
    *t.process.ns.lock() = n;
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
    admin()?;
    if name.len() > 64 {
        return Err(EINVAL);
    }
    let ns = current();
    let mut n = ns.uts.names.lock();
    if domain {
        n.1 = name.to_vec()
    } else {
        n.0 = name.to_vec()
    }
    Ok(())
}
