//! Namespaces. User, UTS, mount, IPC, PID and network namespaces are per process
//! (unshare, clone CLONE_NEW*, setns); each non-user namespace is owned by
//! the user namespace it was created in, which scopes CAP_SYS_ADMIN over
//! it. A process's PID namespace is fixed; unshare/setns change the one
//! its children are created in; likewise for time namespaces, which offset
//! CLOCK_MONOTONIC and CLOCK_BOOTTIME. Cgroup namespaces exist only as the
//! initial one.
use crate::errno::*;
use crate::fs::path::{self, MntNs};
use crate::fs::{Kind, Node, Stat, Timespec};
use crate::sync::SpinLock;
use crate::task::cred::{self, ns_capable};
use crate::userns::{self, UserNs};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

pub const CLONE_NEWTIME: u64 = 0x80;
pub const CLONE_NEWNS: u64 = 0x2_0000;
pub const CLONE_NEWCGROUP: u64 = 0x200_0000;
pub const CLONE_NEWUTS: u64 = 0x400_0000;
pub const CLONE_NEWIPC: u64 = 0x800_0000;
pub const CLONE_NEWUSER: u64 = 0x1000_0000;
pub const CLONE_NEWPID: u64 = 0x2000_0000;
pub const CLONE_NEWNET: u64 = 0x4000_0000;
/// Namespaces that can be created.
pub const SUPPORTED: u64 = CLONE_NEWNS
    | CLONE_NEWUTS
    | CLONE_NEWIPC
    | CLONE_NEWUSER
    | CLONE_NEWPID
    | CLONE_NEWNET
    | CLONE_NEWTIME;
/// Namespaces owned by a user namespace (all supported but the user one).
const OWNED: u64 =
    CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWTIME;
/// Every namespace flag.
pub const ALL: u64 =
    SUPPORTED | CLONE_NEWTIME | CLONE_NEWCGROUP | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET;

/// Initial namespace inode numbers (as Linux: PROC_*_INIT_INO).
pub const INIT_MNT_ID: u64 = 0xEFFF_FFF8;
const INIT_IPC_ID: u64 = 0xEFFF_FFFF;
const INIT_UTS_ID: u64 = 0xEFFF_FFFE;
const INIT_CGROUP_ID: u64 = 0xEFFF_FFFB;
const INIT_TIME_ID: u64 = 0xEFFF_FFFA;
pub const INIT_NET_ID: u64 = 0xEFFF_FFF9;
pub const INIT_USER_ID: u64 = 0xEFFF_FFFD;
pub const INIT_PID_ID: u64 = 0xEFFF_FFFC;
/// st_dev of namespace files (nsfs).
pub const NSFS_DEV: u64 = 4;

/// The first inode number of a namespace made after boot.
const DYN_INO: u64 = 0xF000_0100;
static NEXT_ID: AtomicU64 = AtomicU64::new(DYN_INO);

/// A new namespace's inode number.
pub fn new_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

/// Linux 7.0's 64-bit namespace ids (NS_GET_ID, listns, statmount's
/// mnt_ns_id): fixed for the initial namespaces, then counting from 11
/// (Linux takes 9 and 10 while booting). Each follows from the inode
/// number, which is the key Lynux keeps.
const INIT_NS_IDS: [(u64, u64); 8] = [
    (INIT_IPC_ID, 1),
    (INIT_UTS_ID, 2),
    (INIT_USER_ID, 3),
    (INIT_PID_ID, 4),
    (INIT_CGROUP_ID, 5),
    (INIT_TIME_ID, 6),
    (INIT_NET_ID, 7),
    (INIT_MNT_ID, 8),
];
const FIRST_DYN_NS_ID: u64 = 11;

/// The namespace id of inode number `ino` (0: none).
pub fn ns_id(ino: u64) -> u64 {
    if let Some(&(_, id)) = INIT_NS_IDS.iter().find(|e| e.0 == ino) {
        return id;
    }
    if ino >= DYN_INO {
        ino - DYN_INO + FIRST_DYN_NS_ID
    } else {
        0
    }
}

/// A namespace for listns: its type, inode number, owning user namespace's
/// inode number (0: none) and a weak reference that says whether it lives.
struct Live {
    ty: u64,
    ino: u64,
    owner: u64,
    ns: alloc::sync::Weak<dyn core::any::Any + Send + Sync>,
    /// References the kernel keeps for itself (NetNs's own list).
    held: usize,
}

impl Live {
    fn alive(&self) -> bool {
        self.ns.strong_count() > self.held
    }
}

/// Every namespace made, until it is dropped: held by a task, an open or
/// bind-mounted nsfs file, or a namespace it owns (Linux's active ones).
static LIVE: SpinLock<Vec<Live>> = SpinLock::new(Vec::new());

/// Record a new namespace of type `ty` (CLONE_NEW*) with inode number
/// `ino`, owned by the user namespace with inode number `owner`.
pub fn register<T: Send + Sync + 'static>(ns: &Arc<T>, ty: u64, ino: u64, owner: u64) {
    register_held(ns, ty, ino, owner, 0);
}

/// As register, for a namespace the kernel itself keeps `held` references to.
pub fn register_held<T: Send + Sync + 'static>(
    ns: &Arc<T>,
    ty: u64,
    ino: u64,
    owner: u64,
    held: usize,
) {
    let mut l = LIVE.lock();
    l.retain(|e| e.ns.strong_count() > 0);
    let w: alloc::sync::Weak<T> = Arc::downgrade(ns);
    let w: alloc::sync::Weak<dyn core::any::Any + Send + Sync> = w;
    l.push(Live {
        ty,
        ino,
        owner,
        ns: w,
        held,
    });
}

/// The inode number of namespace id `id`, if it can name one.
pub fn ns_ino(id: u64) -> Option<u64> {
    if let Some(&(ino, _)) = INIT_NS_IDS.iter().find(|e| e.1 == id) {
        return Some(ino);
    }
    (id >= FIRST_DYN_NS_ID).then(|| id - FIRST_DYN_NS_ID + DYN_INO)
}

pub struct Uts {
    pub id: u64,
    pub owner: Arc<UserNs>,
    /// (nodename, domainname): raw bytes, at most 64 each.
    pub names: SpinLock<(Vec<u8>, Vec<u8>)>,
}

/// A time namespace: offsets of CLOCK_MONOTONIC and CLOCK_BOOTTIME, settable
/// through /proc/<pid>/timens_offsets until a process enters it.
pub struct TimeNs {
    pub id: u64,
    pub owner: Arc<UserNs>,
    /// Nanoseconds added to the clocks.
    pub monotonic: AtomicI64,
    pub boottime: AtomicI64,
    frozen: AtomicBool,
}

const CAP_SYS_TIME: u32 = 25;

impl TimeNs {
    /// /proc/<pid>/timens_offsets.
    pub fn show_offsets(&self) -> String {
        let f = |name: &str, v: i64| {
            alloc::format!(
                "{:<10} {:>10} {:>9}\n",
                name,
                v.div_euclid(1_000_000_000),
                v.rem_euclid(1_000_000_000)
            )
        };
        f("monotonic", self.monotonic.load(Ordering::Relaxed))
            + &f("boottime", self.boottime.load(Ordering::Relaxed))
    }

    /// Lines "<clock> <secs> <nsecs>", the clock by name or id (1, 7).
    pub fn write_offsets(&self, off: u64, text: &[u8]) -> KResult<usize> {
        if off != 0 {
            return Err(EINVAL);
        }
        if !ns_capable(&self.owner, CAP_SYS_TIME) {
            return Err(EPERM);
        }
        let s = core::str::from_utf8(text).map_err(|_| EINVAL)?;
        let mut set = Vec::new();
        for line in s.lines().filter(|l| !l.trim().is_empty()) {
            let w: Vec<&str> = line.split_whitespace().collect();
            let [clock, secs, nsecs] = w[..] else {
                return Err(EINVAL);
            };
            let boot = match clock {
                "monotonic" | "1" => false,
                "boottime" | "7" => true,
                _ => return Err(EINVAL),
            };
            let secs: i64 = secs.parse().map_err(|_| EINVAL)?;
            let nsecs: i64 = nsecs.parse().map_err(|_| EINVAL)?;
            if !(0..1_000_000_000).contains(&nsecs) {
                return Err(EINVAL);
            }
            let v = secs
                .checked_mul(1_000_000_000)
                .and_then(|x| x.checked_add(nsecs))
                .ok_or(ERANGE)?;
            // The clock must stay non-negative (and well within range).
            let now = crate::arch::time::monotonic_ns() as i64;
            if v < -now || v > i64::MAX / 2 {
                return Err(ERANGE);
            }
            set.push((boot, v));
        }
        if self.frozen.load(Ordering::Relaxed) {
            return Err(EACCES);
        }
        for (boot, v) in set {
            let a = if boot {
                &self.boottime
            } else {
                &self.monotonic
            };
            a.store(v, Ordering::Relaxed);
        }
        Ok(text.len())
    }

    /// A process entered: offsets are fixed from now on.
    fn freeze(&self) {
        self.frozen.store(true, Ordering::Relaxed);
    }
}

/// `ns` plus the clock offset of the caller's time namespace for clock `id`
/// (MONOTONIC, _RAW, _COARSE; BOOTTIME, _ALARM), at least 0.
pub fn clock_to_ns(id: i32, ns: u64) -> u64 {
    let off = match id {
        1 | 4 | 6 => current_time().monotonic.load(Ordering::Relaxed),
        7 | 9 => current_time().boottime.load(Ordering::Relaxed),
        _ => 0,
    };
    (ns as i64).saturating_add(off).max(0) as u64
}

/// A time read from clock `id` in the caller's namespace, back on the
/// kernel's monotonic clock.
pub fn clock_from_ns(id: i32, ns: u64) -> u64 {
    let off = match id {
        1 | 4 | 6 => current_time().monotonic.load(Ordering::Relaxed),
        7 | 9 => current_time().boottime.load(Ordering::Relaxed),
        _ => 0,
    };
    (ns as i64).saturating_sub(off).max(0) as u64
}

/// execve enters the time namespace for children (Linux
/// exec_task_namespaces).
pub fn exec_enter_time() {
    let t = crate::task::current();
    let mut n = t.process.ns.lock();
    if !Arc::ptr_eq(&n.time, &n.time_children) {
        n.time = n.time_children.clone();
        n.time.freeze();
    }
}

/// The caller's time namespace for children (what execve enters).
pub fn current_time_children() -> Arc<TimeNs> {
    crate::task::current()
        .process
        .ns
        .lock()
        .time_children
        .clone()
}

/// The caller's time namespace.
pub fn current_time() -> Arc<TimeNs> {
    if crate::task::has_current() {
        crate::task::current().process.ns.lock().time.clone()
    } else {
        init().time
    }
}

pub struct Ipc {
    pub id: u64,
    pub owner: Arc<UserNs>,
    /// System V objects.
    pub sysv: crate::ipc::State,
    /// POSIX message queues.
    pub mq: Arc<crate::mqueue::Fs>,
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
    /// The process's time namespace, and the one for its children.
    pub time: Arc<TimeNs>,
    pub time_children: Arc<TimeNs>,
    /// The process is dead: all but `user` and `pid` are stand-ins.
    pub gone: bool,
}

static INIT: SpinLock<Option<Namespaces>> = SpinLock::new(None);

/// The initial namespaces.
pub fn init() -> Namespaces {
    INIT.lock()
        .get_or_insert_with(|| {
            let time = Arc::new(TimeNs {
                id: INIT_TIME_ID,
                owner: userns::init(),
                monotonic: AtomicI64::new(0),
                boottime: AtomicI64::new(0),
                frozen: AtomicBool::new(true),
            });
            let n = Namespaces {
                user: userns::init(),
                uts: Arc::new(Uts {
                    id: INIT_UTS_ID,
                    owner: userns::init(),
                    // Linux's CONFIG_DEFAULT_HOSTNAME: "(none)" until init sets one.
                    names: SpinLock::new((b"(none)".to_vec(), b"(none)".to_vec())),
                }),
                mnt: path::init_mnt(),
                ipc: Arc::new(Ipc {
                    id: INIT_IPC_ID,
                    owner: userns::init(),
                    sysv: crate::ipc::State::new(),
                    mq: crate::mqueue::Fs::new(),
                }),
                pid: crate::pidns::init(),
                pid_children: crate::pidns::init(),
                net: crate::net::init_ns(),
                time: time.clone(),
                time_children: time,
                gone: false,
            };
            let owner = n.user.id;
            register(&n.uts, CLONE_NEWUTS, n.uts.id, owner);
            register(&n.ipc, CLONE_NEWIPC, n.ipc.id, owner);
            register(&n.time, CLONE_NEWTIME, n.time.id, owner);
            n
        })
        .clone()
}

/// A dead process keeps only its user and PID namespaces, even before it is
/// reaped (Linux exit_task_namespaces).
pub fn release(p: &crate::task::Process) {
    let none = init();
    let mut n = p.ns.lock();
    let none = Namespaces {
        user: n.user.clone(),
        pid: n.pid.clone(),
        gone: true,
        ..none
    };
    let old = core::mem::replace(&mut *n, none);
    drop(n);
    drop(old);
}

impl Namespaces {
    /// New namespaces for the CLONE_NEW* bits in `flags` (not
    /// CLONE_NEWUSER), owned by this set's user namespace; others shared.
    /// Made in Linux's create_new_namespaces order (mnt, uts, ipc, pid,
    /// net, time), which orders their ids.
    fn copy(&self, flags: u64) -> KResult<Namespaces> {
        let mut n = self.clone();
        let owner = &self.user;
        if flags & CLONE_NEWNS != 0 {
            n.mnt = self.mnt.copy(owner.clone());
        }
        if flags & CLONE_NEWUTS != 0 {
            n.uts = Arc::new(Uts {
                id: new_id(),
                owner: owner.clone(),
                names: SpinLock::new(self.uts.names.lock().clone()),
            });
            register(&n.uts, CLONE_NEWUTS, n.uts.id, owner.id);
        }
        if flags & CLONE_NEWIPC != 0 {
            n.ipc = Arc::new(Ipc {
                id: new_id(),
                owner: owner.clone(),
                sysv: crate::ipc::State::new(),
                mq: crate::mqueue::Fs::new(),
            });
            register(&n.ipc, CLONE_NEWIPC, n.ipc.id, owner.id);
        }
        if flags & CLONE_NEWPID != 0 {
            n.pid_children = self.pid_children.create(owner.clone())?;
        }
        if flags & CLONE_NEWNET != 0 {
            n.net = crate::net::NetNs::create(owner.clone());
        }
        if flags & CLONE_NEWTIME != 0 {
            // Offsets start as the parent's.
            let t = &self.time_children;
            n.time_children = Arc::new(TimeNs {
                id: new_id(),
                owner: owner.clone(),
                monotonic: AtomicI64::new(t.monotonic.load(Ordering::Relaxed)),
                boottime: AtomicI64::new(t.boottime.load(Ordering::Relaxed)),
                frozen: AtomicBool::new(false),
            });
            register(
                &n.time_children,
                CLONE_NEWTIME,
                n.time_children.id,
                owner.id,
            );
        }
        Ok(n)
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
        // Once per process: its children's pid namespace must still be its own.
        if flags & CLONE_NEWPID != 0 && !Arc::ptr_eq(&self.pid, &self.pid_children) {
            return Err(EINVAL);
        }
        Ok((n.copy(flags & OWNED)?, user))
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
pub const KINDS: [&str; 10] = [
    "cgroup",
    "ipc",
    "mnt",
    "net",
    "pid",
    "pid_for_children",
    "time",
    "time_for_children",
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
        "time" | "time_for_children" => CLONE_NEWTIME,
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
        "time" => ns.time.id,
        "time_for_children" => ns.time_children.id,
        "user" => ns.user.id,
        _ => ns.uts.id,
    }
}

/// The mount namespace an nsfs file names (None: another kind of file).
pub fn mnt_ns_of(node: &Arc<dyn crate::fs::Node>) -> Option<Arc<crate::fs::path::MntNs>> {
    let f = node.as_any().downcast_ref::<NsFile>()?;
    (f.kind == "mnt").then(|| f.ns.mnt.clone())
}

/// An open namespace file (/proc/<pid>/ns/<kind>): pins that namespace.
pub struct NsFile {
    kind: &'static str,
    ns: Namespaces,
}

impl NsFile {
    /// NS_GET_{PID,TGID}_{FROM,IN}_PIDNS: translate a pid between this pid
    /// namespace and the caller's; ESRCH where none or not visible.
    fn pid_ioctl(&self, cmd: u32, arg: u64) -> KResult<u64> {
        let ns = match self.kind {
            "pid" => &self.ns.pid,
            "pid_for_children" => &self.ns.pid_children,
            _ => return Err(EINVAL),
        };
        let nr = arg as i32;
        if nr <= 0 {
            return Err(ESRCH);
        }
        let from = cmd & 0xff <= 7;
        let g = if from {
            ns.global(nr as u32)
        } else {
            crate::pidns::current().global(nr as u32)
        }
        .ok_or(ESRCH)?;
        let t = crate::task::find_task(g).ok_or(ESRCH)?;
        let want = if cmd & 1 == 0 { t.tid() } else { t.process.pid };
        let r = if from {
            crate::pidns::vnr(want)
        } else {
            ns.nr(want)
        };
        if r == 0 {
            return Err(ESRCH);
        }
        Ok(r as u64)
    }

    /// NS_MNT_GET_INFO, and NS_MNT_GET_NEXT/PREV: the mount namespace with
    /// the next higher or lower id that the caller administers, opened as a
    /// new descriptor.
    fn mnt_ioctl(&self, nr: u32, size: usize, arg: u64) -> KResult<u64> {
        const MNT_NS_INFO_SIZE_VER0: usize = 16;
        if size < MNT_NS_INFO_SIZE_VER0 {
            return Err(ENOTTY);
        }
        if self.kind != "mnt" {
            return Err(EINVAL);
        }
        let mut target = self.ns.mnt.clone();
        let mut fd = 0;
        if nr != 10 {
            use crate::task::cred::{CAP_SYS_ADMIN, ns_capable};
            let me = ns_id(target.id);
            let next = nr == 11;
            target = path::mnt_namespaces()
                .into_iter()
                .filter(|m| {
                    let id = ns_id(m.id);
                    (if next { id > me } else { id < me }) && ns_capable(&m.owner, CAP_SYS_ADMIN)
                })
                .min_by_key(|m| {
                    let id = ns_id(m.id);
                    if next { id } else { u64::MAX - id }
                })
                .ok_or(ENOENT)?;
            let mut ns = self.ns.clone();
            ns.mnt = target.clone();
            let f = crate::fd::File::new(NsFile::node("mnt", ns), 0, String::new());
            fd = crate::syscall::fs::install_fd(f, true)?;
        }
        if arg != 0 {
            // Linux writes version 0's 16 bytes, whatever the size.
            let mut b = [0u8; MNT_NS_INFO_SIZE_VER0];
            b[0..4].copy_from_slice(&(MNT_NS_INFO_SIZE_VER0 as u32).to_le_bytes());
            let n = path::mount_entries_in(&target).len() as u32;
            b[4..8].copy_from_slice(&n.to_le_bytes());
            b[8..16].copy_from_slice(&ns_id(target.id).to_le_bytes());
            crate::uaccess::write_bytes(arg, &b)?;
        }
        Ok(fd)
    }

    pub fn node(kind: &'static str, ns: Namespaces) -> Arc<dyn Node> {
        // Only that one is kept alive.
        let mut only = init();
        match kind {
            "user" => only.user = ns.user,
            "uts" => only.uts = ns.uts,
            "mnt" => only.mnt = ns.mnt,
            "ipc" => only.ipc = ns.ipc,
            "pid" => only.pid = ns.pid,
            "pid_for_children" => only.pid_children = ns.pid_children,
            "net" => only.net = ns.net,
            "time" => only.time = ns.time,
            "time_for_children" => only.time_children = ns.time_children,
            _ => {}
        }
        Arc::new(NsFile { kind, ns: only })
    }
    /// The readlink text, e.g. "uts:[4026531838]".
    pub fn name(kind: &str, ns: &Namespaces) -> String {
        let k = match kind {
            "pid_for_children" => "pid",
            "time_for_children" => "time",
            _ => kind,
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
        // As Linux pidns_for_children_get: nothing to open until the new
        // pid namespace has its init.
        if self.kind == "pid_for_children" && self.ns.pid_children.global(1).is_none() {
            return Err(ENOENT);
        }
        Ok(self)
    }
    /// nsfs ioctls: NS_GET_USERNS, NS_GET_PARENT, NS_GET_NSTYPE,
    /// NS_GET_OWNER_UID, NS_GET_MNTNS_ID, NS_GET_{PID,TGID}_{FROM,IN}_PIDNS,
    /// NS_MNT_GET_{INFO,NEXT,PREV}, NS_GET_ID.
    fn ioctl(&self, cmd: u32, arg: u64) -> KResult<u64> {
        const NS_GET_MNTNS_ID: u32 = 0x8008_b705;
        const NS_GET_PID_FROM_PIDNS: u32 = 0x8004_b706;
        const NS_GET_TGID_IN_PIDNS: u32 = 0x8004_b709;
        const NS_GET_ID: u32 = 0x8008_b70d;
        match cmd {
            NS_GET_ID => {
                crate::uaccess::write::<u64>(arg, ns_id(id_of(&self.ns, self.kind)))?;
                return Ok(0);
            }
            NS_GET_MNTNS_ID => {
                if self.kind != "mnt" {
                    return Err(EINVAL);
                }
                crate::uaccess::write::<u64>(arg, ns_id(self.ns.mnt.id))?;
                return Ok(0);
            }
            // NS_GET_{PID,TGID}_FROM_PIDNS, NS_GET_{PID,TGID}_IN_PIDNS
            NS_GET_PID_FROM_PIDNS..=NS_GET_TGID_IN_PIDNS => return self.pid_ioctl(cmd, arg),
            _ => {}
        }
        // NS_MNT_GET_INFO/NEXT/PREV take a struct mnt_ns_info that may grow:
        // any size from version 0's 16 bytes.
        if cmd & 0xc000_ff00 == 0x8000_b700 && (10..=12).contains(&(cmd & 0xff)) {
            return self.mnt_ioctl(cmd & 0xff, (cmd >> 16) as usize & 0x3fff, arg);
        }
        const NS_GET_USERNS: u32 = 0xb701;
        const NS_GET_PARENT: u32 = 0xb702;
        const NS_GET_NSTYPE: u32 = 0xb703;
        const NS_GET_OWNER_UID: u32 = 0xb704;
        let n = &self.ns;
        let install = |kind: &'static str, ns: Namespaces| -> KResult<u64> {
            let f = crate::fd::File::new(NsFile::node(kind, ns), 0, String::new());
            crate::syscall::fs::install_fd(f, true)
        };
        // A user namespace file, if it is the caller's user namespace or one
        // below it (as Linux ns_get_owner: else EPERM).
        let open_user = |owner: Arc<UserNs>| -> KResult<u64> {
            if !userns::current().covers(&owner) {
                return Err(EPERM);
            }
            let mut ns = n.clone();
            ns.user = owner;
            install("user", ns)
        };
        match cmd {
            NS_GET_NSTYPE => Ok(flag_of(self.kind)),
            NS_GET_USERNS => {
                let owner = match self.kind {
                    "user" => n.user.parent.clone().ok_or(EPERM)?,
                    "uts" => n.uts.owner.clone(),
                    "ipc" => n.ipc.owner.clone(),
                    "mnt" => n.mnt.owner.clone(),
                    "net" => n.net.owner.clone(),
                    "pid" => n.pid.owner.clone(),
                    "pid_for_children" => n.pid_children.owner.clone(),
                    "time" => n.time.owner.clone(),
                    "time_for_children" => n.time_children.owner.clone(),
                    _ => userns::init(),
                };
                open_user(owner)
            }
            NS_GET_PARENT => match self.kind {
                "user" => open_user(n.user.parent.clone().ok_or(EPERM)?),
                "pid" | "pid_for_children" => {
                    let me = if self.kind == "pid" {
                        &n.pid
                    } else {
                        &n.pid_children
                    };
                    let p = me.parent.clone().ok_or(EPERM)?;
                    // Only namespaces at or below the caller's own.
                    if !current().pid.covers(&p) {
                        return Err(EPERM);
                    }
                    let mut ns = n.clone();
                    ns.pid = p;
                    install("pid", ns)
                }
                _ => Err(EINVAL),
            },
            NS_GET_OWNER_UID => {
                if self.kind != "user" {
                    return Err(EINVAL);
                }
                crate::uaccess::write::<u32>(arg, userns::munge(n.user.owner, false))?;
                Ok(0)
            }
            _ => Err(ENOTTY),
        }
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
    let (mut n, user) = clone_ns(flags)?;
    // The child enters the time namespace for children (Linux
    // timens_on_fork), unless it shares our memory and nsproxy.
    if flags & 0x100 != 0 && flags & ALL == 0 {
        return Ok((n, user));
    }
    n.time = n.time_children.clone();
    n.time.freeze();
    Ok((n, user))
}

fn clone_ns(flags: u64) -> KResult<(Namespaces, bool)> {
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
    let mut ns = f.ns.clone();
    match f.kind {
        "pid" => ns.pid_children = ns.pid.clone(),
        "time" => ns.time_children = ns.time.clone(),
        "time_for_children" => ns.time = ns.time_children.clone(),
        _ => {}
    }
    join(&ns, flag)
}

/// setns(2) with a pidfd: join the given namespaces of that process.
pub fn setns_process(target: &crate::task::Process, nstype: u64) -> KResult<()> {
    if nstype == 0 || nstype & !ALL != 0 {
        return Err(EINVAL);
    }
    let mut ns = target.ns.lock().clone();
    if ns.gone {
        return Err(ESRCH);
    }
    // A pidfd names the process's own.
    ns.pid_children = ns.pid.clone();
    ns.time_children = ns.time.clone();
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
    if flags
        & (CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWTIME)
        != 0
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
    if flags & CLONE_NEWTIME != 0 {
        if !may(&src.time.owner, CAP_SYS_ADMIN) {
            return Err(EPERM);
        }
        n.time = src.time.clone();
        n.time_children = src.time.clone();
        n.time.freeze();
    }
    let left_ipc = !Arc::ptr_eq(&cur.ipc, &n.ipc);
    let time = n.time.clone();
    if user && !cred::made_ns(&t.process.cred.lock(), &cur.user, &n.user) {
        // Before it is there: who has every capability there may not look into
        // what comes from outside.
        t.process.dumpable.store(false, Ordering::Relaxed);
        t.attrs.pdeathsig.store(0, Ordering::Relaxed);
    }
    *t.process.ns.lock() = n;
    crate::vdso::sync_timens(&t.mm(), &time);
    if left_ipc {
        crate::ipc::leave(t.process.pid, &cur.ipc);
    }
    if user {
        *t.process.cred.lock() = c;
    }
    if flags & CLONE_NEWNS != 0 {
        // As Linux: root and cwd move to the namespace's root.
        let mnt = t.process.ns.lock().mnt.clone();
        let (root, flags) = (mnt.root_node(), mnt.root_flags());
        let fs = t.fs();
        let mut f = fs.lock();
        f.root = root.clone();
        f.root_path = "/".into();
        f.root_mnt = flags.clone();
        f.cwd = path::Base::new_in(root, "/".into(), mnt.id, "/", flags);
    }
    Ok(())
}

/// To any namespace's host and domain names (uts_proc_notify).
pub static NAME_CHANGES: [crate::fs::Changes; 2] =
    [crate::fs::Changes::new(), crate::fs::Changes::new()];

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
    drop(n);
    NAME_CHANGES[domain as usize].note();
    Ok(())
}

/// listns(2): list namespace IDs visible to the caller, optionally filtered
/// by namespace type and owning user namespace.
pub fn sys_listns(req_ptr: u64, ns_ids: u64, nr_ns_ids: usize, flags: u32) -> KResult<u64> {
    const NS_ID_REQ_SIZE_VER0: u32 = 32;
    const LISTNS_CURRENT_USER: u64 = u64::MAX;
    if flags != 0 {
        return Err(EINVAL);
    }
    let size: u32 = crate::uaccess::read(req_ptr)?;
    if size < NS_ID_REQ_SIZE_VER0 {
        return Err(EINVAL);
    }
    if size > 4096 {
        return Err(E2BIG);
    }
    let raw = crate::uaccess::read_vec(req_ptr, size as usize)?;
    if raw[NS_ID_REQ_SIZE_VER0 as usize..].iter().any(|&b| b != 0) {
        return Err(E2BIG);
    }
    let u32le = |o: usize| u32::from_le_bytes(raw[o..o + 4].try_into().unwrap());
    let u64le = |o: usize| u64::from_le_bytes(raw[o..o + 8].try_into().unwrap());
    let spare = u32le(4);
    let last_id = u64le(8);
    let ns_type = u32le(16) as u64;
    let spare2 = u32le(20);
    let user_ns_id = u64le(24);
    if spare != 0 || spare2 != 0 || ns_type & !ALL != 0 {
        return Err(EINVAL);
    }

    // Every live namespace (Linux's active ones), and cgroup's one.
    let live: Vec<(u64, u64, u64, Option<Arc<dyn core::any::Any + Send + Sync>>)> = LIVE
        .lock()
        .iter()
        .filter(|e| e.alive())
        .map(|e| (e.ty, e.ino, e.owner, e.ns.upgrade()))
        .chain(core::iter::once((
            CLONE_NEWCGROUP,
            INIT_CGROUP_ID,
            INIT_USER_ID,
            None,
        )))
        .collect();
    let user_of = |ino: u64| -> Option<Arc<UserNs>> {
        live.iter()
            .find(|e| e.0 == CLONE_NEWUSER && e.1 == ino)
            .and_then(|e| e.3.clone()?.downcast::<UserNs>().ok())
    };
    let cur = current();
    // The owner filter names a live user namespace (else EINVAL).
    let owner_filter = match user_ns_id {
        0 => None,
        LISTNS_CURRENT_USER => Some(cur.user.id),
        id => Some(ns_ino(id).filter(|&i| user_of(i).is_some()).ok_or(EINVAL)?),
    };
    // As Linux: CAP_SYS_ADMIN in the initial user namespace sees them all;
    // otherwise the caller's own and those it administers.
    let all = ns_capable(&userns::init(), CAP_SYS_ADMIN);
    let mine = [
        cur.ipc.id,
        cur.uts.id,
        cur.user.id,
        cur.pid.id,
        INIT_CGROUP_ID,
        cur.time.id,
        cur.net.id,
        cur.mnt.id,
    ];
    let mut ids: Vec<u64> = live
        .iter()
        .filter(|e| ns_type == 0 || e.0 & ns_type != 0)
        .filter(|e| owner_filter.is_none_or(|o| e.2 == o))
        .filter(|e| {
            all || mine.contains(&e.1)
                || user_of(e.2).is_some_and(|o| ns_capable(&o, CAP_SYS_ADMIN))
        })
        .map(|e| ns_id(e.1))
        .filter(|&id| id > last_id)
        .collect();
    ids.sort_unstable();
    ids.dedup();
    let n = ids.len().min(nr_ns_ids);
    for (i, &id) in ids[..n].iter().enumerate() {
        crate::uaccess::write::<u64>(ns_ids + i as u64 * 8, id)?;
    }
    Ok(n as u64)
}
