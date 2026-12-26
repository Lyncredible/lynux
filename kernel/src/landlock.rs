//! Landlock (ABI 8): unprivileged access control.
//!
//! A ruleset (file descriptor) lists handled access rights and rules
//! granting some of them beneath directories (by inode) or on TCP ports.
//! landlock_restrict_self() stacks a frozen copy of it as a new layer of
//! the calling thread's domain, inherited by its children. An access is
//! allowed when every layer handling it grants it through a rule on the
//! object or one of its ancestors. Scopes confine signals and abstract
//! UNIX sockets to the domain; ptrace needs the target in a nested domain.
use crate::errno::*;
use crate::fd::{File, O_RDWR};
use crate::fs::path::Base;
use crate::fs::*;
use crate::sync::SpinLock;
use crate::task::current;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

pub const ABI_VERSION: u64 = 8;
/// Fixed errata (landlock_create_ruleset(..., LANDLOCK_CREATE_RULESET_ERRATA)).
const ERRATA: u64 = 0xf;

const CREATE_RULESET_VERSION: u32 = 1;
const CREATE_RULESET_ERRATA: u32 = 2;

pub const FS_EXECUTE: u64 = 1 << 0;
pub const FS_WRITE_FILE: u64 = 1 << 1;
pub const FS_READ_FILE: u64 = 1 << 2;
pub const FS_READ_DIR: u64 = 1 << 3;
pub const FS_REMOVE_DIR: u64 = 1 << 4;
pub const FS_REMOVE_FILE: u64 = 1 << 5;
pub const FS_MAKE_CHAR: u64 = 1 << 6;
pub const FS_MAKE_DIR: u64 = 1 << 7;
pub const FS_MAKE_REG: u64 = 1 << 8;
pub const FS_MAKE_SOCK: u64 = 1 << 9;
pub const FS_MAKE_FIFO: u64 = 1 << 10;
pub const FS_MAKE_BLOCK: u64 = 1 << 11;
pub const FS_MAKE_SYM: u64 = 1 << 12;
pub const FS_REFER: u64 = 1 << 13;
pub const FS_TRUNCATE: u64 = 1 << 14;
pub const FS_IOCTL_DEV: u64 = 1 << 15;
const FS_ALL: u64 = (1 << 16) - 1;
/// Rights that make sense on a file (not only on a directory).
const FS_FILE: u64 = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV;

pub const NET_BIND_TCP: u64 = 1;
pub const NET_CONNECT_TCP: u64 = 2;
const NET_ALL: u64 = 3;

pub const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1;
pub const SCOPE_SIGNAL: u64 = 2;
const SCOPE_ALL: u64 = 3;

const RULE_PATH_BENEATH: u32 = 1;
const RULE_NET_PORT: u32 = 2;

const RESTRICT_SELF_LOG_SAME_EXEC_OFF: u32 = 1;
const RESTRICT_SELF_LOG_NEW_EXEC_ON: u32 = 2;
const RESTRICT_SELF_LOG_SUBDOMAINS_OFF: u32 = 4;
const RESTRICT_SELF_TSYNC: u32 = 8;
const RESTRICT_SELF_ALL: u32 = 0xf;

const MAX_LAYERS: usize = 16;
const CAP_SYS_ADMIN: u32 = 21;

type Id = (u64, u64);

fn id_of(n: &Arc<dyn Node>) -> Id {
    let st = n.stat();
    (st.dev, st.ino)
}

#[derive(Default)]
struct Rules {
    fs: BTreeMap<Id, u64>,
    net: BTreeMap<u64, u64>,
    /// Inodes named by rules stay alive (their numbers are not reused).
    keep: Vec<Arc<dyn Node>>,
}

/// One restriction layer: what it handles and its rules, frozen.
pub struct Layer {
    fs: u64,
    net: u64,
    scoped: u64,
    rules: Rules,
}

/// A thread's stack of layers (bottom first).
pub struct Domain {
    layers: Vec<Arc<Layer>>,
}

pub struct Ruleset {
    fs: u64,
    net: u64,
    scoped: u64,
    rules: SpinLock<Rules>,
    ino: u64,
}

impl Node for Ruleset {
    fn stat(&self) -> Stat {
        Stat {
            dev: 10,
            ino: self.ino,
            mode: 0o600,
            nlink: 1,
            ..Default::default()
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn can_poll(&self) -> bool {
        false
    }
    fn is_stream(&self) -> bool {
        true
    }
    fn read_at(&self, _off: u64, _buf: &mut [u8], _nb: bool) -> KResult<usize> {
        Err(EINVAL)
    }
    fn write_at(&self, _off: u64, _buf: &[u8], _nb: bool) -> KResult<usize> {
        Err(EINVAL)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// The calling thread's domain.
pub fn domain() -> Option<Arc<Domain>> {
    current().landlock.lock().clone()
}

/// Read a struct that may grow: at least `min` bytes, at most a page,
/// bytes past `buf` must be zero (copy_min_struct_from_user).
fn copy_min_struct(uaddr: u64, size: usize, min: usize, buf: &mut [u8]) -> KResult<()> {
    if uaddr == 0 {
        return Err(EFAULT);
    }
    if size < min {
        return Err(EINVAL);
    }
    if size > 4096 {
        return Err(E2BIG);
    }
    let n = size.min(buf.len());
    crate::uaccess::read_bytes(uaddr, &mut buf[..n])?;
    if size > buf.len() {
        let mut tail = alloc::vec![0u8; size - buf.len()];
        crate::uaccess::read_bytes(uaddr + buf.len() as u64, &mut tail)?;
        if tail.iter().any(|&b| b != 0) {
            return Err(E2BIG);
        }
    }
    Ok(())
}

pub fn sys_create_ruleset(attr: u64, size: u64, flags: u32) -> KResult<u64> {
    if flags != 0 {
        if attr != 0 || size != 0 {
            return Err(EINVAL);
        }
        return match flags {
            CREATE_RULESET_VERSION => Ok(ABI_VERSION),
            CREATE_RULESET_ERRATA => Ok(ERRATA),
            _ => Err(EINVAL),
        };
    }
    let mut b = [0u8; 24];
    copy_min_struct(attr, size as usize, 8, &mut b)?;
    let q = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    let (fs, net, scoped) = (q(0), q(8), q(16));
    if fs & !FS_ALL != 0 || net & !NET_ALL != 0 || scoped & !SCOPE_ALL != 0 {
        return Err(EINVAL);
    }
    if fs == 0 && net == 0 && scoped == 0 {
        return Err(ENOMSG);
    }
    let rs = Arc::new(Ruleset {
        fs,
        net,
        scoped,
        rules: SpinLock::new(Rules::default()),
        ino: procfs_ino(),
    });
    let f = File::new(rs, O_RDWR, "anon_inode:[landlock-ruleset]".into());
    crate::syscall::fs::install_fd(f, true)
}

fn ruleset_of(fd: i32) -> KResult<Arc<File>> {
    let f = current().files().lock().get(fd).map_err(|_| EBADF)?;
    if f.node.as_any().downcast_ref::<Ruleset>().is_none() {
        return Err(EBADFD);
    }
    Ok(f)
}

/// Rules name objects in the filesystem tree, not pipes, sockets or
/// anonymous inodes.
fn nameable(f: &File) -> bool {
    f.path.starts_with('/')
}

pub fn sys_add_rule(fd: i32, ty: u32, attr: u64, flags: u32) -> KResult<u64> {
    if flags != 0 {
        return Err(EINVAL);
    }
    let f = ruleset_of(fd)?;
    let rs = f.node.as_any().downcast_ref::<Ruleset>().unwrap();
    match ty {
        RULE_PATH_BENEATH => {
            // struct landlock_path_beneath_attr is packed: u64, s32.
            let mut b = [0u8; 12];
            crate::uaccess::read_bytes(attr, &mut b)?;
            let allowed = u64::from_le_bytes(b[0..8].try_into().unwrap());
            let parent_fd = i32::from_le_bytes(b[8..12].try_into().unwrap());
            if allowed == 0 {
                return Err(ENOMSG);
            }
            if allowed | rs.fs != rs.fs {
                return Err(EINVAL);
            }
            let pf = current().files().lock().get(parent_fd).map_err(|_| EBADF)?;
            if pf.node.as_any().downcast_ref::<Ruleset>().is_some() || !nameable(&pf) {
                return Err(EBADFD);
            }
            if pf.node.kind() != Kind::Dir && allowed & !FS_FILE != 0 {
                return Err(EINVAL);
            }
            let id = id_of(&pf.node);
            let mut r = rs.rules.lock();
            *r.fs.entry(id).or_insert(0) |= allowed;
            r.keep.push(pf.node.clone());
        }
        RULE_NET_PORT => {
            let mut b = [0u8; 16];
            crate::uaccess::read_bytes(attr, &mut b)?;
            let allowed = u64::from_le_bytes(b[0..8].try_into().unwrap());
            let port = u64::from_le_bytes(b[8..16].try_into().unwrap());
            if allowed == 0 {
                return Err(ENOMSG);
            }
            if allowed | rs.net != rs.net {
                return Err(EINVAL);
            }
            if port > u16::MAX as u64 {
                return Err(EINVAL);
            }
            *rs.rules.lock().net.entry(port).or_insert(0) |= allowed;
        }
        _ => return Err(EINVAL),
    }
    Ok(0)
}

pub fn sys_restrict_self(fd: i32, flags: u32) -> KResult<u64> {
    let t = current();
    {
        let c = *t.process.cred.lock();
        if !c.no_new_privs && c.eff & (1 << CAP_SYS_ADMIN) == 0 {
            return Err(EPERM);
        }
    }
    if flags & !RESTRICT_SELF_ALL != 0 {
        return Err(EINVAL);
    }
    let _ = (
        RESTRICT_SELF_LOG_SAME_EXEC_OFF,
        RESTRICT_SELF_LOG_NEW_EXEC_ON,
    );
    // Only turning off logging of nested domains: no ruleset needed.
    if fd == -1 && flags == RESTRICT_SELF_LOG_SUBDOMAINS_OFF {
        return Ok(0);
    }
    let f = ruleset_of(fd)?;
    let rs = f.node.as_any().downcast_ref::<Ruleset>().unwrap();
    let layer = {
        let r = rs.rules.lock();
        Arc::new(Layer {
            fs: rs.fs,
            net: rs.net,
            scoped: rs.scoped,
            rules: Rules {
                fs: r.fs.clone(),
                net: r.net.clone(),
                keep: r.keep.clone(),
            },
        })
    };
    let stack = |old: Option<Arc<Domain>>| -> KResult<Arc<Domain>> {
        let mut layers = old.map(|d| d.layers.clone()).unwrap_or_default();
        if layers.len() >= MAX_LAYERS {
            return Err(E2BIG);
        }
        layers.push(layer.clone());
        Ok(Arc::new(Domain { layers }))
    };
    let new = stack(domain())?;
    if flags & RESTRICT_SELF_TSYNC != 0 {
        // Every thread of the process gets the caller's new domain.
        for th in t.process.threads.lock().iter() {
            *th.landlock.lock() = Some(new.clone());
        }
    } else {
        *t.landlock.lock() = Some(new);
    }
    Ok(0)
}

/// Rights `access` on the object at canonical path `path` (`node`: the
/// object itself when the caller has it).
pub fn check_path(path: &str, node: Option<&Arc<dyn Node>>, access: u64) -> KResult<()> {
    let Some(d) = domain() else {
        return Ok(());
    };
    check_in(&d, path, node, access)
}

fn check_in(d: &Domain, path: &str, node: Option<&Arc<dyn Node>>, access: u64) -> KResult<()> {
    if !d.layers.iter().any(|l| l.fs & access != 0) || !path.starts_with('/') {
        return Ok(());
    }
    let ids = ancestry(path, node);
    for l in d.layers.iter() {
        let need = l.fs & access;
        if need == 0 {
            continue;
        }
        let granted = ids
            .iter()
            .filter_map(|id| l.rules.fs.get(id))
            .fold(0, |a, &b| a | b);
        if need & !granted != 0 {
            return Err(EACCES);
        }
    }
    Ok(())
}

/// The object and its ancestor directories up to the root.
fn ancestry(path: &str, node: Option<&Arc<dyn Node>>) -> Vec<Id> {
    let fsx = current().fs().lock().clone();
    let base = Base::new(fsx.root.clone(), "/".into());
    let mut ids = Vec::new();
    ids.push(id_of(&fsx.root));
    let comps: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
    let mut p = alloc::string::String::new();
    for (i, c) in comps.iter().enumerate() {
        p.push('/');
        p.push_str(c);
        if i + 1 == comps.len()
            && let Some(n) = node
        {
            ids.push(id_of(n));
            break;
        }
        if let Ok(r) = crate::fs::path::resolve(&fsx.root, &base, &p, false) {
            ids.push(id_of(&r.node));
        }
    }
    ids
}

/// Rights needed to open a file: read/write (a directory: read_dir) and,
/// for O_TRUNC of an existing regular file, truncate.
pub fn check_open(path: &str, node: &Arc<dyn Node>, read: bool, write: bool) -> KResult<()> {
    let mut access = 0;
    if read {
        access |= if node.kind() == Kind::Dir {
            FS_READ_DIR
        } else {
            FS_READ_FILE
        };
    }
    if write {
        access |= FS_WRITE_FILE;
    }
    check_path(path, Some(node), access)
}

/// Rights kept by an open file for later truncate and device ioctls
/// (denied ones, as a mask; files opened outside a domain keep all).
pub fn file_denied(path: &str, node: &Arc<dyn Node>) -> u64 {
    let Some(d) = domain() else {
        return 0;
    };
    let mut denied = 0;
    for r in [FS_TRUNCATE, FS_IOCTL_DEV] {
        if check_in(&d, path, Some(node), r).is_err() {
            denied |= r;
        }
    }
    denied
}

/// Right to create an object of `kind` in directory `dir`.
pub fn make_right(kind: Kind) -> u64 {
    match kind {
        Kind::Dir => FS_MAKE_DIR,
        Kind::Symlink => FS_MAKE_SYM,
        Kind::Socket => FS_MAKE_SOCK,
        Kind::Fifo => FS_MAKE_FIFO,
        Kind::CharDev => FS_MAKE_CHAR,
        Kind::BlockDev => FS_MAKE_BLOCK,
        _ => FS_MAKE_REG,
    }
}

pub fn remove_right(kind: Kind) -> u64 {
    if kind == Kind::Dir {
        FS_REMOVE_DIR
    } else {
        FS_REMOVE_FILE
    }
}

/// Moving or linking an entry between directories: making it in the new
/// one (and removing it from the old one, for a rename); between distinct
/// directories, REFER on both sides, else EXDEV.
pub fn check_reparent(
    old_dir: &str,
    new_dir: &str,
    kind: Kind,
    rename: bool,
    replaced: Option<Kind>,
) -> KResult<()> {
    let Some(d) = domain() else {
        return Ok(());
    };
    check_in(&d, new_dir, None, make_right(kind))?;
    if let Some(k) = replaced {
        check_in(&d, new_dir, None, remove_right(k))?;
    }
    if rename {
        check_in(&d, old_dir, None, remove_right(kind))?;
    }
    if old_dir != new_dir {
        let refer_ok = check_in(&d, old_dir, None, FS_REFER).is_ok()
            && check_in(&d, new_dir, None, FS_REFER).is_ok();
        if !refer_ok {
            return Err(EXDEV);
        }
    }
    Ok(())
}

/// TCP bind/connect to `port`.
pub fn check_port(port: u16, access: u64) -> KResult<()> {
    let Some(d) = domain() else {
        return Ok(());
    };
    for l in d.layers.iter() {
        if l.net & access == 0 {
            continue;
        }
        if l.rules.net.get(&(port as u64)).copied().unwrap_or(0) & access == 0 {
            return Err(EACCES);
        }
    }
    Ok(())
}

/// Whether a thread in `caller` reaches one in `target` under `scope`:
/// every caller layer with that scope must also be a layer of the target.
fn in_scope(caller: Option<&Arc<Domain>>, target: Option<&Arc<Domain>>, scope: u64) -> bool {
    let Some(c) = caller else {
        return true;
    };
    for (i, l) in c.layers.iter().enumerate() {
        if l.scoped & scope == 0 {
            continue;
        }
        let same = target
            .and_then(|t| t.layers.get(i))
            .is_some_and(|x| Arc::ptr_eq(x, l));
        if !same {
            return false;
        }
    }
    true
}

fn task_domain(p: &crate::task::Process) -> Option<Arc<Domain>> {
    p.main_thread().and_then(|t| t.landlock.lock().clone())
}

/// A signal from the current thread to process `target` (EPERM if not).
pub fn may_signal(target: &crate::task::Process) -> bool {
    let c = domain();
    c.is_none() || in_scope(c.as_ref(), task_domain(target).as_ref(), SCOPE_SIGNAL)
}

/// Connecting or sending to an abstract UNIX socket created in `peer`.
pub fn may_reach_abstract(peer: Option<&Arc<Domain>>) -> bool {
    in_scope(domain().as_ref(), peer, SCOPE_ABSTRACT_UNIX_SOCKET)
}

/// ptrace and /proc inspection: the target's domain must be the caller's
/// or nested in it.
pub fn may_ptrace(caller: &crate::task::Process, target: &crate::task::Process) -> bool {
    let c = if core::ptr::eq(caller, &*current().process) {
        domain()
    } else {
        task_domain(caller)
    };
    let Some(c) = c else {
        return true;
    };
    let t = task_domain(target);
    let Some(t) = t else {
        return false;
    };
    t.layers.len() >= c.layers.len()
        && c.layers
            .iter()
            .zip(t.layers.iter())
            .all(|(a, b)| Arc::ptr_eq(a, b))
}
