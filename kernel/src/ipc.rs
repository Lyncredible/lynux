//! System V IPC: shared memory, semaphores and message queues, one set of
//! each per IPC namespace, listed in /proc/sysvipc.
use crate::errno::*;
use crate::fs::Node;
use crate::ns::Ipc;
use crate::sync::SpinLock;
use crate::task::cred::{self, Cred};
use crate::task::wait::{WaitError, WaitQueue, wait_event};
use crate::task::{self, current};
use crate::uaccess;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;

const IPC_CREAT: u32 = 0o1000;
const IPC_EXCL: u32 = 0o2000;
const IPC_NOWAIT: u32 = 0o4000;
const IPC_RMID: u32 = 0;
const IPC_SET: u32 = 1;
const IPC_STAT: u32 = 2;
const IPC_INFO: u32 = 3;
/// glibc ORs IPC_64 into control commands.
const IPC_64: u32 = 0x100;

const SHM_LOCK: u32 = 11;
const SHM_UNLOCK: u32 = 12;
const SHM_STAT: u32 = 13;
const SHM_INFO: u32 = 14;
const SHM_STAT_ANY: u32 = 15;
const SHM_RDONLY: u32 = 0o10000;
const SHM_RND: u32 = 0o20000;
const SHM_REMAP: u32 = 0o40000;
const SHM_EXEC: u32 = 0o100000;
/// Mode bits: marked for removal, locked.
const SHM_DEST: u32 = 0o1000;
const SHM_LOCKED: u32 = 0o2000;

const GETPID: u32 = 11;
const GETVAL: u32 = 12;
const GETALL: u32 = 13;
const GETNCNT: u32 = 14;
const GETZCNT: u32 = 15;
const SETVAL: u32 = 16;
const SETALL: u32 = 17;
const SEM_STAT: u32 = 18;
const SEM_INFO: u32 = 19;
const SEM_STAT_ANY: u32 = 20;
const SEM_UNDO: i16 = 0x1000;

const MSG_STAT: u32 = 11;
const MSG_INFO: u32 = 12;
const MSG_STAT_ANY: u32 = 13;
const MSG_NOERROR: u32 = 0o10000;
const MSG_EXCEPT: u32 = 0o20000;
const MSG_COPY: u32 = 0o40000;

// Limits: Linux defaults.
const SHMMAX: u64 = u64::MAX - (1 << 24);
const SHMMNI: u32 = 4096;
const SEMMSL: u32 = 32000;
const SEMMNS: u32 = 1_024_000_000;
const SEMOPM: usize = 500;
const SEMMNI: u32 = 32000;
const SEMVMX: i32 = 32767;
const MSGMAX: usize = 8192;
const MSGMNB: u64 = 16384;
const MSGMNI: u32 = 32000;
const SEQ_MUL: u32 = 32768;

const CAP_IPC_OWNER: u32 = 15;
const CAP_SYS_ADMIN: u32 = 21;
const CAP_SYS_RESOURCE: u32 = 24;

const S_IRUGO: u32 = 0o444;
const S_IWUGO: u32 = 0o222;
const S_IXUGO: u32 = 0o111;

fn now() -> u64 {
    crate::arch::time::realtime_ns() / 1_000_000_000
}

fn pid() -> u32 {
    current().process.pid
}

/// A global pid as the caller numbers it.
fn vpid(g: u32) -> u32 {
    if g == 0 { 0 } else { crate::pidns::vnr(g) }
}

/// kern_ipc_perm, with kernel ids.
#[derive(Clone)]
struct Perm {
    key: i32,
    uid: u32,
    gid: u32,
    cuid: u32,
    cgid: u32,
    mode: u32,
    seq: u16,
}

fn cred() -> Cred {
    *current().process.cred.lock()
}

impl Perm {
    fn new(key: i32, flg: u32) -> Perm {
        let c = cred();
        Perm {
            key,
            uid: c.euid,
            gid: c.egid,
            cuid: c.euid,
            cgid: c.egid,
            mode: flg & 0o777,
            seq: 0,
        }
    }

    /// ipcperms: whether the caller may access with the rwx bits of `flag`.
    fn allows(&self, ns: &Ipc, flag: u32) -> bool {
        let want = (flag >> 6 | flag >> 3 | flag) & 7;
        let euid = cred().euid;
        let granted = if euid == self.cuid || euid == self.uid {
            self.mode >> 6
        } else if crate::fs::perm::in_group(self.cgid) || crate::fs::perm::in_group(self.gid) {
            self.mode >> 3
        } else {
            self.mode
        };
        want & !granted == 0 || cred::ns_capable(&ns.owner, CAP_IPC_OWNER)
    }

    fn check(&self, ns: &Ipc, flag: u32) -> KResult<()> {
        if self.allows(ns, flag) {
            Ok(())
        } else {
            Err(EACCES)
        }
    }

    /// IPC_SET and IPC_RMID: the owner, creator or an administrator.
    fn may_control(&self, ns: &Ipc) -> KResult<()> {
        let euid = cred().euid;
        if euid == self.uid || euid == self.cuid || cred::ns_capable(&ns.owner, CAP_SYS_ADMIN) {
            Ok(())
        } else {
            Err(EPERM)
        }
    }

    /// struct ipc64_perm (48 bytes), ids as the caller sees them.
    fn put(&self, b: &mut [u8]) {
        let m = crate::userns::munge;
        b[0..4].copy_from_slice(&self.key.to_le_bytes());
        b[4..8].copy_from_slice(&m(self.uid, false).to_le_bytes());
        b[8..12].copy_from_slice(&m(self.gid, true).to_le_bytes());
        b[12..16].copy_from_slice(&m(self.cuid, false).to_le_bytes());
        b[16..20].copy_from_slice(&m(self.cgid, true).to_le_bytes());
        b[20..24].copy_from_slice(&self.mode.to_le_bytes());
        b[24..26].copy_from_slice(&self.seq.to_le_bytes());
    }

    /// IPC_SET: owner ids and permission bits from an ipc64_perm.
    fn set(&mut self, b: &[u8]) -> KResult<()> {
        let id = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let uid = crate::userns::down(id(4), false).ok_or(EINVAL)?;
        let gid = crate::userns::down(id(8), true).ok_or(EINVAL)?;
        self.uid = uid;
        self.gid = gid;
        self.mode = (self.mode & !0o777) | (id(20) & 0o777);
        Ok(())
    }
}

trait Obj {
    fn perm(&self) -> &Perm;
    fn perm_mut(&mut self) -> &mut Perm;
}

/// One kind of object: by index; ids are seq * 32768 + index.
struct Ids<T> {
    map: BTreeMap<u32, T>,
    seq: u16,
    /// The last index handed out (-1: none yet), as Linux's last_idx.
    last_idx: i32,
}

impl<T: Obj> Ids<T> {
    const fn new() -> Ids<T> {
        Ids {
            map: BTreeMap::new(),
            seq: 0,
            last_idx: -1,
        }
    }

    fn id_of(idx: u32, o: &T) -> i32 {
        (o.perm().seq as u32 * SEQ_MUL + idx) as i32
    }

    fn get(&self, id: i32) -> KResult<&T> {
        let idx = (id as u32) % SEQ_MUL;
        match self.map.get(&idx) {
            Some(o) if id >= 0 && Self::id_of(idx, o) == id => Ok(o),
            _ => Err(EINVAL),
        }
    }

    fn get_mut(&mut self, id: i32) -> KResult<&mut T> {
        self.get(id)?;
        Ok(self.map.get_mut(&((id as u32) % SEQ_MUL)).unwrap())
    }

    fn remove(&mut self, id: i32) {
        self.map.remove(&((id as u32) % SEQ_MUL));
    }

    /// A new object's id, as Linux's ipc_idr_alloc: indexes go round
    /// (idr_alloc_cyclic) below max(in use * 3/2, 64), capped at `max`,
    /// and the sequence number moves on each time they wrap; so ids run
    /// 0, 1, 2 and so on until an index is reused.
    fn add(&mut self, mut o: T, max: u32) -> KResult<i32> {
        let in_use = self.map.len() as u32;
        if in_use >= max {
            return Err(ENOSPC);
        }
        let max_idx = (in_use * 3 / 2).max(64).min(max);
        let start = (self.last_idx + 1) as u32;
        let free = |i: &u32| !self.map.contains_key(i);
        let idx = (start..max_idx)
            .find(free)
            .or_else(|| (0..max_idx.min(start)).find(free))
            .ok_or(ENOSPC)?;
        if idx as i32 <= self.last_idx {
            // Linux's ipcid_seq_max: INT_MAX >> IPCMNI_SHIFT.
            self.seq = if self.seq >= u16::MAX - 1 {
                0
            } else {
                self.seq + 1
            };
        }
        self.last_idx = idx as i32;
        o.perm_mut().seq = self.seq;
        let id = Self::id_of(idx, &o);
        self.map.insert(idx, o);
        Ok(id)
    }

    /// The *get(2) lookup: existing object for `key`, or a new one.
    fn lookup(
        &mut self,
        ns: &Ipc,
        key: i32,
        flg: u32,
        max: u32,
        check: impl FnOnce(&T) -> KResult<()>,
        make: impl FnOnce() -> KResult<T>,
    ) -> KResult<u64> {
        if key != 0 {
            if let Some((&idx, o)) = self.map.iter().find(|(_, o)| o.perm().key == key) {
                if flg & IPC_CREAT != 0 && flg & IPC_EXCL != 0 {
                    return Err(EEXIST);
                }
                check(o)?;
                o.perm().check(ns, flg)?;
                return Ok(Self::id_of(idx, o) as u64);
            }
            if flg & IPC_CREAT == 0 {
                return Err(ENOENT);
            }
        }
        Ok(self.add(make()?, max)? as u64)
    }

    /// The highest index in use (IPC_INFO and friends return it).
    fn max_idx(&self) -> u64 {
        self.map.keys().next_back().map_or(0, |&i| i as u64)
    }

    /// *_STAT by index: the object and its id.
    fn by_index(&self, idx: i32) -> KResult<(i32, &T)> {
        let o = self.map.get(&(idx as u32)).ok_or(EINVAL)?;
        Ok((Self::id_of(idx as u32, o), o))
    }
}

/// The objects of an IPC namespace.
/// An IPC namespace's limits (/proc/sys/kernel shm*, sem, msg*), with
/// Linux's defaults.
#[derive(Clone, Copy)]
pub struct Limits {
    pub shmmax: u64,
    pub shmall: u64,
    pub shmmni: u32,
    pub shm_rmid_forced: u32,
    /// SEMMSL, SEMMNS, SEMOPM, SEMMNI.
    pub sem: [u32; 4],
    pub msgmax: u64,
    pub msgmnb: u64,
    pub msgmni: u32,
}

const LIMITS: Limits = Limits {
    shmmax: SHMMAX,
    shmall: SHMMAX,
    shmmni: SHMMNI,
    shm_rmid_forced: 0,
    sem: [SEMMSL, SEMMNS, SEMOPM as u32, SEMMNI],
    msgmax: MSGMAX as u64,
    msgmnb: MSGMNB,
    msgmni: MSGMNI,
};

pub struct State {
    pub limits: SpinLock<Limits>,
    shm: SpinLock<Ids<Shm>>,
    sem: SpinLock<Ids<SemSet>>,
    msg: SpinLock<Ids<Msq>>,
    /// Woken when semaphores or queues change.
    wq: WaitQueue,
}

impl State {
    pub const fn new() -> State {
        State {
            limits: SpinLock::new(LIMITS),
            shm: SpinLock::new(Ids::new()),
            sem: SpinLock::new(Ids::new()),
            msg: SpinLock::new(Ids::new()),
            wq: WaitQueue::new(),
        }
    }
}

impl Default for State {
    fn default() -> State {
        State::new()
    }
}

fn ipc_ns() -> Arc<Ipc> {
    current().process.ns.lock().ipc.clone()
}

/// The control command without IPC_64.
fn cmd_of(cmd: u32) -> u32 {
    cmd & !IPC_64
}

// ---- shared memory ----

struct Shm {
    perm: Perm,
    size: u64,
    node: Arc<dyn Node>,
    atime: u64,
    dtime: u64,
    ctime: u64,
    cpid: u32,
    lpid: u32,
    /// SHM_HUGETLB: the huge page size (0 for ordinary pages).
    huge: u64,
}

impl Obj for Shm {
    fn perm(&self) -> &Perm {
        &self.perm
    }
    fn perm_mut(&mut self) -> &mut Perm {
        &mut self.perm
    }
}

impl Shm {
    /// Attachments: every mapping holds the backing node.
    fn nattch(&self) -> u64 {
        Arc::strong_count(&self.node) as u64 - 1
    }

    /// struct shmid64_ds (112 bytes).
    fn ds(&self) -> [u8; 112] {
        let mut b = [0u8; 112];
        self.perm.put(&mut b);
        for (o, v) in [
            (48, self.size),
            (56, self.atime),
            (64, self.dtime),
            (72, self.ctime),
            (88, self.nattch()),
        ] {
            b[o..o + 8].copy_from_slice(&v.to_le_bytes());
        }
        b[80..84].copy_from_slice(&vpid(self.cpid).to_le_bytes());
        b[84..88].copy_from_slice(&vpid(self.lpid).to_le_bytes());
        b
    }
}

/// Free removed segments once nothing has them attached.
fn shm_prune(ids: &mut Ids<Shm>) {
    ids.map
        .retain(|_, s| s.perm.mode & SHM_DEST == 0 || s.nattch() > 0);
}

pub fn sys_shmget(key: i32, size: u64, flg: u32) -> KResult<u64> {
    let ns = ipc_ns();
    let l = *ns.sysv.limits.lock();
    let mut ids = ns.sysv.shm.lock();
    shm_prune(&mut ids);
    ids.lookup(
        &ns,
        key,
        flg,
        l.shmmni,
        |s| if size > s.size { Err(EINVAL) } else { Ok(()) },
        || {
            if !(1..=l.shmmax).contains(&size) {
                return Err(EINVAL);
            }
            // SHM_HUGETLB: as mmap's MAP_HUGETLB (SHM_NORESERVE 010000).
            let huge = if flg & 0o4000 != 0 {
                crate::syscall::mm::hugetlb_setup(flg >> 26, flg & 0o10000 != 0)?
            } else {
                0
            };
            let node: Arc<dyn Node> = crate::fs::tmpfs::TmpNode::new_anon_file();
            // A huge segment's file is whole huge pages (newseg passes
            // hugetlb_file_setup the rounded size), so shmdt unmaps all of
            // an attachment; IPC_STAT still shows the size asked for.
            node.truncate(if huge != 0 {
                (size + huge - 1) & !(huge - 1)
            } else {
                size
            })?;
            Ok(Shm {
                perm: Perm::new(key, flg),
                size,
                node,
                atime: 0,
                dtime: 0,
                ctime: now(),
                cpid: pid(),
                lpid: 0,
                huge,
            })
        },
    )
}

pub fn sys_shmat(id: i32, addr: u64, flg: u32) -> KResult<u64> {
    use crate::mm::vm::{MAP_FIXED, MAP_SHARED, PROT_EXEC, PROT_READ, PROT_WRITE};
    let (mut prot, mut acc) = if flg & SHM_RDONLY != 0 {
        (PROT_READ, S_IRUGO)
    } else {
        (PROT_READ | PROT_WRITE, S_IRUGO | S_IWUGO)
    };
    if flg & SHM_EXEC != 0 {
        prot |= PROT_EXEC;
        acc |= S_IXUGO;
    }
    prot = crate::syscall::mm::implied(prot);
    let mut addr = addr;
    if addr & 0xfff != 0 {
        if flg & SHM_RND == 0 {
            return Err(EINVAL);
        }
        addr &= !0xfff;
    }
    if addr == 0 && flg & SHM_REMAP != 0 {
        return Err(EINVAL);
    }
    let ns = ipc_ns();
    let (node, size, key, huge) = {
        let ids = ns.sysv.shm.lock();
        let s = ids.get(id)?;
        s.perm.check(&ns, acc)?;
        (s.node.clone(), s.size, s.perm.key, s.huge)
    };
    let refused = crate::syscall::prctl::mdwe_denies(prot, prot);
    let mm = current().mm();
    let at = {
        let mut m = mm.inner.lock();
        if huge != 0 {
            // Huge pages: whole ones, at a huge page boundary.
            let len = (size + huge - 1) & !(huge - 1);
            let at = crate::syscall::mm::huge_place(&m, addr, len, addr != 0, huge)?;
            if addr != 0 && flg & SHM_REMAP == 0 && !m.range_free(at, at + len) {
                return Err(EINVAL);
            }
            if refused {
                return Err(EACCES);
            }
            let at = m.mmap(
                at,
                len,
                prot,
                MAP_SHARED | MAP_FIXED,
                Some(node),
                0,
                format!("/SYSV{:08x} (deleted)", key as u32),
            )?;
            crate::syscall::mm::mark_hugetlb(&mut m, at, len, huge);
            drop(m);
            if let Ok(s) = ns.sysv.shm.lock().get_mut(id) {
                s.atime = now();
                s.lpid = pid();
            }
            return Ok(at);
        }
        let len = (size + 0xfff) & !0xfff;
        if addr != 0 {
            const TOP: u64 = crate::mm::paging::USER_TOP;
            let end = addr.checked_add(len).ok_or(EINVAL)?;
            if flg & SHM_REMAP == 0 && addr < TOP && !m.range_free(addr, end.min(TOP)) {
                return Err(EINVAL);
            }
            if end > TOP {
                return Err(ENOMEM);
            }
        }
        if refused {
            return Err(EACCES);
        }
        let flags = MAP_SHARED | if addr != 0 { MAP_FIXED } else { 0 };
        m.mmap(
            addr,
            size,
            prot,
            flags,
            Some(node),
            0,
            format!("/SYSV{:08x} (deleted)", key as u32),
        )?
    };
    if let Ok(s) = ns.sysv.shm.lock().get_mut(id) {
        s.atime = now();
        s.lpid = pid();
    }
    Ok(at)
}

pub fn sys_shmdt(addr: u64) -> KResult<u64> {
    if addr & 0xfff != 0 {
        return Err(EINVAL);
    }
    let mm = current().mm();
    let node = {
        let mut m = mm.inner.lock();
        // As Linux do_shmdt: the first segment mapping at or after `addr`
        // placed as if attached at `addr` (its offset is its distance from
        // it), even if the attachment's start was unmapped since.
        let attached_at = |v: &crate::mm::vm::Vma| {
            v.name.starts_with("/SYSV") && v.file.is_some() && v.offset == v.start - addr
        };
        let node = m
            .vmas
            .range(addr..)
            .map(|(_, v)| v)
            .find(|v| attached_at(v))
            .and_then(|v| v.file.clone())
            .ok_or(EINVAL)?;
        let end = addr.saturating_add((node.stat().size + 0xfff) & !0xfff);
        let parts: Vec<(u64, u64)> = m
            .vmas
            .range(addr..end)
            .map(|(_, v)| v)
            .filter(|v| attached_at(v) && v.end <= end)
            .filter(|v| v.file.as_ref().is_some_and(|f| Arc::ptr_eq(f, &node)))
            // Sealed parts stay, silently (do_vma_munmap fails; shmdt
            // still returns 0).
            .filter(|v| !v.sealed)
            .map(|v| (v.start, v.end))
            .collect();
        // All sealed: nothing detached, so no detach recorded (Linux
        // updates shm_dtime as each mapping closes).
        if parts.is_empty() {
            return Ok(0);
        }
        for (s, e) in parts {
            m.unmap(s, e);
        }
        node
    };
    let ns = ipc_ns();
    let mut ids = ns.sysv.shm.lock();
    if let Some(s) = ids.map.values_mut().find(|s| Arc::ptr_eq(&s.node, &node)) {
        s.dtime = now();
        s.lpid = pid();
    }
    drop(node);
    shm_prune(&mut ids);
    Ok(0)
}

pub fn sys_shmctl(id: i32, cmd: u32, buf: u64) -> KResult<u64> {
    let ns = ipc_ns();
    let cmd = cmd_of(cmd);
    let l = *ns.sysv.limits.lock();
    let mut ids = ns.sysv.shm.lock();
    shm_prune(&mut ids);
    match cmd {
        IPC_INFO => {
            let mut b = [0u8; 72];
            for (i, v) in [l.shmmax, 1, l.shmmni as u64, l.shmmni as u64, l.shmall]
                .iter()
                .enumerate()
            {
                b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
            }
            let r = ids.max_idx();
            drop(ids);
            uaccess::write_bytes(buf, &b)?;
            Ok(r)
        }
        SHM_INFO => {
            let mut b = [0u8; 48];
            b[0..4].copy_from_slice(&(ids.map.len() as u32).to_le_bytes());
            let pages: u64 = ids.map.values().map(|s| s.size.div_ceil(4096)).sum();
            b[8..16].copy_from_slice(&pages.to_le_bytes());
            b[16..24].copy_from_slice(&pages.to_le_bytes());
            let r = ids.max_idx();
            drop(ids);
            uaccess::write_bytes(buf, &b)?;
            Ok(r)
        }
        SHM_STAT | SHM_STAT_ANY | IPC_STAT => {
            let (rid, s) = if cmd == IPC_STAT {
                (id, ids.get(id)?)
            } else {
                ids.by_index(id)?
            };
            if cmd != SHM_STAT_ANY {
                s.perm.check(&ns, S_IRUGO)?;
            }
            let b = s.ds();
            drop(ids);
            uaccess::write_bytes(buf, &b)?;
            Ok(if cmd == IPC_STAT { 0 } else { rid as u64 })
        }
        IPC_SET => {
            // Linux reads the new values (EFAULT) before it looks up the id.
            drop(ids);
            let mut b = [0u8; 48];
            uaccess::read_bytes(buf, &mut b)?;
            let mut ids = ns.sysv.shm.lock();
            ids.get(id)?.perm.may_control(&ns)?;
            let s = ids.get_mut(id)?;
            s.perm.set(&b)?;
            s.ctime = now();
            Ok(0)
        }
        IPC_RMID => {
            let s = ids.get_mut(id)?;
            s.perm.may_control(&ns)?;
            s.perm.mode |= SHM_DEST;
            s.perm.key = 0;
            shm_prune(&mut ids);
            Ok(0)
        }
        SHM_LOCK | SHM_UNLOCK => {
            let s = ids.get_mut(id)?;
            if !cred::ns_capable(&ns.owner, 14) {
                s.perm.may_control(&ns)?;
            }
            if cmd == SHM_LOCK {
                s.perm.mode |= SHM_LOCKED;
            } else {
                s.perm.mode &= !SHM_LOCKED;
            }
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}

// ---- semaphores ----

struct SemSet {
    perm: Perm,
    /// Value and the pid of the last operation, per semaphore.
    vals: Vec<(i32, u32)>,
    /// Tasks waiting for an increase / for zero, per semaphore.
    ncnt: Vec<u32>,
    zcnt: Vec<u32>,
    otime: u64,
    ctime: u64,
    /// SEM_UNDO adjustments by (process, semaphore).
    undo: BTreeMap<(u32, u16), i32>,
}

impl Obj for SemSet {
    fn perm(&self) -> &Perm {
        &self.perm
    }
    fn perm_mut(&mut self) -> &mut Perm {
        &mut self.perm
    }
}

impl SemSet {
    /// struct semid64_ds (104 bytes).
    fn ds(&self) -> [u8; 104] {
        let mut b = [0u8; 104];
        self.perm.put(&mut b);
        for (o, v) in [
            (48, self.otime),
            (64, self.ctime),
            (80, self.vals.len() as u64),
        ] {
            b[o..o + 8].copy_from_slice(&v.to_le_bytes());
        }
        b
    }
}

pub fn sys_semget(key: i32, nsems: i32, flg: u32) -> KResult<u64> {
    let ns = ipc_ns();
    let [semmsl, _, _, semmni] = ns.sysv.limits.lock().sem;
    // A count past SEMMSL is EINVAL before the key is looked up.
    if nsems < 0 || nsems as u32 > semmsl {
        return Err(EINVAL);
    }
    let mut ids = ns.sysv.sem.lock();
    ids.lookup(
        &ns,
        key,
        flg,
        semmni,
        |s| {
            if nsems > s.vals.len() as i32 {
                Err(EINVAL)
            } else {
                Ok(())
            }
        },
        || {
            if nsems <= 0 || nsems as u32 > semmsl {
                return Err(EINVAL);
            }
            let n = nsems as usize;
            Ok(SemSet {
                perm: Perm::new(key, flg),
                vals: alloc::vec![(0, 0); n],
                ncnt: alloc::vec![0; n],
                zcnt: alloc::vec![0; n],
                otime: 0,
                ctime: now(),
                undo: BTreeMap::new(),
            })
        },
    )
}

/// A sembuf: semaphore, operation, flags.
type SemBuf = (u16, i16, i16);

/// Apply all of `ops` or none: Ok(None) done, Ok(Some((n, zero))) must wait
/// on semaphore n (for zero, or for an increase).
fn try_ops(s: &mut SemSet, ops: &[SemBuf]) -> KResult<Option<(usize, bool)>> {
    let mut v: Vec<i32> = s.vals.iter().map(|x| x.0).collect();
    for &(n, op, flg) in ops {
        let cur = &mut v[n as usize];
        let wait = if op == 0 {
            *cur != 0
        } else if *cur + op as i32 > SEMVMX {
            return Err(ERANGE);
        } else if *cur + (op as i32) < 0 {
            true
        } else {
            *cur += op as i32;
            false
        };
        if wait {
            if flg as u32 & IPC_NOWAIT != 0 {
                return Err(EAGAIN);
            }
            return Ok(Some((n as usize, op == 0)));
        }
    }
    let me = pid();
    for &(n, op, flg) in ops {
        let i = n as usize;
        s.vals[i] = (v[i], me);
        if flg & SEM_UNDO != 0 && op != 0 {
            crate::task::current()
                .process
                .sem_undo
                .store(true, core::sync::atomic::Ordering::Relaxed);
            *s.undo.entry((me, n)).or_insert(0) -= op as i32;
        }
    }
    s.undo.retain(|_, a| *a != 0);
    s.otime = now();
    Ok(None)
}

pub fn sys_semtimedop(id: i32, sops: u64, nsops: u64, timeout: u64) -> KResult<u64> {
    // Linux's order: copy the timeout, check the count, copy the
    // operations, then check the id and the timeout's value.
    let nsops = nsops as u32 as u64;
    let ts: Option<[i64; 2]> = if timeout != 0 {
        Some(uaccess::read(timeout)?)
    } else {
        None
    };
    if nsops > ipc_ns().sysv.limits.lock().sem[2] as u64 {
        return Err(E2BIG);
    }
    if nsops < 1 {
        return Err(EINVAL);
    }
    let mut raw = alloc::vec![0u8; nsops as usize * 6];
    uaccess::read_bytes(sops, &mut raw)?;
    let ops: Vec<SemBuf> = raw
        .chunks(6)
        .map(|c| {
            (
                u16::from_le_bytes([c[0], c[1]]),
                i16::from_le_bytes([c[2], c[3]]),
                i16::from_le_bytes([c[4], c[5]]),
            )
        })
        .collect();
    if id < 0 {
        return Err(EINVAL);
    }
    let deadline = if let Some([sec, nsec]) = ts {
        if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
            return Err(EINVAL);
        }
        Some(crate::arch::time::monotonic_ns() + sec as u64 * 1_000_000_000 + nsec as u64)
    } else {
        None
    };
    let alter = ops.iter().any(|o| o.1 != 0);
    let ns = ipc_ns();
    // Where we are counted as a waiter (GETNCNT/GETZCNT).
    let mut waiting: Option<(usize, bool)> = None;
    let unwait = |s: &mut SemSet, w: &mut Option<(usize, bool)>| {
        if let Some((n, zero)) = w.take() {
            let c = if zero { &mut s.zcnt[n] } else { &mut s.ncnt[n] };
            *c -= 1;
        }
    };
    let mut first = true;
    let r = wait_event(&[&ns.sysv.wq], deadline, true, || {
        let mut ids = ns.sysv.sem.lock();
        let s = match ids.get_mut(id) {
            Ok(s) => s,
            Err(_) => return Some(Err(if first { EINVAL } else { EIDRM })),
        };
        first = false;
        if ops.iter().any(|o| o.0 as usize >= s.vals.len()) {
            return Some(Err(EFBIG));
        }
        if let Err(e) = s.perm.check(&ns, if alter { S_IWUGO } else { S_IRUGO }) {
            return Some(Err(e));
        }
        match try_ops(s, &ops) {
            Ok(None) => {
                unwait(s, &mut waiting);
                Some(Ok(()))
            }
            Ok(Some(w)) => {
                if waiting != Some(w) {
                    unwait(s, &mut waiting);
                    let c = if w.1 {
                        &mut s.zcnt[w.0]
                    } else {
                        &mut s.ncnt[w.0]
                    };
                    *c += 1;
                    waiting = Some(w);
                }
                None
            }
            Err(e) => {
                unwait(s, &mut waiting);
                Some(Err(e))
            }
        }
    });
    if waiting.is_some() {
        if let Ok(s) = ns.sysv.sem.lock().get_mut(id) {
            unwait(s, &mut waiting);
        }
    }
    match r {
        Ok(Ok(())) => {
            if alter {
                ns.sysv.wq.wake_all();
            }
            Ok(0)
        }
        Ok(Err(e)) => Err(e),
        Err(WaitError::TimedOut) => Err(EAGAIN),
        Err(_) => Err(EINTR),
    }
}

pub fn sys_semctl(id: i32, num: i32, cmd: u32, arg: u64) -> KResult<u64> {
    let ns = ipc_ns();
    let cmd = cmd_of(cmd);
    match cmd {
        IPC_INFO | SEM_INFO => {
            let [semmsl, semmns, semopm, semmni] = ns.sysv.limits.lock().sem.map(|x| x as i32);
            let ids = ns.sysv.sem.lock();
            let (usz, aem) = if cmd == SEM_INFO {
                let used: usize = ids.map.values().map(|s| s.vals.len()).sum();
                (ids.map.len() as i32, used as i32)
            } else {
                (20, SEMVMX)
            };
            let v: [i32; 10] = [
                semmns, semmni, semmns, semmns, semmsl, semopm, semopm, usz, SEMVMX, aem,
            ];
            let r = ids.max_idx();
            drop(ids);
            let b: Vec<u8> = v.iter().flat_map(|x| x.to_le_bytes()).collect();
            uaccess::write_bytes(arg, &b)?;
            return Ok(r);
        }
        SEM_STAT | SEM_STAT_ANY | IPC_STAT => {
            let ids = ns.sysv.sem.lock();
            let (rid, s) = if cmd == IPC_STAT {
                (id, ids.get(id)?)
            } else {
                ids.by_index(id)?
            };
            if cmd != SEM_STAT_ANY {
                s.perm.check(&ns, S_IRUGO)?;
            }
            let b = s.ds();
            drop(ids);
            uaccess::write_bytes(arg, &b)?;
            return Ok(if cmd == IPC_STAT { 0 } else { rid as u64 });
        }
        _ => {}
    }
    // Values for SETALL come from user memory before taking the lock.
    let all: Option<Vec<i32>> = if cmd == SETALL {
        let n = ns.sysv.sem.lock().get(id)?.vals.len();
        let mut b = alloc::vec![0u8; n * 2];
        uaccess::read_bytes(arg, &mut b)?;
        Some(
            b.chunks(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]) as i32)
                .collect(),
        )
    } else {
        None
    };
    let set: Option<[u8; 48]> = if cmd == IPC_SET {
        let mut b = [0u8; 48];
        uaccess::read_bytes(arg, &mut b)?;
        Some(b)
    } else {
        None
    };
    let mut ids = ns.sysv.sem.lock();
    let s = ids.get_mut(id)?;
    let n = s.vals.len();
    let one = || {
        if num < 0 || num as usize >= n {
            Err(EINVAL)
        } else {
            Ok(num as usize)
        }
    };
    let r = match cmd {
        GETVAL | GETPID | GETNCNT | GETZCNT => {
            let i = one()?;
            s.perm.check(&ns, S_IRUGO)?;
            Ok(match cmd {
                GETVAL => s.vals[i].0 as u64,
                GETPID => vpid(s.vals[i].1) as u64,
                GETNCNT => s.ncnt[i] as u64,
                _ => s.zcnt[i] as u64,
            })
        }
        GETALL => {
            s.perm.check(&ns, S_IRUGO)?;
            let b: Vec<u8> = s
                .vals
                .iter()
                .flat_map(|v| (v.0 as u16).to_le_bytes())
                .collect();
            drop(ids);
            uaccess::write_bytes(arg, &b)?;
            return Ok(0);
        }
        SETVAL => {
            let i = one()?;
            s.perm.check(&ns, S_IWUGO)?;
            let v = arg as i32;
            if !(0..=SEMVMX).contains(&v) {
                return Err(ERANGE);
            }
            s.vals[i] = (v, pid());
            s.undo.retain(|k, _| k.1 as usize != i);
            s.ctime = now();
            Ok(0)
        }
        SETALL => {
            s.perm.check(&ns, S_IWUGO)?;
            let all = all.unwrap();
            if all.len() != n {
                return Err(EINVAL); // resized meanwhile (removed and recreated)
            }
            if all.iter().any(|&v| v > SEMVMX) {
                return Err(ERANGE);
            }
            let me = pid();
            for (d, v) in s.vals.iter_mut().zip(all) {
                *d = (v, me);
            }
            s.undo.clear();
            s.ctime = now();
            Ok(0)
        }
        IPC_SET => {
            s.perm.may_control(&ns)?;
            s.perm.set(&set.unwrap())?;
            s.ctime = now();
            Ok(0)
        }
        IPC_RMID => {
            s.perm.may_control(&ns)?;
            ids.remove(id);
            Ok(0)
        }
        _ => Err(EINVAL),
    };
    drop(ids);
    if r.is_ok() && matches!(cmd, SETVAL | SETALL | IPC_RMID | IPC_SET) {
        ns.sysv.wq.wake_all();
    }
    r
}

/// Process exit: apply its SEM_UNDO adjustments.
pub fn exit(p: &task::Process) {
    let ns = p.ns.lock().ipc.clone();
    leave(p.pid, &ns);
}

/// Process `pid` leaves IPC namespace `ns` (exit, unshare, setns): apply
/// its SEM_UNDO adjustments there, as Linux exit_sem.
pub fn leave(pid: u32, ns: &Ipc) {
    let mut ids = ns.sysv.sem.lock();
    let mut any = false;
    for s in ids.map.values_mut() {
        let mine: Vec<(u16, i32)> = s
            .undo
            .iter()
            .filter(|(k, _)| k.0 == pid)
            .map(|(k, a)| (k.1, *a))
            .collect();
        for (n, adj) in mine {
            s.undo.remove(&(pid, n));
            let v = &mut s.vals[n as usize];
            *v = ((v.0 + adj).clamp(0, SEMVMX), pid);
            any = true;
        }
    }
    drop(ids);
    if any {
        ns.sysv.wq.wake_all();
    }
}

// ---- message queues ----

struct Msq {
    perm: Perm,
    msgs: VecDeque<(i64, Vec<u8>)>,
    qbytes: u64,
    stime: u64,
    rtime: u64,
    ctime: u64,
    lspid: u32,
    lrpid: u32,
}

impl Obj for Msq {
    fn perm(&self) -> &Perm {
        &self.perm
    }
    fn perm_mut(&mut self) -> &mut Perm {
        &mut self.perm
    }
}

impl Msq {
    fn cbytes(&self) -> u64 {
        self.msgs.iter().map(|m| m.1.len() as u64).sum()
    }

    /// struct msqid64_ds (120 bytes).
    fn ds(&self) -> [u8; 120] {
        let mut b = [0u8; 120];
        self.perm.put(&mut b);
        for (o, v) in [
            (48, self.stime),
            (56, self.rtime),
            (64, self.ctime),
            (72, self.cbytes()),
            (80, self.msgs.len() as u64),
            (88, self.qbytes),
        ] {
            b[o..o + 8].copy_from_slice(&v.to_le_bytes());
        }
        b[96..100].copy_from_slice(&vpid(self.lspid).to_le_bytes());
        b[100..104].copy_from_slice(&vpid(self.lrpid).to_le_bytes());
        b
    }
}

pub fn sys_msgget(key: i32, flg: u32) -> KResult<u64> {
    let ns = ipc_ns();
    let l = *ns.sysv.limits.lock();
    let mut ids = ns.sysv.msg.lock();
    ids.lookup(
        &ns,
        key,
        flg,
        l.msgmni,
        |_| Ok(()),
        || {
            Ok(Msq {
                perm: Perm::new(key, flg),
                msgs: VecDeque::new(),
                qbytes: l.msgmnb,
                stime: 0,
                rtime: 0,
                ctime: now(),
                lspid: 0,
                lrpid: 0,
            })
        },
    )
}

/// msgsnd/msgrcv: interrupted, they restart unless a handler runs.
fn wait_result<T>(r: Result<KResult<T>, WaitError>) -> KResult<T> {
    match r {
        Ok(r) => r,
        Err(_) => Err(ERESTARTNOHAND),
    }
}

pub fn sys_msgsnd(id: i32, msgp: u64, sz: u64, flg: u32) -> KResult<u64> {
    // Linux reads the type before checking the size and id.
    let ty: i64 = uaccess::read(msgp)?;
    if sz > ipc_ns().sysv.limits.lock().msgmax || (sz as i64) < 0 || id < 0 {
        return Err(EINVAL);
    }
    if ty < 1 {
        return Err(EINVAL);
    }
    let mut text = alloc::vec![0u8; sz as usize];
    uaccess::read_bytes(msgp + 8, &mut text)?;
    let ns = ipc_ns();
    let mut first = true;
    let mut text = Some(text);
    let r = wait_event(&[&ns.sysv.wq], None, true, || {
        let mut ids = ns.sysv.msg.lock();
        let q = match ids.get_mut(id) {
            Ok(q) => q,
            Err(_) => return Some(Err(if first { EINVAL } else { EIDRM })),
        };
        first = false;
        if let Err(e) = q.perm.check(&ns, S_IWUGO) {
            return Some(Err(e));
        }
        if q.cbytes() + sz > q.qbytes || q.msgs.len() as u64 + 1 > q.qbytes {
            return if flg & IPC_NOWAIT != 0 {
                Some(Err(EAGAIN))
            } else {
                None
            };
        }
        q.msgs.push_back((ty, text.take().unwrap()));
        q.lspid = pid();
        q.stime = now();
        Some(Ok(()))
    });
    wait_result(r)?;
    ns.sysv.wq.wake_all();
    Ok(0)
}

/// The index of the message msgrcv takes for `ty`.
fn pick(msgs: &VecDeque<(i64, Vec<u8>)>, ty: i64, except: bool) -> Option<usize> {
    if ty == 0 {
        (!msgs.is_empty()).then_some(0)
    } else if ty > 0 {
        msgs.iter().position(|m| (m.0 == ty) != except)
    } else {
        let lim = ty.unsigned_abs() as i64;
        let best = msgs.iter().filter(|m| m.0 <= lim).map(|m| m.0).min()?;
        msgs.iter().position(|m| m.0 == best)
    }
}

pub fn sys_msgrcv(id: i32, msgp: u64, sz: u64, ty: i64, flg: u32) -> KResult<u64> {
    if (sz as i64) < 0 {
        return Err(EINVAL);
    }
    let copy = flg & MSG_COPY != 0;
    if copy && (flg & MSG_EXCEPT != 0 || flg & IPC_NOWAIT == 0) {
        return Err(EINVAL);
    }
    let ns = ipc_ns();
    let mut first = true;
    let r = wait_event(&[&ns.sysv.wq], None, true, || {
        let mut ids = ns.sysv.msg.lock();
        let q = match ids.get_mut(id) {
            Ok(q) => q,
            Err(_) => return Some(Err(if first { EINVAL } else { EIDRM })),
        };
        first = false;
        if let Err(e) = q.perm.check(&ns, S_IRUGO) {
            return Some(Err(e));
        }
        let i = if copy {
            (ty >= 0 && (ty as usize) < q.msgs.len()).then_some(ty as usize)
        } else {
            pick(&q.msgs, ty, flg & MSG_EXCEPT != 0)
        };
        let Some(i) = i else {
            return if flg & IPC_NOWAIT != 0 {
                Some(Err(ENOMSG))
            } else {
                None
            };
        };
        if q.msgs[i].1.len() as u64 > sz && flg & MSG_NOERROR == 0 {
            return Some(Err(E2BIG));
        }
        if copy {
            return Some(Ok(q.msgs[i].clone()));
        }
        let m = q.msgs.remove(i).unwrap();
        q.lrpid = pid();
        q.rtime = now();
        Some(Ok(m))
    });
    let (mty, mut text) = wait_result(r)?;
    if !copy {
        ns.sysv.wq.wake_all();
    }
    text.truncate(sz as usize);
    uaccess::write::<i64>(msgp, mty)?;
    uaccess::write_bytes(msgp + 8, &text)?;
    Ok(text.len() as u64)
}

pub fn sys_msgctl(id: i32, cmd: u32, buf: u64) -> KResult<u64> {
    let ns = ipc_ns();
    let cmd = cmd_of(cmd);
    match cmd {
        IPC_INFO | MSG_INFO => {
            let l = *ns.sysv.limits.lock();
            let ids = ns.sysv.msg.lock();
            let (pool, map, tql) = if cmd == MSG_INFO {
                let n: usize = ids.map.values().map(|q| q.msgs.len()).sum();
                let b: u64 = ids.map.values().map(|q| q.cbytes()).sum();
                (
                    ids.map.len() as i32,
                    n as i32,
                    b.min(i32::MAX as u64) as i32,
                )
            } else {
                (
                    (l.msgmni as u64 * l.msgmnb / 1024) as i32,
                    l.msgmnb as i32,
                    l.msgmnb as i32,
                )
            };
            let r = ids.max_idx();
            drop(ids);
            let mut b = [0u8; 32];
            for (i, v) in [
                pool,
                map,
                l.msgmax as i32,
                l.msgmnb as i32,
                l.msgmni as i32,
                16,
                tql,
            ]
            .iter()
            .enumerate()
            {
                b[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
            }
            b[28..30].copy_from_slice(&0xffffu16.to_le_bytes());
            uaccess::write_bytes(buf, &b)?;
            Ok(r)
        }
        MSG_STAT | MSG_STAT_ANY | IPC_STAT => {
            let ids = ns.sysv.msg.lock();
            let (rid, q) = if cmd == IPC_STAT {
                (id, ids.get(id)?)
            } else {
                ids.by_index(id)?
            };
            if cmd != MSG_STAT_ANY {
                q.perm.check(&ns, S_IRUGO)?;
            }
            let b = q.ds();
            drop(ids);
            uaccess::write_bytes(buf, &b)?;
            Ok(if cmd == IPC_STAT { 0 } else { rid as u64 })
        }
        IPC_SET => {
            let mut b = [0u8; 120];
            uaccess::read_bytes(buf, &mut b)?;
            let qbytes = u64::from_le_bytes(b[88..96].try_into().unwrap());
            let mut ids = ns.sysv.msg.lock();
            let q = ids.get_mut(id)?;
            q.perm.may_control(&ns)?;
            let msgmnb = ns.sysv.limits.lock().msgmnb;
            if qbytes > msgmnb && !cred::ns_capable(&ns.owner, CAP_SYS_RESOURCE) {
                return Err(EPERM);
            }
            q.perm.set(&b)?;
            q.qbytes = qbytes;
            q.ctime = now();
            drop(ids);
            ns.sysv.wq.wake_all();
            Ok(0)
        }
        IPC_RMID => {
            let mut ids = ns.sysv.msg.lock();
            ids.get(id)?.perm.may_control(&ns)?;
            ids.remove(id);
            drop(ids);
            ns.sysv.wq.wake_all();
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}

// ---- /proc ----

/// /proc/sysvipc/{shm,sem,msg} for the caller's namespace.
pub fn proc_file(name: &str) -> Option<String> {
    let ns = ipc_ns();
    let m = crate::userns::munge;
    let mut out = String::new();
    match name {
        "shm" => {
            out.push_str("       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap\n");
            let mut ids = ns.sysv.shm.lock();
            shm_prune(&mut ids);
            for (&i, s) in &ids.map {
                let p = &s.perm;
                let _ = writeln!(
                    out,
                    "{:10} {:10}  {:4o} {:21} {:5} {:5}  {:5} {:5} {:5} {:5} {:5} {:10} {:10} {:10} {:21} {:21}",
                    p.key,
                    Ids::<Shm>::id_of(i, s),
                    p.mode,
                    s.size,
                    vpid(s.cpid),
                    vpid(s.lpid),
                    s.nattch(),
                    m(p.uid, false),
                    m(p.gid, true),
                    m(p.cuid, false),
                    m(p.cgid, true),
                    s.atime,
                    s.dtime,
                    s.ctime,
                    s.size.div_ceil(4096) * 4096,
                    0
                );
            }
        }
        "sem" => {
            out.push_str("       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n");
            for (&i, s) in &ns.sysv.sem.lock().map {
                let p = &s.perm;
                let _ = writeln!(
                    out,
                    "{:10} {:10}  {:4o} {:10} {:5} {:5} {:5} {:5} {:10} {:10}",
                    p.key,
                    Ids::<SemSet>::id_of(i, s),
                    p.mode,
                    s.vals.len(),
                    m(p.uid, false),
                    m(p.gid, true),
                    m(p.cuid, false),
                    m(p.cgid, true),
                    s.otime,
                    s.ctime
                );
            }
        }
        "msg" => {
            out.push_str("       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime\n");
            for (&i, q) in &ns.sysv.msg.lock().map {
                let p = &q.perm;
                let _ = writeln!(
                    out,
                    "{:10} {:10}  {:4o}  {:10} {:10} {:5} {:5} {:5} {:5} {:5} {:5} {:10} {:10} {:10}",
                    p.key,
                    Ids::<Msq>::id_of(i, q),
                    p.mode,
                    q.cbytes(),
                    q.msgs.len(),
                    vpid(q.lspid),
                    vpid(q.lrpid),
                    m(p.uid, false),
                    m(p.gid, true),
                    m(p.cuid, false),
                    m(p.cgid, true),
                    q.stime,
                    q.rtime,
                    q.ctime
                );
            }
        }
        _ => return None,
    }
    Some(out)
}

/// /proc/sys/kernel IPC limits of the caller's IPC namespace.
pub fn sysctl(name: &str) -> Option<String> {
    let l = *ipc_ns().sysv.limits.lock();
    let [msl, mns, opm, mni] = l.sem;
    Some(match name {
        "shmmax" => format!("{}\n", l.shmmax),
        "shmall" => format!("{}\n", l.shmall),
        "shmmni" => format!("{}\n", l.shmmni),
        "shm_rmid_forced" => format!("{}\n", l.shm_rmid_forced),
        "sem" => format!("{msl}\t{mns}\t{opm}\t{mni}\n"),
        "msgmax" => format!("{}\n", l.msgmax),
        "msgmnb" => format!("{}\n", l.msgmnb),
        "msgmni" => format!("{}\n", l.msgmni),
        _ => return None,
    })
}

/// Writing an IPC limit, with Linux's ranges: the counts of identifiers up
/// to IPCMNI (32768), the int ones to INT_MAX, shm_rmid_forced 0 or 1.
pub fn set_sysctl(name: &str, text: &str) -> KResult<()> {
    let nums: alloc::vec::Vec<i128> = text
        .split_whitespace()
        .map(|x| x.parse::<i128>().map_err(|_| EINVAL))
        .collect::<KResult<_>>()?;
    let one = || -> KResult<i128> {
        match nums.as_slice() {
            [v] => Ok(*v),
            _ => Err(EINVAL),
        }
    };
    let ns = ipc_ns();
    let mut l = ns.sysv.limits.lock();
    let int = |v: i128, lo: i128, hi: i128| -> KResult<i128> {
        if (lo..=hi).contains(&v) {
            Ok(v)
        } else {
            Err(EINVAL)
        }
    };
    match name {
        "shmmax" => l.shmmax = int(one()?, 0, u64::MAX as i128)? as u64,
        "shmall" => l.shmall = int(one()?, 0, u64::MAX as i128)? as u64,
        "shmmni" => l.shmmni = int(one()?, 0, 32768)? as u32,
        "shm_rmid_forced" => l.shm_rmid_forced = int(one()?, 0, 1)? as u32,
        "msgmax" => l.msgmax = int(one()?, 0, i32::MAX as i128)? as u64,
        "msgmnb" => l.msgmnb = int(one()?, 0, i32::MAX as i128)? as u64,
        "msgmni" => l.msgmni = int(one()?, 0, 32768)? as u32,
        "sem" => {
            // Linux: up to four ints (the rest unchanged), SEMMNI at most
            // IPCMNI.
            if nums.is_empty()
                || nums.len() > 4
                || nums.iter().any(|&v| !(0..=i32::MAX as i128).contains(&v))
            {
                return Err(EINVAL);
            }
            let mut sem = l.sem;
            for (i, v) in nums.iter().enumerate() {
                sem[i] = *v as u32;
            }
            if sem[3] > 32768 {
                return Err(EINVAL);
            }
            l.sem = sem;
        }
        _ => return Err(EINVAL),
    }
    Ok(())
}

pub const SYSCTLS: [&str; 8] = [
    "shmmax",
    "shmall",
    "shmmni",
    "shm_rmid_forced",
    "sem",
    "msgmax",
    "msgmnb",
    "msgmni",
];
