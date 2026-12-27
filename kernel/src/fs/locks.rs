//! Advisory file locks, as Linux fs/locks.c: POSIX byte-range locks owned
//! by an fd table (released when it closes any descriptor of the file),
//! OFD locks and flock locks owned by an open file (released at its last
//! close); file leases (F_SETLEASE); /proc/locks and fdinfo "lock:" lines.
use crate::errno::*;
use crate::fd::File;
use crate::sync::SpinLock;
use crate::task::wait::{WaitQueue, wait_event};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

pub const F_RDLCK: i16 = 0;
pub const F_WRLCK: i16 = 1;
pub const F_UNLCK: i16 = 2;
const OFFSET_MAX: u64 = i64::MAX as u64;
const MAX_DEADLK_ITERATIONS: usize = 10;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Posix,
    Ofd,
    Flock,
}

#[derive(Clone)]
struct Lock {
    class: Class,
    /// The fd table (POSIX) or open file (OFD, flock), by address.
    owner: usize,
    /// The open file it was set through (fdinfo).
    file: usize,
    ty: i16,
    start: u64,
    /// Inclusive; OFFSET_MAX: to the end of file.
    end: u64,
    /// The setter's process (global id).
    pid: u32,
    /// Creation order: /proc/locks lists newest first.
    seq: u64,
}

impl Lock {
    fn overlaps(&self, o: &Lock) -> bool {
        self.start <= o.end && o.start <= self.end
    }
    fn conflicts(&self, o: &Lock) -> bool {
        self.owner != o.owner && (self.ty == F_WRLCK || o.ty == F_WRLCK)
    }
}

struct Inode {
    dev: u64,
    ino: u64,
    /// POSIX and OFD locks: grouped by owner (in order of each owner's
    /// first lock), by start within an owner.
    posix: Vec<Lock>,
    flock: Vec<Lock>,
    leases: Vec<Lease>,
}

/// /proc/sys/fs/leases-enable, lease-break-time (seconds).
pub static LEASES_ENABLE: AtomicU64 = AtomicU64::new(1);
pub static LEASE_BREAK_TIME: AtomicU64 = AtomicU64::new(45);

/// A lease is being broken: to be removed, or downgraded to F_RDLCK.
const UNLOCK_PENDING: u8 = 1;
const DOWNGRADE_PENDING: u8 = 2;

/// A lease, owned by an open file.
struct Lease {
    file: usize,
    fref: Weak<File>,
    /// The descriptor it was set through (si_fd of the break signal).
    fd: i32,
    ty: i16,
    pending: u8,
    /// When a pending removal / downgrade happens anyway (ns; 0: none).
    break_time: u64,
    downgrade_time: u64,
    pid: u32,
    seq: u64,
}

impl Lease {
    /// target_leasetype: what F_GETLEASE and /proc/locks show.
    fn target(&self) -> i16 {
        if self.pending & UNLOCK_PENDING != 0 {
            F_UNLCK
        } else if self.pending & DOWNGRADE_PENDING != 0 {
            F_RDLCK
        } else {
            self.ty
        }
    }
}

/// Regular-file opens by node: (read-only, writable), as Linux's
/// i_readcount and i_writecount (lease conflicts).
static OPENS: SpinLock<BTreeMap<usize, (u32, u32)>> = SpinLock::new(BTreeMap::new());

fn counted(f: &File) -> bool {
    f.flags() & crate::fd::O_PATH == 0 && f.node.kind() == crate::fs::Kind::File
}

/// A regular file was opened (File constructors).
pub fn file_opened(f: &File) {
    if counted(f) {
        let mut o = OPENS.lock();
        let e = o.entry(node_key(f)).or_default();
        if f.writable() {
            e.1 += 1;
        } else {
            e.0 += 1;
        }
    }
}

/// A task waiting for a lock: its request, what it waits on, and where.
struct Blocked {
    req: Lock,
    blocker: Lock,
}

/// Locked files by node identity.
static LOCKS: SpinLock<BTreeMap<usize, Inode>> = SpinLock::new(BTreeMap::new());
/// Waiters by thread id.
static BLOCKED: SpinLock<BTreeMap<u32, Blocked>> = SpinLock::new(BTreeMap::new());
static WAIT: WaitQueue = WaitQueue::new();
static SEQ: AtomicU64 = AtomicU64::new(0);

fn node_key(f: &File) -> usize {
    alloc::sync::Arc::as_ptr(&f.node) as *const u8 as usize
}

fn file_key(f: &File) -> usize {
    f as *const File as usize
}

fn tgid() -> u32 {
    crate::task::current().pid()
}

fn new_lock(class: Class, owner: usize, f: &File, ty: i16, start: u64, end: u64) -> Lock {
    Lock {
        class,
        owner,
        file: file_key(f),
        ty,
        start,
        end,
        pid: tgid(),
        seq: 0,
    }
}

/// Wait for `retry` to stop returning EAGAIN-with-blocker; `deadlock`
/// is checked for POSIX requests before each sleep.
fn wait_for<T>(
    node: usize,
    req: &Lock,
    mut attempt: impl FnMut(&mut BTreeMap<usize, Inode>) -> Result<T, Lock>,
    wait: bool,
) -> KResult<T> {
    let tid = crate::task::current().tid();
    loop {
        let blocker = {
            let mut l = LOCKS.lock();
            match attempt(&mut l) {
                Ok(v) => {
                    BLOCKED.lock().remove(&tid);
                    return Ok(v);
                }
                Err(b) => b,
            }
        };
        if !wait {
            return Err(EAGAIN);
        }
        {
            let mut bl = BLOCKED.lock();
            if req.class == Class::Posix && deadlock(&bl, req.owner, &blocker) {
                bl.remove(&tid);
                return Err(EDEADLK);
            }
            bl.insert(
                tid,
                Blocked {
                    req: req.clone(),
                    blocker: blocker.clone(),
                },
            );
        }
        let seq = blocker.seq;
        let r = wait_event(&[&WAIT], None, true, || {
            let l = LOCKS.lock();
            let held = l
                .get(&node)
                .is_some_and(|i| i.posix.iter().chain(i.flock.iter()).any(|x| x.seq == seq));
            (!held).then_some(())
        });
        if r.is_err() {
            BLOCKED.lock().remove(&tid);
            return Err(ERESTARTSYS);
        }
    }
}

/// Linux posix_locks_deadlock: whether the blocker's owner waits, through
/// a chain of POSIX waiters, for `owner`.
fn deadlock(bl: &BTreeMap<u32, Blocked>, owner: usize, blocker: &Lock) -> bool {
    let mut cur = blocker.owner;
    for _ in 0..MAX_DEADLK_ITERATIONS {
        let Some(b) = bl
            .values()
            .find(|b| b.req.class == Class::Posix && b.req.owner == cur)
        else {
            return false;
        };
        if b.blocker.owner == owner {
            return true;
        }
        cur = b.blocker.owner;
    }
    false
}

fn changed() {
    WAIT.wake_all();
}

fn entry<'a>(l: &'a mut BTreeMap<usize, Inode>, node: usize, f: &File) -> &'a mut Inode {
    l.entry(node).or_insert_with(|| {
        let st = f.node.stat();
        Inode {
            dev: st.dev,
            ino: st.ino,
            posix: Vec::new(),
            flock: Vec::new(),
            leases: Vec::new(),
        }
    })
}

fn tidy(l: &mut BTreeMap<usize, Inode>, node: usize) {
    if l.get(&node)
        .is_some_and(|i| i.posix.is_empty() && i.flock.is_empty() && i.leases.is_empty())
    {
        l.remove(&node);
    }
}

/// Apply POSIX/OFD request `r` (F_UNLCK removes) to its owner's locks
/// (Linux posix_lock_inode): same-type neighbours merge into the first of
/// them, others are trimmed; one split in two keeps its right part and
/// gains a new left one (creation order, as /proc/locks shows it).
fn posix_apply(i: &mut Inode, mut r: Lock) {
    let pos = i.posix.iter().position(|x| x.owner == r.owner);
    let mut mine: Vec<Lock> = Vec::new();
    i.posix.retain(|x| {
        if x.owner == r.owner {
            mine.push(x.clone());
            false
        } else {
            true
        }
    });
    let adjacent = |x: &Lock, r: &Lock| {
        (x.end != OFFSET_MAX && x.end + 1 == r.start)
            || (r.end != OFFSET_MAX && r.end + 1 == x.start)
    };
    let mut out = Vec::new();
    let mut merged = None;
    let mut split = None;
    for x in mine {
        if r.ty != F_UNLCK && x.ty == r.ty && (x.overlaps(&r) || adjacent(&x, &r)) {
            r.start = r.start.min(x.start);
            r.end = r.end.max(x.end);
            merged.get_or_insert(x.seq);
        } else if !x.overlaps(&r) {
            out.push(x);
        } else if x.start < r.start && x.end > r.end {
            split = Some(x);
        } else if x.start < r.start {
            out.push(Lock {
                end: r.start - 1,
                ..x
            });
        } else if x.end > r.end {
            out.push(Lock {
                start: r.end + 1,
                ..x
            });
        }
    }
    let seq = || SEQ.fetch_add(1, Ordering::Relaxed);
    if r.ty != F_UNLCK {
        r.seq = merged.unwrap_or_else(seq);
        out.push(r.clone());
    }
    if let Some(x) = split {
        out.push(Lock {
            end: r.start - 1,
            seq: seq(),
            ..x.clone()
        });
        out.push(Lock {
            start: r.end + 1,
            ..x
        });
    }
    out.sort_by_key(|x| x.start);
    let at = pos.unwrap_or(i.posix.len()).min(i.posix.len());
    i.posix.splice(at..at, out);
}

fn first_conflict<'a>(list: &'a [Lock], r: &Lock) -> Option<&'a Lock> {
    list.iter().find(|x| x.overlaps(r) && x.conflicts(r))
}

/// fcntl F_GETLK, F_SETLK, F_SETLKW and the F_OFD_ variants.
pub fn fcntl(f: &File, owner: usize, cmd: i32, arg: u64) -> KResult<u64> {
    use crate::uaccess;
    let mut fl = [0u8; 32];
    uaccess::read_bytes(arg, &mut fl)?;
    let ty = i16::from_le_bytes([fl[0], fl[1]]);
    let whence = i16::from_le_bytes([fl[2], fl[3]]);
    let l_start = i64::from_le_bytes(fl[8..16].try_into().unwrap());
    let l_len = i64::from_le_bytes(fl[16..24].try_into().unwrap());
    let l_pid = i32::from_le_bytes(fl[24..28].try_into().unwrap());
    let get = matches!(cmd, 5 | 36);
    if get && ty != F_RDLCK && ty != F_WRLCK {
        return Err(EINVAL);
    }
    // flock64_to_posix_lock.
    let base = match whence {
        0 => 0,
        1 => *f.pos.lock() as i64,
        2 => f.node.stat().size as i64,
        _ => return Err(EINVAL),
    };
    let max = OFFSET_MAX as i64;
    if l_start > max - base {
        return Err(EOVERFLOW);
    }
    let mut start = base + l_start;
    if start < 0 {
        return Err(EINVAL);
    }
    let end;
    if l_len > 0 {
        if l_len - 1 > max - start {
            return Err(EOVERFLOW);
        }
        end = start + (l_len - 1);
    } else if l_len < 0 {
        if start + l_len < 0 {
            return Err(EINVAL);
        }
        end = start - 1;
        start += l_len;
    } else {
        end = max;
    }
    if !matches!(ty, F_RDLCK | F_WRLCK | F_UNLCK) {
        return Err(EINVAL);
    }
    let ofd = matches!(cmd, 36..=38);
    if ofd && l_pid != 0 {
        return Err(EINVAL);
    }
    let (class, owner) = if ofd {
        (Class::Ofd, file_key(f))
    } else {
        (Class::Posix, owner)
    };
    let node = node_key(f);
    let req = new_lock(class, owner, f, ty, start as u64, end as u64);
    if get {
        let l = LOCKS.lock();
        let c = l
            .get(&node)
            .and_then(|i| first_conflict(&i.posix, &req).cloned());
        drop(l);
        match c {
            Some(c) => {
                let pid = if c.class == Class::Ofd {
                    -1
                } else {
                    crate::pidns::vnr(c.pid) as i32
                };
                let len = if c.end == OFFSET_MAX {
                    0
                } else {
                    (c.end - c.start + 1) as i64
                };
                fl[0..2].copy_from_slice(&c.ty.to_le_bytes());
                fl[2..4].copy_from_slice(&0i16.to_le_bytes());
                fl[8..16].copy_from_slice(&(c.start as i64).to_le_bytes());
                fl[16..24].copy_from_slice(&len.to_le_bytes());
                fl[24..28].copy_from_slice(&pid.to_le_bytes());
            }
            None => fl[0..2].copy_from_slice(&F_UNLCK.to_le_bytes()),
        }
        uaccess::write_bytes(arg, &fl)?;
        return Ok(0);
    }
    // check_fmode_for_setlk.
    if (ty == F_RDLCK && !f.readable()) || (ty == F_WRLCK && !f.writable()) {
        return Err(EBADF);
    }
    let wait = matches!(cmd, 7 | 38);
    wait_for(
        node,
        &req,
        |l| {
            if req.ty != F_UNLCK {
                if let Some(c) = l.get(&node).and_then(|i| first_conflict(&i.posix, &req)) {
                    return Err(c.clone());
                }
            }
            posix_apply(entry(l, node, f), req.clone());
            tidy(l, node);
            changed();
            Ok(0)
        },
        wait,
    )
}

/// flock(2).
pub fn flock(f: &File, op: i32) -> KResult<u64> {
    const LOCK_SH: i32 = 1;
    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    const LOCK_UN: i32 = 8;
    const LOCK_MAND: i32 = 32;
    let ty = match op & !LOCK_NB {
        LOCK_SH => F_RDLCK,
        LOCK_EX => F_WRLCK,
        LOCK_UN => F_UNLCK,
        o if o & LOCK_MAND != 0 => return Ok(0),
        _ => return Err(EINVAL),
    };
    if ty != F_UNLCK && !f.readable() && !f.writable() {
        return Err(EBADF);
    }
    let node = node_key(f);
    let owner = file_key(f);
    let req = new_lock(Class::Flock, owner, f, ty, 0, OFFSET_MAX);
    // An existing lock of this file is dropped first (not atomic: a
    // failed conversion loses it), unless already of this type.
    {
        let mut l = LOCKS.lock();
        if let Some(i) = l.get_mut(&node) {
            if let Some(p) = i.flock.iter().position(|x| x.owner == owner) {
                if i.flock[p].ty == ty {
                    return Ok(0);
                }
                i.flock.remove(p);
                tidy(&mut l, node);
                changed();
            }
        }
    }
    if ty == F_UNLCK {
        return Ok(0);
    }
    wait_for(
        node,
        &req,
        |l| {
            if let Some(c) = l.get(&node).and_then(|i| first_conflict(&i.flock, &req)) {
                return Err(c.clone());
            }
            let mut r = req.clone();
            r.seq = SEQ.fetch_add(1, Ordering::Relaxed);
            entry(l, node, f).flock.push(r);
            Ok(0)
        },
        op & LOCK_NB == 0,
    )
}

/// fd table `owner` closed a descriptor of `f`'s file: its POSIX locks on
/// the file go (Linux locks_remove_posix).
pub fn posix_close(owner: usize, f: &File) {
    // filp_close also drops the table's dnotify watch on the file.
    crate::inotify::dnotify_flush(owner, f);
    let node = node_key(f);
    let mut l = LOCKS.lock();
    let Some(i) = l.get_mut(&node) else {
        return;
    };
    let n = i.posix.len();
    i.posix
        .retain(|x| !(x.class == Class::Posix && x.owner == owner));
    if i.posix.len() != n {
        tidy(&mut l, node);
        drop(l);
        changed();
    }
}

/// The last reference to open file `f` went: its OFD and flock locks go.
pub fn file_closed(f: &File) {
    let node = node_key(f);
    let owner = file_key(f);
    if counted(f) {
        let mut o = OPENS.lock();
        if let Some(e) = o.get_mut(&node) {
            if f.writable() {
                e.1 -= 1;
            } else {
                e.0 -= 1;
            }
            if *e == (0, 0) {
                o.remove(&node);
            }
        }
    }
    let mut l = LOCKS.lock();
    let Some(i) = l.get_mut(&node) else {
        return;
    };
    let n = i.posix.len() + i.flock.len() + i.leases.len();
    i.posix.retain(|x| x.owner != owner);
    i.flock.retain(|x| x.owner != owner);
    i.leases.retain(|x| x.file != owner);
    if i.posix.len() + i.flock.len() + i.leases.len() != n {
        tidy(&mut l, node);
        drop(l);
        changed();
    }
}

fn now() -> u64 {
    crate::arch::time::monotonic_ns()
}

/// Leases removed (their files lose the owner the lease set).
type Gone = Vec<Weak<File>>;

/// lease_modify: change `x` to `arg`, clearing the pending states it
/// satisfies; false when F_UNLCK removed it (the caller drops it).
fn lease_modify(x: &mut Lease, arg: i16) -> bool {
    x.ty = arg;
    match arg {
        F_UNLCK => x.pending = 0,
        F_RDLCK => x.pending &= !DOWNGRADE_PENDING,
        _ => {}
    }
    arg != F_UNLCK
}

/// time_out_leases: apply downgrades and removals whose time has come.
fn time_out(i: &mut Inode, gone: &mut Gone) {
    let t = now();
    let past = |d: u64| d != 0 && t >= d;
    i.leases.retain_mut(|x| {
        if past(x.downgrade_time) {
            lease_modify(x, F_RDLCK);
        }
        if past(x.break_time) && !lease_modify(x, F_UNLCK) {
            gone.push(x.fref.clone());
            return false;
        }
        true
    });
}

/// After leases went away: their files' owners are cleared (f_delown).
fn finish(gone: Gone) {
    let any = !gone.is_empty();
    for f in gone.iter().filter_map(Weak::upgrade) {
        crate::fasync::delown(&f);
    }
    if any {
        changed();
    }
}

/// check_conflicting_open: other opens that rule out lease `arg` on `f`.
fn conflicting_open(f: &File, arg: i16) -> bool {
    let (r, w) = OPENS.lock().get(&node_key(f)).copied().unwrap_or((0, 0));
    match arg {
        F_RDLCK => w > 0,
        F_WRLCK => {
            let me = if f.writable() { (0, 1) } else { (1, 0) };
            (r, w) != me
        }
        _ => false,
    }
}

/// F_SETLEASE through descriptor `fd`.
pub fn setlease(f: &Arc<File>, fd: i32, arg: u64) -> KResult<u64> {
    let arg = arg as i32;
    // fcntl_setlease: never on a directory.
    if f.node.kind() == crate::fs::Kind::Dir {
        return Err(EINVAL);
    }
    // vfs_setlease: only the owner (or CAP_LEASE), whatever the request.
    let fsuid = crate::task::cred::current_cred().0.fsuid;
    if fsuid != f.node.stat().uid && !crate::task::cred::capable(crate::task::cred::CAP_LEASE) {
        return Err(EACCES);
    }
    // generic_setlease: regular files only.
    if f.node.kind() != crate::fs::Kind::File {
        return Err(EINVAL);
    }
    let arg = match arg {
        0..=2 => arg as i16,
        _ => return Err(EINVAL),
    };
    let node = node_key(f);
    let me = file_key(f);
    let mut gone = Gone::new();
    let r = (|| {
        let mut l = LOCKS.lock();
        let i = entry(&mut l, node, f);
        // generic_delete_lease removes even an expired lease.
        if arg != F_UNLCK {
            time_out(i, &mut gone);
        }
        if arg == F_UNLCK {
            // generic_delete_lease.
            let k = i.leases.iter().position(|x| x.file == me).ok_or(EAGAIN)?;
            lease_modify(&mut i.leases[k], F_UNLCK);
            gone.push(i.leases.remove(k).fref);
            tidy(&mut l, node);
            return Ok(());
        }
        // generic_add_lease.
        let r = (|| {
            if conflicting_open(f, arg) {
                return Err(EAGAIN);
            }
            let mut mine = None;
            for (k, x) in i.leases.iter().enumerate() {
                if x.file == me {
                    mine = Some(k);
                } else if arg == F_WRLCK || x.pending & UNLOCK_PENDING != 0 {
                    // No exclusive lease beside others, and none at all
                    // while a writer is breaking them.
                    return Err(EAGAIN);
                }
            }
            match mine {
                Some(k) => {
                    lease_modify(&mut i.leases[k], arg);
                    i.leases[k].fd = fd;
                }
                None => {
                    if LEASES_ENABLE.load(Ordering::Relaxed) == 0 {
                        return Err(EINVAL);
                    }
                    i.leases.push(Lease {
                        file: me,
                        fref: Arc::downgrade(f),
                        fd,
                        ty: arg,
                        pending: 0,
                        break_time: 0,
                        downgrade_time: 0,
                        pid: tgid(),
                        seq: SEQ.fetch_add(1, Ordering::Relaxed),
                    });
                }
            }
            Ok(())
        })();
        tidy(&mut l, node);
        r
    })();
    finish(gone);
    r?;
    if arg != F_UNLCK {
        // lease_setup: the setter owns the file unless someone does.
        crate::fasync::own_default(f);
    }
    Ok(0)
}

/// F_GETLEASE: the lease of `f` (what it is becoming, while broken).
pub fn getlease(f: &File) -> u64 {
    let node = node_key(f);
    let me = file_key(f);
    let mut gone = Gone::new();
    let t = {
        let mut l = LOCKS.lock();
        let t = l.get_mut(&node).and_then(|i| {
            time_out(i, &mut gone);
            i.leases.iter().find(|x| x.file == me).map(Lease::target)
        });
        tidy(&mut l, node);
        t
    };
    finish(gone);
    t.unwrap_or(F_UNLCK) as u64
}

/// leases_conflict: a breaker (writer or reader) against a lease.
fn lease_conflicts(x: &Lease, want_write: bool) -> bool {
    want_write || x.ty == F_WRLCK
}

/// break_lease: an open with `flags` (or a truncate, O_WRONLY) of `node`
/// breaks the leases it conflicts with, signalling their holders, then
/// waits until they are gone or downgraded (EWOULDBLOCK if O_NONBLOCK).
pub fn break_lease(node: &Arc<dyn crate::fs::Node>, flags: u32) -> KResult<()> {
    let key = Arc::as_ptr(node) as *const u8 as usize;
    let want_write = flags & crate::fd::O_ACCMODE != crate::fd::O_RDONLY;
    let mut gone = Gone::new();
    let mut signals = Vec::new();
    let any = {
        let mut l = LOCKS.lock();
        let Some(i) = l.get_mut(&key) else {
            return Ok(());
        };
        if i.leases.is_empty() {
            return Ok(());
        }
        time_out(i, &mut gone);
        let secs = LEASE_BREAK_TIME.load(Ordering::Relaxed);
        // lease-break-time <= 0: wait for the holder indefinitely.
        let secs = secs as i64;
        let deadline = if secs > 0 {
            now() + (secs as u64).saturating_mul(1_000_000_000)
        } else {
            0
        };
        for x in i.leases.iter_mut() {
            if !lease_conflicts(x, want_write) {
                continue;
            }
            if want_write {
                if x.pending & UNLOCK_PENDING != 0 {
                    continue;
                }
                x.pending |= UNLOCK_PENDING;
                x.break_time = deadline;
            } else {
                if x.pending != 0 {
                    continue;
                }
                x.pending |= DOWNGRADE_PENDING;
                x.downgrade_time = deadline;
            }
            signals.push((x.fref.clone(), x.fd));
        }
        let any = i.leases.iter().any(|x| lease_conflicts(x, want_write));
        tidy(&mut l, key);
        any
    };
    finish(gone);
    // lease_break_callback: kill_fasync(SIGIO, POLL_MSG).
    for (f, fd) in signals {
        if let Some(f) = f.upgrade() {
            crate::fasync::send_sigio(&f, fd, crate::fasync::POLL_MSG);
        }
    }
    if !any {
        return Ok(());
    }
    if flags & crate::fd::O_NONBLOCK != 0 {
        return Err(EAGAIN);
    }
    loop {
        // Wait for a change, or until the first lease's break time (a
        // tick at a time when it has none, as Linux).
        let mut gone = Gone::new();
        let wake_at = {
            let mut l = LOCKS.lock();
            let Some(i) = l.get_mut(&key) else {
                return Ok(());
            };
            time_out(i, &mut gone);
            let conflict = i.leases.iter().any(|x| lease_conflicts(x, want_write));
            let first = i.leases.first().map_or(0, |x| x.break_time);
            tidy(&mut l, key);
            conflict.then_some(first.max(now() + 10_000_000))
        };
        finish(gone);
        let Some(wake_at) = wake_at else {
            return Ok(());
        };
        let r = wait_event(&[&WAIT], Some(wake_at), true, || {
            let l = LOCKS.lock();
            let conflict = l
                .get(&key)
                .is_some_and(|i| i.leases.iter().any(|x| lease_conflicts(x, want_write)));
            (!conflict).then_some(())
        });
        match r {
            Ok(()) => return Ok(()),
            Err(crate::task::wait::WaitError::Interrupted) => return Err(ERESTARTSYS),
            Err(_) => {}
        }
    }
}

/// Linux's MAJOR/MINOR of a userspace dev_t.
fn dev_str(dev: u64) -> String {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    format!("{:02x}:{:02x}", major, minor)
}

/// lock_get_status: "POSIX  ADVISORY  WRITE pid dev:ino start end".
fn status(x: &Lock, dev: u64, ino: u64, pid: i32) -> String {
    let class = match x.class {
        Class::Posix => "POSIX  ADVISORY  ",
        Class::Ofd => "OFDLCK ADVISORY  ",
        Class::Flock => "FLOCK  ADVISORY  ",
    };
    let ty = match x.ty {
        F_WRLCK => "WRITE",
        F_RDLCK => "READ",
        _ => "UNLCK",
    };
    let range = match x.class {
        Class::Flock => String::from("0 EOF"),
        _ if x.end == OFFSET_MAX => format!("{} EOF", x.start),
        _ => format!("{} {}", x.start, x.end),
    };
    format!(
        "{}{} {} {}:{} {}\n",
        class,
        ty,
        pid,
        dev_str(dev),
        ino,
        range
    )
}

/// lock_get_status for a lease: "LEASE  ACTIVE    READ pid dev:ino 0 EOF".
fn lease_status(x: &Lease, dev: u64, ino: u64) -> String {
    let st = if x.pending != 0 {
        "BREAKING  "
    } else {
        "ACTIVE    "
    };
    let ty = match x.target() {
        F_WRLCK => "WRITE",
        F_RDLCK => "READ",
        _ => "UNLCK",
    };
    format!(
        "LEASE  {}{} {} {}:{} 0 EOF\n",
        st,
        ty,
        crate::pidns::vnr(x.pid),
        dev_str(dev),
        ino
    )
}

/// The pid shown for a lock in the reader's PID namespace (OFD: -1; 0:
/// not visible there).
fn shown_pid(x: &Lock) -> i32 {
    if x.class == Class::Ofd {
        -1
    } else {
        crate::pidns::vnr(x.pid) as i32
    }
}

/// /proc/locks: every lock, newest first, each followed by the requests
/// waiting on it ("-> ").
pub fn proc_locks() -> String {
    let l = LOCKS.lock();
    let bl = BLOCKED.lock();
    // (creation order, the lock or lease, dev, ino); newest first.
    let mut all: Vec<(u64, Result<&Lock, &Lease>, u64, u64)> = Vec::new();
    for i in l.values() {
        for x in i.flock.iter().chain(i.posix.iter()) {
            all.push((x.seq, Ok(x), i.dev, i.ino));
        }
        for x in &i.leases {
            all.push((x.seq, Err(x), i.dev, i.ino));
        }
    }
    all.sort_by_key(|r| core::cmp::Reverse(r.0));
    let mut s = String::new();
    let mut id = 0;
    for (_, x, dev, ino) in all {
        match x {
            Ok(x) => {
                let pid = shown_pid(x);
                if pid == 0 {
                    continue;
                }
                id += 1;
                s += &format!("{}: {}", id, status(x, dev, ino, pid));
                for b in bl.values().filter(|b| b.blocker.seq == x.seq) {
                    s += &format!("{}: -> {}", id, status(&b.req, dev, ino, shown_pid(&b.req)));
                }
            }
            Err(x) => {
                if crate::pidns::vnr(x.pid) == 0 {
                    continue;
                }
                id += 1;
                s += &format!("{}: {}", id, lease_status(x, dev, ino));
            }
        }
    }
    s
}

/// fdinfo "lock:" lines of open file `f` in fd table `table`: its flock,
/// then POSIX and OFD locks set through it.
pub fn fdinfo(f: &File, table: usize) -> String {
    let l = LOCKS.lock();
    let Some(i) = l.get(&node_key(f)) else {
        return String::new();
    };
    let me = file_key(f);
    let mut s = String::new();
    let mut id = 0;
    for x in i.flock.iter().chain(i.posix.iter()) {
        if x.file != me || (x.owner != table && x.owner != me) {
            continue;
        }
        id += 1;
        s += &format!("lock:\t{}: {}", id, status(x, i.dev, i.ino, shown_pid(x)));
    }
    for x in i.leases.iter().filter(|x| x.file == me) {
        id += 1;
        s += &format!("lock:\t{}: {}", id, lease_status(x, i.dev, i.ino));
    }
    s
}
