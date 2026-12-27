//! Signal-driven I/O (Linux fs/fcntl.c fasync): an open file's owner and
//! signal (F_SETOWN, F_SETSIG), and the O_ASYNC registrations that events
//! signal (`kill`, Linux kill_fasync). Objects name their notification
//! lists by key (`Node::fasync_keys`); event sites call `kill` with that key.
use crate::errno::*;
use crate::fd::File;
use crate::sync::SpinLock;
use crate::task::signal::{self, Sender};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

pub const POLL_IN: i32 = 1;
pub const POLL_OUT: i32 = 2;
pub const POLL_MSG: i32 = 3;
pub const POLL_HUP: i32 = 6;

/// si_band for each POLL_* reason (Linux band_table).
fn band(reason: i32) -> i64 {
    match reason {
        POLL_IN => 0x41,   // POLLIN | POLLRDNORM
        POLL_OUT => 0x304, // POLLOUT | POLLWRNORM | POLLWRBAND
        3 => 0x441,        // POLL_MSG
        4 => 0x8,          // POLL_ERR
        5 => 0x82,         // POLL_PRI
        _ => 0x18,         // POLL_HUP: POLLHUP | POLLERR
    }
}

/// F_OWNER_* types (Linux PIDTYPE_PID, PIDTYPE_TGID, PIDTYPE_PGID).
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum OwnerType {
    #[default]
    Tid,
    Pid,
    Pgrp,
}

/// A file's fown_struct: owner (global id, 0 = none), the setter's uid and
/// euid (sigio_perm), and the signal (0 = plain SIGIO).
#[derive(Clone, Copy, Default)]
pub struct Fown {
    pub ty: OwnerType,
    pub id: u32,
    pub uid: u32,
    pub euid: u32,
    pub sig: u32,
}

/// Whether the owner still exists (pid_task): else it reads back as 0.
fn alive(o: &Fown) -> bool {
    match o.ty {
        OwnerType::Tid => crate::task::find_task(o.id).is_some(),
        OwnerType::Pid => crate::task::find_process(o.id).is_some(),
        OwnerType::Pgrp => crate::task::all_processes()
            .iter()
            .any(|p| p.pgid() == o.id),
    }
}

/// The owner as F_GETOWN reports it: its number here, negative for a group.
pub fn getown(f: &File) -> i64 {
    let o = *f.fown.lock();
    if o.id == 0 || !alive(&o) {
        return 0;
    }
    let nr = crate::pidns::vnr(o.id) as i64;
    if o.ty == OwnerType::Pgrp { -nr } else { nr }
}

/// F_GETOWN_EX: (F_OWNER_* type, number or 0 if gone).
pub fn getown_ex(f: &File) -> (i32, i32) {
    let o = *f.fown.lock();
    let ty = match o.ty {
        OwnerType::Tid => 0,
        OwnerType::Pid => 1,
        OwnerType::Pgrp => 2,
    };
    let nr = if o.id != 0 && alive(&o) {
        crate::pidns::vnr(o.id) as i32
    } else {
        0
    };
    (ty, nr)
}

/// F_SETOWN / F_SETOWN_EX: `nr` in the caller's PID namespace (0 clears);
/// ESRCH if there is no such task, process or group.
pub fn setown(f: &File, ty: OwnerType, nr: i32) -> KResult<()> {
    let id = if nr == 0 {
        0
    } else {
        let ns = crate::pidns::current();
        let id = ns.global(nr as u32).ok_or(ESRCH)?;
        // find_vpid: any task, group or session with that number; a
        // zombie's pid stays until it is reaped.
        let found = crate::task::find_task(id).is_some()
            || crate::task::all_processes()
                .iter()
                .any(|p| p.pid == id || p.pgid() == id || p.sid() == id);
        if !found {
            return Err(ESRCH);
        }
        id
    };
    let c = *crate::task::current().process.cred.lock();
    let mut o = f.fown.lock();
    o.ty = ty;
    o.id = id;
    o.uid = c.uid;
    o.euid = c.euid;
    let now = *o;
    drop(o);
    if let Some(s) = f.node.as_socket() {
        s.owned(now);
    }
    Ok(())
}

/// f_modown without force (leases, dnotify): the caller's process becomes
/// the owner unless one is set.
pub fn own_default(f: &File) {
    let c = *crate::task::current().process.cred.lock();
    let mut o = f.fown.lock();
    if o.id == 0 {
        o.ty = OwnerType::Pid;
        o.id = crate::task::current().pid();
        o.uid = c.uid;
        o.euid = c.euid;
    }
}

/// f_delown, and F_SETSIG back to SIGIO (a lease going away).
pub fn delown(f: &File) {
    let mut o = f.fown.lock();
    o.id = 0;
    o.sig = 0;
}

/// An O_ASYNC registration: the file, on the list `key`, with the
/// descriptor it was enabled through (si_fd).
struct Entry {
    key: usize,
    file: Weak<File>,
    fd: i32,
    /// `Node::async_level` when last looked at.
    last: usize,
}

static REG: SpinLock<Vec<Entry>> = SpinLock::new(Vec::new());

/// Turn O_ASYNC on or off for `f` (via descriptor `fd`). False if the file
/// has no notification list (the flag then does not stick, as Linux).
pub fn set_async(f: &Arc<File>, fd: i32, on: bool) -> bool {
    let keys = f.node.fasync_keys();
    if keys.is_empty() {
        return false;
    }
    let last = match f.node.async_level() {
        Level::At(l) => l,
        _ => 0,
    };
    let mut r = REG.lock();
    r.retain(|e| e.file.strong_count() > 0 && !core::ptr::eq(e.file.as_ptr(), Arc::as_ptr(f)));
    if on {
        for key in keys {
            r.push(Entry {
                key,
                file: Arc::downgrade(f),
                fd,
                last,
            });
        }
    }
    true
}

/// Signal the owners of the O_ASYNC files on list `key` (kill_fasync).
pub fn kill(key: usize, reason: i32) {
    let targets: Vec<(Arc<File>, i32)> = {
        let r = REG.lock();
        if r.is_empty() {
            return;
        }
        r.iter()
            .filter(|e| e.key == key)
            .filter_map(|e| e.file.upgrade().map(|f| (f, e.fd)))
            .collect()
    };
    for (f, fd) in targets {
        send_sigio(&f, fd, reason);
    }
}

/// Added to a level once EOF is seen: Linux signals that twice (tcp_fin,
/// then tcp_data_ready).
pub const EOF_MARK: usize = 1 << 40;

/// `Node::async_level`.
pub enum Level {
    /// Signalled by event hooks instead.
    Unmeasured,
    /// Locked by the caller; look again later.
    Busy,
    At(usize),
}

/// Look again at the files whose input is only measurable (no event
/// hooks): POLL_IN for each whose level grew. Called when the network
/// stack changed; never re-entered (querying a socket may poll the stack).
pub fn recheck() {
    use core::sync::atomic::Ordering;
    if REG.lock().is_empty() {
        return;
    }
    if RUNNING.swap(true, Ordering::Acquire) {
        PENDING.store(true, Ordering::Release);
        return;
    }
    let files: Vec<Arc<File>> = REG.lock().iter().filter_map(|e| e.file.upgrade()).collect();
    let mut busy = false;
    let levels: Vec<(usize, usize)> = files
        .iter()
        .filter_map(|f| match f.node.async_level() {
            Level::At(l) => Some((Arc::as_ptr(f) as usize, l)),
            Level::Busy => {
                busy = true; // tried again at the next tick
                None
            }
            Level::Unmeasured => None,
        })
        .collect();
    let mut fire = Vec::new();
    {
        let mut r = REG.lock();
        for e in r.iter_mut() {
            let p = e.file.as_ptr() as usize;
            if let Some(&(_, l)) = levels.iter().find(|(q, _)| *q == p) {
                let n = (l > e.last) as usize + (l >= EOF_MARK && e.last < EOF_MARK) as usize;
                if n > 0
                    && let Some(f) = e.file.upgrade()
                {
                    fire.push((f, e.fd, n));
                }
                e.last = l;
            }
        }
    }
    drop(files);
    for (f, fd, n) in fire {
        for _ in 0..n {
            send_sigio(&f, fd, POLL_IN);
        }
    }
    RUNNING.store(false, Ordering::Release);
    if busy {
        PENDING.store(true, Ordering::Release);
    }
}

static RUNNING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static PENDING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Timer tick: finish a recheck that found something busy.
pub fn tick() {
    if PENDING.swap(false, core::sync::atomic::Ordering::AcqRel) {
        recheck();
    }
}

/// sigio_perm: the setter was root, or one of its uid/euid matches the
/// target's uid or saved uid.
fn permitted(o: &Fown, p: &crate::task::Process) -> bool {
    let c = *p.cred.lock();
    o.euid == 0 || o.euid == c.suid || o.euid == c.uid || o.uid == c.suid || o.uid == c.uid
}

/// send_sigio: plain SIGIO (SI_KERNEL), or the F_SETSIG signal with
/// si_code `reason`, its band and the descriptor.
pub fn send_sigio(f: &File, fd: i32, reason: i32) {
    let o = *f.fown.lock();
    if o.id == 0 {
        return;
    }
    let (sig, info) = if o.sig == 0 {
        (
            signal::SIGIO,
            Sender {
                code: 0x80, // SI_KERNEL
                ..Default::default()
            },
        )
    } else {
        let b = band(reason);
        (
            o.sig,
            Sender {
                code: reason,
                pid: b as u32,
                uid: (b >> 32) as u32,
                value: fd as u32 as u64,
                poll: true,
                times: (0, 0),
            },
        )
    };
    deliver(&o, sig, info);
}

/// send_sigurg
pub fn send_sigurg(o: &Fown) {
    let info = Sender {
        code: 0x80, // SI_KERNEL
        ..Default::default()
    };
    deliver(o, signal::SIGURG, info);
}

fn deliver(o: &Fown, sig: u32, info: Sender) {
    match o.ty {
        OwnerType::Tid => {
            if let Some(t) = crate::task::find_task(o.id)
                && permitted(o, &t.process)
            {
                let _ = signal::send_thread_info(&t, sig, Some(info));
            }
        }
        OwnerType::Pid => {
            if let Some(p) = crate::task::find_process(o.id)
                && permitted(o, &p)
            {
                let _ = signal::send_process_info(&p, sig, Some(info));
            }
        }
        OwnerType::Pgrp => {
            for p in crate::task::all_processes() {
                if p.pgid() == o.id && p.zombie.lock().is_none() && permitted(o, &p) {
                    let _ = signal::send_process_info(&p, sig, Some(info));
                }
            }
        }
    }
}
