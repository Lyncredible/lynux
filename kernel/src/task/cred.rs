//! Process credentials: real/effective/saved/filesystem uid and gid, with
//! the Linux set*id rules (euid 0 is privileged) and ptrace-style access
//! checks. File permission checks don't consult them yet.
use super::Process;
use crate::errno::*;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Cred {
    pub uid: u32,
    pub euid: u32,
    pub suid: u32,
    pub fsuid: u32,
    pub gid: u32,
    pub egid: u32,
    pub sgid: u32,
    pub fsgid: u32,
}

impl Cred {
    pub fn privileged(&self) -> bool {
        self.euid == 0
    }
}

/// Read, validate and replace `p`'s credentials under one lock hold. `f`
/// edits a copy (or refuses); a change of effective or fs ids also makes
/// the process non-dumpable (Linux commit_creds with suid_dumpable = 0).
fn update<R>(p: &Process, f: impl FnOnce(&mut Cred) -> KResult<R>) -> KResult<R> {
    let mut c = p.cred.lock();
    let mut new = *c;
    let r = f(&mut new)?;
    if (c.euid, c.egid, c.fsuid, c.fsgid) != (new.euid, new.egid, new.fsuid, new.fsgid) {
        p.dumpable
            .store(false, core::sync::atomic::Ordering::Relaxed);
    }
    *c = new;
    Ok(r)
}

const KEEP: u32 = u32::MAX;

/// (real, effective, saved, fs) ids of one kind.
fn ids(c: &mut Cred, gid: bool) -> [&mut u32; 4] {
    if gid {
        [&mut c.gid, &mut c.egid, &mut c.sgid, &mut c.fsgid]
    } else {
        [&mut c.uid, &mut c.euid, &mut c.suid, &mut c.fsuid]
    }
}

/// setresuid/setresgid: each id KEEP or, unprivileged, one of the current
/// real/effective/saved ids. The fs id follows the effective one.
fn res(c: &mut Cred, r: u32, e: u32, s: u32, gid: bool) -> KResult<()> {
    let priv_ = c.privileged();
    let [cr, ce, cs, cf] = ids(c, gid);
    let cur = [*cr, *ce, *cs];
    let ok = |v: u32| v == KEEP || priv_ || cur.contains(&v);
    if !(ok(r) && ok(e) && ok(s)) {
        return Err(EPERM);
    }
    for (slot, v) in [(&mut *cr, r), (&mut *ce, e), (&mut *cs, s)] {
        if v != KEEP {
            *slot = v;
        }
    }
    *cf = *ce;
    Ok(())
}

pub fn setresid(p: &Process, r: u32, e: u32, s: u32, gid: bool) -> KResult<()> {
    update(p, |c| res(c, r, e, s, gid))
}

/// setuid/setgid: privileged sets real, effective and saved; otherwise only
/// the effective id, to the real or saved one.
pub fn setid(p: &Process, v: u32, gid: bool) -> KResult<()> {
    update(p, |c| {
        if c.privileged() {
            return res(c, v, v, v, gid);
        }
        let [cr, _, cs, _] = ids(c, gid);
        if v != *cr && v != *cs {
            return Err(EPERM);
        }
        res(c, KEEP, v, KEEP, gid)
    })
}

/// setreuid/setregid: unprivileged, real may become the real or effective
/// id and effective any of the three. The saved id follows the new
/// effective one when the real id is set, or the effective id is set to
/// something other than the old real id.
pub fn setreid(p: &Process, r: u32, e: u32, gid: bool) -> KResult<()> {
    update(p, |c| {
        let priv_ = c.privileged();
        let [cr, ce, cs, cf] = ids(c, gid);
        let (or, oe, os) = (*cr, *ce, *cs);
        if !priv_ && (r != KEEP && r != or && r != oe || e != KEEP && e != or && e != oe && e != os)
        {
            return Err(EPERM);
        }
        if r != KEEP {
            *cr = r;
        }
        if e != KEEP {
            *ce = e;
        }
        if r != KEEP || (e != KEEP && e != or) {
            *cs = *ce;
        }
        *cf = *ce;
        Ok(())
    })
}

/// setfsuid/setfsgid: returns the old value; changes it only if allowed.
pub fn setfsid(p: &Process, v: u32, gid: bool) -> u32 {
    update(p, |c| {
        let priv_ = c.privileged();
        let [cr, ce, cs, cf] = ids(c, gid);
        let old = *cf;
        if v != KEEP && (priv_ || [*cr, *ce, *cs, *cf].contains(&v)) {
            *cf = v;
        }
        Ok(old)
    })
    .unwrap_or(0)
}

/// Whether `caller` may inspect or modify `target` (ptrace attach,
/// process_vm_*, pidfd_getfd): Linux PTRACE_MODE_ATTACH_REALCREDS without
/// an LSM. Same process, or privileged (CAP_SYS_PTRACE), or the caller's
/// real ids match all of the target's ids and the target is dumpable.
pub fn may_access(caller: &Process, target: &Process) -> bool {
    if core::ptr::eq(caller, target) {
        return true;
    }
    let c = *caller.cred.lock();
    if c.privileged() {
        return true;
    }
    let t = *target.cred.lock();
    let ids = [t.uid, t.euid, t.suid].iter().all(|&u| u == c.uid)
        && [t.gid, t.egid, t.sgid].iter().all(|&g| g == c.gid);
    ids && target.dumpable.load(core::sync::atomic::Ordering::Relaxed)
}

/// Whether `caller` may send `sig` to `target` (Linux kill_ok_by_cred):
/// same process, privileged (CAP_KILL), the caller's real or effective uid
/// matching the target's real or saved uid, or SIGCONT within a session.
pub fn may_signal(caller: &Process, target: &Process, sig: u32) -> bool {
    if core::ptr::eq(caller, target) {
        return true;
    }
    let c = *caller.cred.lock();
    if c.privileged() {
        return true;
    }
    let t = *target.cred.lock();
    if [c.uid, c.euid].iter().any(|&u| u == t.uid || u == t.suid) {
        return true;
    }
    sig == super::signal::SIGCONT && caller.sid() == target.sid()
}
