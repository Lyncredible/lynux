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

/// Install `new` for `p`. A change of effective or fs ids makes the process
/// non-dumpable (Linux commit_creds with suid_dumpable = 0).
fn commit(p: &Process, new: Cred) {
    let mut c = p.cred.lock();
    if (c.euid, c.egid, c.fsuid, c.fsgid) != (new.euid, new.egid, new.fsuid, new.fsgid) {
        p.dumpable
            .store(false, core::sync::atomic::Ordering::Relaxed);
    }
    *c = new;
}

const KEEP: u32 = u32::MAX;

/// setresuid/setresgid core: each id KEEP or, unprivileged, one of the
/// current real/effective/saved ids.
fn set_res(p: &Process, r: u32, e: u32, s: u32, gid: bool) -> KResult<()> {
    let mut c = *p.cred.lock();
    let priv_ = c.privileged();
    let (cr, ce, cs) = if gid {
        (c.gid, c.egid, c.sgid)
    } else {
        (c.uid, c.euid, c.suid)
    };
    let ok = |v: u32| v == KEEP || priv_ || v == cr || v == ce || v == cs;
    if !(ok(r) && ok(e) && ok(s)) {
        return Err(EPERM);
    }
    let pick = |v: u32, old: u32| if v == KEEP { old } else { v };
    let (nr, ne, ns) = (pick(r, cr), pick(e, ce), pick(s, cs));
    if gid {
        (c.gid, c.egid, c.sgid, c.fsgid) = (nr, ne, ns, ne);
    } else {
        (c.uid, c.euid, c.suid, c.fsuid) = (nr, ne, ns, ne);
    }
    commit(p, c);
    Ok(())
}

pub fn setresid(p: &Process, r: u32, e: u32, s: u32, gid: bool) -> KResult<()> {
    set_res(p, r, e, s, gid)
}

/// setuid/setgid: privileged sets all three; otherwise only the effective
/// id, to the real or saved one.
pub fn setid(p: &Process, v: u32, gid: bool) -> KResult<()> {
    let c = *p.cred.lock();
    if c.privileged() {
        return set_res(p, v, v, v, gid);
    }
    let (cr, cs) = if gid {
        (c.gid, c.sgid)
    } else {
        (c.uid, c.suid)
    };
    if v != cr && v != cs {
        return Err(EPERM);
    }
    set_res(p, KEEP, v, KEEP, gid)
}

/// setreuid/setregid: the saved id follows the new effective one when the
/// real id is set, or the effective id is set to something other than the
/// old real id.
pub fn setreid(p: &Process, r: u32, e: u32, gid: bool) -> KResult<()> {
    let c = *p.cred.lock();
    let (cr, ce, cs) = if gid {
        (c.gid, c.egid, c.sgid)
    } else {
        (c.uid, c.euid, c.suid)
    };
    if !c.privileged()
        && (r != KEEP && r != cr && r != ce || e != KEEP && e != cr && e != ce && e != cs)
    {
        return Err(EPERM);
    }
    let ne = if e == KEEP { ce } else { e };
    let s = if r != KEEP || (e != KEEP && e != cr) {
        ne
    } else {
        KEEP
    };
    let _ = cs;
    // Privilege was checked against the rules above.
    let mut n = c;
    let pick = |v: u32, old: u32| if v == KEEP { old } else { v };
    if gid {
        (n.gid, n.egid, n.sgid, n.fsgid) = (pick(r, c.gid), ne, pick(s, c.sgid), ne);
    } else {
        (n.uid, n.euid, n.suid, n.fsuid) = (pick(r, c.uid), ne, pick(s, c.suid), ne);
    }
    commit(p, n);
    Ok(())
}

/// setfsuid/setfsgid: returns the old value; changes only if allowed.
pub fn setfsid(p: &Process, v: u32, gid: bool) -> u32 {
    let mut c = *p.cred.lock();
    let (old, ids) = if gid {
        (c.fsgid, [c.gid, c.egid, c.sgid, c.fsgid])
    } else {
        (c.fsuid, [c.uid, c.euid, c.suid, c.fsuid])
    };
    if v != KEEP && (c.privileged() || ids.contains(&v)) {
        if gid {
            c.fsgid = v;
        } else {
            c.fsuid = v;
        }
        commit(p, c);
    }
    old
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
