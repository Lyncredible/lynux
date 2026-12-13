//! Process credentials: real/effective/saved/filesystem uid and gid with
//! the Linux set*id rules, and capability sets (effective, permitted,
//! inheritable, bounding) that follow uid transitions and exec as Linux
//! does without file capabilities. Privilege checks test capabilities,
//! scoped by user namespace: ids are kernel ids, and "root" is the kernel
//! uid that the process's user namespace maps 0 to.
use super::Process;
use crate::errno::*;
use crate::userns::UserNs;
use alloc::sync::Arc;

pub const CAP_CHOWN: u32 = 0;
pub const CAP_DAC_OVERRIDE: u32 = 1;
pub const CAP_DAC_READ_SEARCH: u32 = 2;
pub const CAP_FOWNER: u32 = 3;
pub const CAP_FSETID: u32 = 4;
pub const CAP_KILL: u32 = 5;
pub const CAP_SETGID: u32 = 6;
pub const CAP_SETUID: u32 = 7;
pub const CAP_SETPCAP: u32 = 8;
pub const CAP_NET_ADMIN: u32 = 12;
pub const CAP_SYS_RAWIO: u32 = 17;
pub const CAP_SYS_CHROOT: u32 = 18;
pub const CAP_SYS_TIME: u32 = 25;
pub const CAP_SYS_PTRACE: u32 = 19;
pub const CAP_MKNOD: u32 = 27;
pub const CAP_WAKE_ALARM: u32 = 35;
pub const CAP_LAST_CAP: u32 = 40;
pub const CAP_FULL: u64 = (1 << (CAP_LAST_CAP + 1)) - 1;
/// Capabilities tied to fsuid 0 (Linux CAP_FS_SET).
const CAP_FS_MASK: u64 = 1 << CAP_CHOWN
    | 1 << CAP_DAC_OVERRIDE
    | 1 << CAP_DAC_READ_SEARCH
    | 1 << CAP_FOWNER
    | 1 << CAP_FSETID
    | 1 << 9 // LINUX_IMMUTABLE
    | 1 << CAP_MKNOD
    | 1 << 32; // MAC_OVERRIDE

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Cred {
    pub uid: u32,
    pub euid: u32,
    pub suid: u32,
    pub fsuid: u32,
    pub gid: u32,
    pub egid: u32,
    pub sgid: u32,
    pub fsgid: u32,
    pub eff: u64,
    pub prm: u64,
    pub inh: u64,
    pub bset: u64,
    /// PR_SET_KEEPCAPS: keep permitted caps when leaving uid 0.
    pub keepcaps: bool,
    pub no_new_privs: bool,
}

impl Default for Cred {
    /// init: root with every capability.
    fn default() -> Self {
        Cred {
            uid: 0,
            euid: 0,
            suid: 0,
            fsuid: 0,
            gid: 0,
            egid: 0,
            sgid: 0,
            fsgid: 0,
            eff: CAP_FULL,
            prm: CAP_FULL,
            inh: 0,
            bset: CAP_FULL,
            keepcaps: false,
            no_new_privs: false,
        }
    }
}

impl Cred {
    pub fn capable(&self, cap: u32) -> bool {
        self.eff & (1 << cap) != 0
    }
}

/// The caller's credentials and user namespace.
pub fn current_cred() -> (Cred, Arc<UserNs>) {
    let p = &super::current().process;
    let ns = p.ns.lock().user.clone();
    (*p.cred.lock(), ns)
}

/// Whether `c`, living in `cns`, has `cap` in namespace `ns` (Linux
/// cap_capable): it holds the capability and `cns` is `ns` or an ancestor,
/// or it owns a namespace between them (the creator of a namespace has
/// every capability in it).
pub fn cred_ns_capable(c: &Cred, cns: &UserNs, ns: &UserNs, cap: u32) -> bool {
    let mut n = ns;
    loop {
        if core::ptr::eq(n, cns) {
            return c.capable(cap);
        }
        if n.level <= cns.level {
            return false;
        }
        let Some(p) = n.parent.as_deref() else {
            return false;
        };
        if core::ptr::eq(p, cns) && c.euid == n.owner {
            return true;
        }
        n = p;
    }
}

/// Whether the current process has `cap` in user namespace `ns` (the
/// kernel itself always does).
pub fn ns_capable(ns: &UserNs, cap: u32) -> bool {
    if !super::has_current() {
        return true;
    }
    let (c, cns) = current_cred();
    cred_ns_capable(&c, &cns, ns, cap)
}

/// `cap` over the whole system: in the initial user namespace.
pub fn capable(cap: u32) -> bool {
    if !super::has_current() {
        return true;
    }
    let (c, cns) = current_cred();
    cns.is_init() && c.capable(cap)
}

/// `cap` in the caller's own user namespace (what it holds there).
pub fn own_capable(cap: u32) -> bool {
    !super::has_current() || super::current().process.cred.lock().capable(cap)
}

/// Enter user namespace `ns` (unshare, clone, setns): every capability in
/// it, none inheritable (Linux set_cred_user_ns).
pub fn enter_ns(c: &mut Cred) {
    (c.eff, c.prm, c.bset, c.inh) = (CAP_FULL, CAP_FULL, CAP_FULL, 0);
    c.keepcaps = false;
}

/// Capability effects of a uid change (Linux cap_emulate_setxuid and the
/// setfsuid fixup); `root` is the namespace's root uid.
fn fix_caps(old: &Cred, new: &mut Cred, root: u32) {
    let is_root = |c: &Cred| c.uid == root || c.euid == root || c.suid == root;
    if is_root(old) && !is_root(new) && !new.keepcaps {
        new.prm = 0;
        new.eff = 0;
    }
    if old.euid == root && new.euid != root {
        new.eff = 0;
    }
    if old.euid != root && new.euid == root {
        new.eff = new.prm;
    }
    if old.fsuid == root && new.fsuid != root {
        new.eff &= !CAP_FS_MASK;
    }
    if old.fsuid != root && new.fsuid == root {
        new.eff |= new.prm & CAP_FS_MASK;
    }
}

/// exec without file capabilities: saved/fs ids become the effective ones;
/// root (real or effective) gets the bounding set (plus inheritable) as
/// permitted, effective if euid 0; anyone else ends up with none (and
/// NO_NEW_PRIVS never adds). KEEPCAPS is reset.
pub fn exec(p: &Process, euid: u32, egid: u32) {
    let root = p.ns.lock().user.root();
    let mut c = p.cred.lock();
    (c.euid, c.egid) = (euid, egid);
    // The saved and fs ids take the (final) effective ones.
    (c.suid, c.fsuid, c.sgid, c.fsgid) = (c.euid, c.euid, c.egid, c.egid);
    let old_prm = c.prm;
    c.prm = if c.euid == root || c.uid == root {
        c.bset | c.inh
    } else {
        0
    };
    // NO_NEW_PRIVS: exec never grants what the process doesn't hold.
    if c.no_new_privs {
        c.prm &= old_prm;
    }
    c.eff = if c.euid == root { c.prm } else { 0 };
    c.keepcaps = false;
}

/// capset: permitted may only shrink, effective must be within it, and
/// inheritable within the old inheritable+permitted (bounding set with
/// CAP_SETPCAP).
pub fn capset(p: &Process, eff: u64, prm: u64, inh: u64) -> KResult<()> {
    update(p, |c| {
        // Additions to inheritable: always within the bounding set, and
        // without CAP_SETPCAP also within permitted.
        let mut inh_limit = c.inh | c.bset;
        if !c.capable(CAP_SETPCAP) {
            inh_limit &= c.inh | c.prm;
        }
        if prm & !c.prm != 0 || eff & !prm != 0 || inh & !inh_limit != 0 {
            return Err(EPERM);
        }
        (c.eff, c.prm, c.inh) = (eff & CAP_FULL, prm & CAP_FULL, inh & CAP_FULL);
        Ok(())
    })
}

/// Other credential state under the same lock (prctl).
pub fn modify<R>(p: &Process, f: impl FnOnce(&mut Cred) -> KResult<R>) -> KResult<R> {
    update(p, f)
}

/// Read, validate and replace `p`'s credentials under one lock hold. `f`
/// edits a copy (or refuses); a change of effective or fs ids also makes
/// the process non-dumpable (Linux commit_creds with suid_dumpable = 0).
fn update<R>(p: &Process, f: impl FnOnce(&mut Cred) -> KResult<R>) -> KResult<R> {
    let root = p.ns.lock().user.root();
    let mut c = p.cred.lock();
    let mut new = *c;
    let r = f(&mut new)?;
    let old = *c;
    fix_caps(&old, &mut new, root);
    if (c.euid, c.egid, c.fsuid, c.fsgid) != (new.euid, new.egid, new.fsuid, new.fsgid) {
        p.dumpable
            .store(false, core::sync::atomic::Ordering::Relaxed);
        // The parent may not signal it any more (PR_SET_PDEATHSIG).
        if super::has_current() && core::ptr::eq(super::current().process.as_ref(), p) {
            super::current()
                .attrs
                .pdeathsig
                .store(0, core::sync::atomic::Ordering::Relaxed);
        }
    }
    *c = new;
    Ok(r)
}

const KEEP: u32 = u32::MAX;

/// The capability that lifts the set*id restrictions.
fn id_cap(gid: bool) -> u32 {
    if gid { CAP_SETGID } else { CAP_SETUID }
}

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
    let priv_ = c.capable(id_cap(gid));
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
        if c.capable(id_cap(gid)) {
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
        let priv_ = c.capable(id_cap(gid));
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
        let priv_ = c.capable(id_cap(gid));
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
/// an LSM. Same process, or CAP_SYS_PTRACE in the target's user namespace,
/// or the caller's real ids match all of the target's ids, the target is
/// dumpable and, in the same user namespace, its permitted capabilities are
/// a subset of the caller's.
pub fn may_access(caller: &Process, target: &Process) -> bool {
    if core::ptr::eq(caller, target) {
        return true;
    }
    if !crate::landlock::may_ptrace(caller, target) {
        return false;
    }
    // One lock at a time (two processes may check each other).
    let cns = caller.ns.lock().user.clone();
    let tns = target.ns.lock().user.clone();
    let c = *caller.cred.lock();
    if cred_ns_capable(&c, &cns, &tns, CAP_SYS_PTRACE) {
        return true;
    }
    let t = *target.cred.lock();
    let ids = [t.uid, t.euid, t.suid].iter().all(|&u| u == c.uid)
        && [t.gid, t.egid, t.sgid].iter().all(|&g| g == c.gid);
    // The target may not hold permitted capabilities the caller lacks.
    ids && Arc::ptr_eq(&cns, &tns)
        && t.prm & !c.prm == 0
        && target.dumpable.load(core::sync::atomic::Ordering::Relaxed)
}

/// Whether `caller` may send `sig` to `target` (Linux kill_ok_by_cred):
/// same process, CAP_KILL in the target's user namespace, the caller's
/// real or effective uid matching the target's real or saved uid, or
/// SIGCONT within a session.
pub fn may_signal(caller: &Process, target: &Process, sig: u32) -> bool {
    if core::ptr::eq(caller, target) {
        return true;
    }
    if !crate::landlock::may_signal(target) {
        return false;
    }
    // One lock at a time (two processes may check each other).
    let cns = caller.ns.lock().user.clone();
    let tns = target.ns.lock().user.clone();
    let c = *caller.cred.lock();
    if cred_ns_capable(&c, &cns, &tns, CAP_KILL) {
        return true;
    }
    let t = *target.cred.lock();
    if [c.uid, c.euid].iter().any(|&u| u == t.uid || u == t.suid) {
        return true;
    }
    sig == super::signal::SIGCONT && caller.sid() == target.sid()
}
