//! Process credentials: real/effective/saved/filesystem uid and gid with
//! the Linux set*id rules, capability sets (effective, permitted,
//! inheritable, bounding, ambient) and securebits that follow uid
//! transitions and exec (with file capabilities) as Linux does. Privilege checks test capabilities,
//! scoped by user namespace: ids are kernel ids, and "root" is the kernel
//! uid that the process's user namespace maps 0 to.
use super::Process;
use crate::errno::*;
use crate::userns::UserNs;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::AtomicU32;

pub const CAP_CHOWN: u32 = 0;
pub const CAP_DAC_OVERRIDE: u32 = 1;
pub const CAP_DAC_READ_SEARCH: u32 = 2;
pub const CAP_FOWNER: u32 = 3;
pub const CAP_FSETID: u32 = 4;
pub const CAP_KILL: u32 = 5;
pub const CAP_SETGID: u32 = 6;
pub const CAP_SETUID: u32 = 7;
pub const CAP_SETPCAP: u32 = 8;
pub const CAP_LINUX_IMMUTABLE: u32 = 9;
pub const CAP_NET_BIND_SERVICE: u32 = 10;
pub const CAP_NET_BROADCAST: u32 = 11;
pub const CAP_NET_ADMIN: u32 = 12;
pub const CAP_NET_RAW: u32 = 13;
pub const CAP_SYS_RAWIO: u32 = 17;
pub const CAP_SYS_CHROOT: u32 = 18;
pub const CAP_SYS_NICE: u32 = 23;
pub const CAP_SYS_RESOURCE: u32 = 24;
pub const CAP_SYS_TIME: u32 = 25;
pub const CAP_SYS_PTRACE: u32 = 19;
pub const CAP_MKNOD: u32 = 27;
pub const CAP_LEASE: u32 = 28;
pub const CAP_SYS_ADMIN: u32 = 21;
pub const CAP_CHECKPOINT_RESTORE: u32 = 40;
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
    /// Ambient: kept across exec of files without capabilities; always
    /// within permitted and inheritable.
    pub amb: u64,
    /// SECBIT_* (PR_SET_SECUREBITS); KEEP_CAPS is PR_SET_KEEPCAPS.
    pub secbits: u32,
    pub no_new_privs: bool,
}

pub const SECBIT_NOROOT: u32 = 1 << 0;
pub const SECBIT_NO_SETUID_FIXUP: u32 = 1 << 2;
pub const SECBIT_KEEP_CAPS: u32 = 1 << 4;
pub const SECBIT_KEEP_CAPS_LOCKED: u32 = 1 << 5;
pub const SECBIT_NO_CAP_AMBIENT_RAISE: u32 = 1 << 6;
/// The settable bits (NOROOT, NO_SETUID_FIXUP, KEEP_CAPS,
/// NO_CAP_AMBIENT_RAISE, EXEC_RESTRICT_FILE, EXEC_DENY_INTERACTIVE) and
/// their locks.
pub const SECURE_ALL_BITS: u32 = 0x555;
pub const SECURE_ALL_LOCKS: u32 = SECURE_ALL_BITS << 1;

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
            amb: 0,
            secbits: 0,
            no_new_privs: false,
        }
    }
}

impl Cred {
    pub fn capable(&self, cap: u32) -> bool {
        self.eff & (1 << cap) != 0
    }

    pub fn keepcaps(&self) -> bool {
        self.secbits & SECBIT_KEEP_CAPS != 0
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

/// Whether `c`, living in `cns`, has every capability in `ns` as the owner of
/// a namespace between them (that part of Linux's cred_cap_issubset).
pub fn made_ns(c: &Cred, cns: &UserNs, ns: &UserNs) -> bool {
    cred_ns_capable(&Cred { eff: 0, ..*c }, cns, ns, CAP_SYS_PTRACE)
}

/// Whether going from `old` to `new` changes ids or gains capabilities, after
/// which others may not look into the process and its parent-death signal is
/// cleared (Linux commit_creds).
pub fn gains(old: &Cred, new: &Cred) -> bool {
    (old.euid, old.egid, old.fsuid, old.fsgid) != (new.euid, new.egid, new.fsuid, new.fsgid)
        || new.prm & !old.prm != 0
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
    (c.eff, c.prm, c.bset, c.inh, c.amb) = (CAP_FULL, CAP_FULL, CAP_FULL, 0, 0);
    c.secbits = 0;
}

/// Capability effects of a uid change (Linux cap_emulate_setxuid and the
/// setfsuid fixup); `root` is the namespace's root uid.
fn fix_caps(old: &Cred, new: &mut Cred, root: u32) {
    if new.secbits & SECBIT_NO_SETUID_FIXUP != 0 {
        return;
    }
    let is_root = |c: &Cred| c.uid == root || c.euid == root || c.suid == root;
    if is_root(old) && !is_root(new) {
        if !new.keepcaps() {
            new.prm = 0;
            new.eff = 0;
        }
        // Leaving root never leaks capabilities through exec.
        new.amb = 0;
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

/// A file's capabilities (security.capability).
#[derive(Clone, Copy)]
pub struct FileCaps {
    prm: u64,
    inh: u64,
    eff: bool,
}

const VFS_CAP_REVISION_MASK: u32 = 0xff00_0000;
const VFS_CAP_REVISION_1: u32 = 0x0100_0000;
const VFS_CAP_REVISION_2: u32 = 0x0200_0000;
const VFS_CAP_REVISION_3: u32 = 0x0300_0000;
const VFS_CAP_FLAGS_EFFECTIVE: u32 = 1;
pub const XATTR_NAME_CAPS: &str = "security.capability";

fn le32(v: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([v[4 * i], v[4 * i + 1], v[4 * i + 2], v[4 * i + 3]])
}

/// security.capability as stored: (revision, size) valid for setxattr
/// (v2 or v3), EINVAL otherwise (Linux cap_convert_nscap).
pub fn check_caps_xattr(v: &[u8]) -> KResult<()> {
    if v.len() < 4 {
        return Err(EINVAL);
    }
    match (le32(v, 0) & VFS_CAP_REVISION_MASK, v.len()) {
        (VFS_CAP_REVISION_2, 20) | (VFS_CAP_REVISION_3, 24) => Ok(()),
        _ => Err(EINVAL),
    }
}

/// getxattr of security.capability: a v3 entry whose root is the
/// reader's namespace root (or an ancestor's) reads as v2.
pub fn read_caps_xattr(v: Vec<u8>) -> Vec<u8> {
    if v.len() == 24 && le32(&v, 0) & VFS_CAP_REVISION_MASK == VFS_CAP_REVISION_3 {
        let ns = super::current().process.ns.lock().user.clone();
        if owns_ns(&ns, le32(&v, 5)) {
            let magic = VFS_CAP_REVISION_2 | (le32(&v, 0) & VFS_CAP_FLAGS_EFFECTIVE);
            let mut o = v[..20].to_vec();
            o[..4].copy_from_slice(&magic.to_le_bytes());
            return o;
        }
    }
    v
}

/// Kernel uid `root` is the root of `ns` or of one of its ancestors
/// (Linux rootid_owns_currentns).
fn owns_ns(ns: &UserNs, root: u32) -> bool {
    let mut n = Some(ns);
    while let Some(x) = n {
        if x.root() == root {
            return true;
        }
        n = x.parent.as_deref();
    }
    false
}

/// The capabilities of an executable (Linux get_vfs_caps_from_disk):
/// None without (or with another namespace's) security.capability.
pub fn file_caps(n: &dyn crate::fs::Node, ns: &UserNs) -> KResult<Option<FileCaps>> {
    let Ok(v) = n.xattr_get(XATTR_NAME_CAPS) else {
        return Ok(None);
    };
    if v.len() < 4 {
        return Err(EINVAL);
    }
    let magic = le32(&v, 0);
    let (words, root) = match (magic & VFS_CAP_REVISION_MASK, v.len()) {
        (VFS_CAP_REVISION_1, 12) => (1, 0),
        (VFS_CAP_REVISION_2, 20) => (2, 0),
        (VFS_CAP_REVISION_3, 24) => (2, le32(&v, 5)),
        _ => return Err(EINVAL),
    };
    if !owns_ns(ns, root) {
        return Ok(None);
    }
    let word = |i: usize| {
        if i < words {
            le32(&v, 1 + 2 * i) as u64
        } else {
            0
        }
    };
    let word2 = |i: usize| {
        if i < words {
            le32(&v, 2 + 2 * i) as u64
        } else {
            0
        }
    };
    Ok(Some(FileCaps {
        prm: (word(0) | word(1) << 32) & CAP_FULL,
        inh: (word2(0) | word2(1) << 32) & CAP_FULL,
        eff: magic & VFS_CAP_FLAGS_EFFECTIVE != 0,
    }))
}

/// What an exec that is traced, shares fs state or has no_new_privs does with
/// a gain.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Unsafe {
    /// It is none of them.
    No,
    /// No more capabilities than the process holds.
    Caps,
    /// Nor other ids than its real ones.
    Ids,
}

/// The credentials after exec (Linux cap_bprm_creds_from_file), from the
/// current `old` ones and the effective ids `euid`/`egid` it would have;
/// `changed`: they aren't those it has, or a group it is in. Returns them and
/// whether the exec is secure (AT_SECURE); EPERM if the file's forced
/// capabilities can't all be granted.
pub fn bprm_creds(
    old: &Cred,
    root: u32,
    euid: u32,
    egid: u32,
    changed: bool,
    fcaps: Option<FileCaps>,
    how: Unsafe,
) -> KResult<(Cred, bool)> {
    let mut new = *old;
    (new.euid, new.egid) = (euid, egid);
    let mut effective = false;
    new.prm = 0;
    if let Some(f) = fcaps {
        effective = f.eff;
        new.prm = (new.bset & f.prm) | (new.inh & f.inh);
        if f.eff && f.prm & !new.prm != 0 {
            return Err(EPERM);
        }
    }
    // Root is privileged (unless SECBIT_NOROOT), but not a set-uid-root
    // file with capabilities run by someone else.
    let suid_root = new.uid != root && new.euid == root;
    if new.secbits & SECBIT_NOROOT == 0 && !(fcaps.is_some() && suid_root) {
        if new.euid == root || new.uid == root {
            new.prm = old.bset | old.inh;
        }
        if new.euid == root {
            effective = true;
        }
    }
    let gained = new.prm & !old.prm != 0;
    if (changed || gained) && how != Unsafe::No {
        if how == Unsafe::Ids {
            (new.euid, new.egid) = (new.uid, new.gid);
        }
        new.prm &= old.prm;
    }
    (new.suid, new.fsuid, new.sgid, new.fsgid) = (new.euid, new.euid, new.egid, new.egid);
    if fcaps.is_some() || changed {
        new.amb = 0;
    }
    new.prm |= new.amb;
    new.eff = if effective { new.prm } else { new.amb };
    let other = (new.euid, new.egid) != (old.uid, old.gid);
    let secure = changed || other || (new.uid != root && (effective || new.prm & !new.amb != 0));
    new.secbits &= !SECBIT_KEEP_CAPS;
    Ok((new, secure))
}

/// Install the credentials computed by bprm_creds at exec.
pub fn exec(p: &Process, new: Cred) {
    *p.cred.lock() = new;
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
        c.amb &= c.prm & c.inh;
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
        p.set_dumpable(false);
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
    access_by(caller, target, |c| *c)
}

/// The same by the caller's filesystem ids, as /proc asks
/// (PTRACE_MODE_FSCREDS), or in access(2) those it asks for.
pub fn may_look(caller: &Process, target: &Process) -> bool {
    let (uid, gid, eff) = crate::fs::perm::fs_ids();
    access_by(caller, target, |c| Cred {
        uid,
        gid,
        eff,
        // What it holds is judged by the effective ones here.
        prm: eff,
        ..*c
    })
}

/// Whether `me` may have its parent trace it (PTRACE_TRACEME): `parent` holds
/// what it holds, or CAP_SYS_PTRACE in its namespace.
pub fn may_trace_me(parent: &Process, me: &Process) -> bool {
    if !crate::landlock::may_ptrace(parent, me) {
        return false;
    }
    let pns = parent.ns.lock().user.clone();
    let ns = me.ns.lock().user.clone();
    let p = *parent.cred.lock();
    let held = me.cred.lock().prm;
    Arc::ptr_eq(&pns, &ns) && held & !p.prm == 0 || cred_ns_capable(&p, &pns, &ns, CAP_SYS_PTRACE)
}

/// What Linux keeps in the mm besides the mappings: one for all processes that
/// share memory, a copy for a fork, a new one for an exec.
pub struct MemAttrs {
    /// PR_SET_DUMPABLE; cleared by credential changes, set by exec.
    pub dumpable: core::sync::atomic::AtomicBool,
    /// The user namespace its program was started in, or the closest one above
    /// that has the owner of a program it couldn't read (mm->user_ns): where a
    /// capability is asked for to look into it while it isn't dumpable.
    pub ns: Arc<UserNs>,
    /// syscall::prctl::MM_* (THP disable, KSM merge-any, MDWE).
    pub flags: AtomicU32,
    /// /proc/PID/coredump_filter bits.
    pub core_filter: AtomicU32,
}

impl MemAttrs {
    /// Those of a first program.
    pub fn first() -> Arc<Self> {
        Arc::new(MemAttrs {
            dumpable: true.into(),
            ns: crate::userns::init(),
            flags: 0.into(),
            core_filter: 0x33.into(),
        })
    }
    /// For new memory, in the place of this one's.
    pub fn next(&self, dumpable: bool, ns: Arc<UserNs>) -> Arc<Self> {
        use core::sync::atomic::Ordering::Relaxed;
        let flags = crate::syscall::prctl::mm_flags_inherited(self.flags.load(Relaxed));
        Arc::new(MemAttrs {
            dumpable: dumpable.into(),
            ns,
            flags: flags.into(),
            core_filter: self.core_filter.load(Relaxed).into(),
        })
    }
}

/// What `take` gets of `target` (its memory, its descriptors), if `may` allows
/// the caller to look into it; None: it doesn't. In an exec the new memory is
/// there before the new credentials: what was taken then is taken again once
/// they are, so that what is judged is never older than what was taken.
pub fn access_to<T>(
    target: &Process,
    may: fn(&Process, &Process) -> bool,
    mut take: impl FnMut() -> T,
) -> KResult<Option<T>> {
    use core::sync::atomic::Ordering::Acquire;
    let me = &super::current().process;
    let taken = loop {
        let v = take();
        if core::ptr::eq(&**me, target) || !target.exec_update.load(Acquire) {
            break v;
        }
        drop(v);
        super::wait::wait_killable(&[&super::exit::GROUP_EXEC_WAIT], || {
            (!target.exec_update.load(Acquire)).then_some(())
        })
        .map_err(|_| EINTR)?;
    };
    Ok(may(me, target).then_some(taken))
}

/// By what `by` makes of the caller's credentials.
fn access_by(caller: &Process, target: &Process, by: impl Fn(&Cred) -> Cred) -> bool {
    if core::ptr::eq(caller, target) {
        return true;
    }
    if !crate::landlock::may_ptrace(caller, target) {
        return false;
    }
    // One lock at a time (two processes may check each other).
    let cns = caller.ns.lock().user.clone();
    let tns = target.ns.lock().user.clone();
    let c = by(&caller.cred.lock());
    let held = |ns: &UserNs| cred_ns_capable(&c, &cns, ns, CAP_SYS_PTRACE);
    if !held(&tns) {
        let t = *target.cred.lock();
        let ids = [t.uid, t.euid, t.suid].iter().all(|&u| u == c.uid)
            && [t.gid, t.egid, t.sgid].iter().all(|&g| g == c.gid);
        // The target may not hold permitted capabilities the caller lacks.
        if !ids || !Arc::ptr_eq(&cns, &tns) || t.prm & !c.prm != 0 {
            return false;
        }
    }
    // It may hold what is not for its namespace: what it had before it joined.
    let l = target.mem_attrs();
    l.dumpable.load(core::sync::atomic::Ordering::Acquire) || held(&l.ns)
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
