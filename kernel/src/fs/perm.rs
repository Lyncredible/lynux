//! Discretionary access control: mode bits checked against the caller's
//! fs ids and groups, with capability overrides (Linux generic_permission).
//! Inside a user namespace, capabilities apply to a node only if its owner
//! and group are mapped there (Linux capable_wrt_inode_uidgid).

/// Whether chmod may keep setgid on a non-directory outside the caller's
/// group (CAP_FSETID).
pub fn may_keep_sgid(s: &Stat) -> bool {
    in_group(s.gid) || cap_on(CAP_FSETID, s)
}

use super::{Kind, Node, Stat};
use crate::errno::*;
use crate::task::current;

pub const MAY_EXEC: u32 = 1;
pub const MAY_WRITE: u32 = 2;
pub const MAY_READ: u32 = 4;

pub const S_ISUID: u32 = 0o4000;
pub const S_ISGID: u32 = 0o2000;
pub const S_ISVTX: u32 = 0o1000;

use crate::task::cred::{CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_FOWNER, CAP_FSETID};

/// The caller's (fsuid, fsgid, effective caps); the kernel itself (no task
/// yet) is root with every capability.
pub fn fs_ids() -> (u32, u32, u64) {
    if !crate::task::has_current() {
        return (0, 0, crate::task::cred::CAP_FULL);
    }
    if let Some(a) = *current().access_cred.lock() {
        return a;
    }
    let c = *current().process.cred.lock();
    (c.fsuid, c.fsgid, c.eff)
}

/// Run `f` (walk and checks) as access(2)'s identity: the real ids, with
/// capabilities only for real root (Linux access_override_creds).
pub fn as_real_ids<R>(f: impl FnOnce() -> R) -> R {
    let root = crate::userns::current().root();
    let c = *current().process.cred.lock();
    let caps = if c.uid == root { c.prm } else { 0 };
    *current().access_cred.lock() = Some((c.uid, c.gid, caps));
    let r = f();
    *current().access_cred.lock() = None;
    r
}

/// Linux path_noexec: neither a bind nor changing mount attributes
/// can make procfs or sysfs executable.
pub fn noexec(n: &dyn Node, mnt: u64) -> bool {
    mnt & super::path::ATTR_NOEXEC != 0 || n.sb_noexec()
}

/// exec permission on a program or interpreter: a regular file with
/// execute permission, on a mount (with flags `mnt`) without noexec.
pub fn may_exec(n: &dyn Node, mnt: u64) -> KResult<()> {
    if n.kind() != Kind::File || noexec(n, mnt) {
        return Err(EACCES);
    }
    check(n, MAY_EXEC)
}

/// Whether `gid` is `primary` or one of the caller's supplementary groups.
fn member(gid: u32, primary: u32) -> bool {
    gid == primary || (crate::task::has_current() && current().process.groups.lock().contains(&gid))
}

/// The caller (fs ids) belongs to group `gid`.
pub fn in_group(gid: u32) -> bool {
    member(gid, fs_ids().1)
}

fn has(caps: u64, cap: u32) -> bool {
    caps & (1 << cap) != 0
}

/// Whether the caller is in the initial user namespace.
fn in_init_ns() -> bool {
    !crate::task::has_current() || crate::userns::current().is_init()
}

/// `caps` as usable on a node with these owner ids.
fn inode_caps(caps: u64, s: &Stat) -> u64 {
    if in_init_ns() {
        return caps;
    }
    let ns = crate::userns::current();
    if ns.up(s.uid, false).is_some() && ns.up(s.gid, true).is_some() {
        caps
    } else {
        0
    }
}

/// The caller has `cap` over a node with stat `s`.
/// `cap` over a file: held, in a namespace where its owner and group are
/// mapped (Linux capable_wrt_inode_uidgid).
pub fn cap_on(cap: u32, s: &Stat) -> bool {
    has(inode_caps(fs_ids().2, s), cap)
}

pub fn cap_fsetid(s: &Stat) -> bool {
    cap_on(CAP_FSETID, s)
}

/// Whether the caller may make a file in `dir`: its ids must be known to
/// the filesystem (EOVERFLOW), then as for any change.
pub fn may_make(dir: &dyn super::Node) -> KResult<()> {
    let (uid, gid, _) = fs_ids();
    if !super::path::owner_known(dir, uid, gid) {
        return Err(EOVERFLOW);
    }
    check(dir, MAY_WRITE | MAY_EXEC)
}

/// Whether the caller may make a name in `dir` (Linux may_create): not in
/// a removed one.
pub fn may_create(dir: &dyn super::Node) -> KResult<()> {
    if dir.stat().nlink == 0 {
        return Err(ENOENT);
    }
    may_make(dir)
}

/// Before a write or truncate (Linux file_remove_privs): setuid, and
/// setgid with group execute, cleared unless CAP_FSETID; file
/// capabilities always removed.
pub fn kill_priv(n: &dyn super::Node) {
    if n.kind() != Kind::File {
        return;
    }
    let s = n.stat();
    let mut kill = s.mode & S_ISUID;
    if s.mode & (S_ISGID | 0o010) == (S_ISGID | 0o010) {
        kill |= S_ISGID;
    }
    if kill != 0 && !cap_on(4, &s) {
        let _ = n.set_mode(s.mode & 0o7777 & !kill);
    }
    let _ = n.xattr_remove(crate::task::cred::XATTR_NAME_CAPS);
}

/// Capability overrides (Linux generic_permission): DAC_OVERRIDE allows
/// anything but executing a file with no execute bit; DAC_READ_SEARCH
/// allows reading files and reading/searching directories.
fn overridden(kind: Kind, mode: u32, mask: u32, caps: u64) -> bool {
    if kind == Kind::Dir {
        return has(caps, CAP_DAC_OVERRIDE)
            || (mask & MAY_WRITE == 0 && has(caps, CAP_DAC_READ_SEARCH));
    }
    if (mask & MAY_EXEC == 0 || mode & 0o111 != 0) && has(caps, CAP_DAC_OVERRIDE) {
        return true;
    }
    mask == MAY_READ && has(caps, CAP_DAC_READ_SEARCH)
}

/// `mask` (MAY_*) access to `n` as `uid`/`gid` with capabilities `caps`.
pub fn check_as(n: &dyn Node, mask: u32, uid: u32, gid: u32, caps: u64) -> KResult<()> {
    if mask != 0 {
        n.held(true)?;
    }
    // Before any capability (inode_permission).
    if mask & MAY_WRITE != 0 && super::attr::immutable(n) {
        return Err(EPERM);
    }
    if n.sysctl_perm() {
        let m = n.stat().mode;
        let bits = if uid == 0 {
            m >> 6
        } else if member(0, gid) {
            m >> 3
        } else {
            m
        };
        let mask = mask & (MAY_READ | MAY_WRITE | MAY_EXEC);
        return if bits & mask == mask {
            Ok(())
        } else {
            Err(EACCES)
        };
    }
    let kind = n.kind();
    let init = in_init_ns();
    if init && has(caps, CAP_DAC_OVERRIDE) && (mask & MAY_EXEC == 0 || kind == Kind::Dir) {
        return Ok(()); // no stat needed
    }
    let s: Stat = n.stat();
    let caps = if init { caps } else { inode_caps(caps, &s) };
    // A non-owner with group mode bits: the access ACL decides, if any.
    let acl = if s.uid != uid && s.mode & 0o070 != 0 {
        super::acl::permission(n, uid, &|g| member(g, gid), mask)
    } else {
        None
    };
    let bits = if s.uid == uid {
        s.mode >> 6
    } else if member(s.gid, gid) {
        s.mode >> 3
    } else {
        s.mode
    };
    let ok = acl.unwrap_or(bits & mask == mask);
    if ok || overridden(kind, s.mode, mask, caps) || n.own_access() {
        Ok(())
    } else {
        Err(EACCES)
    }
}

/// `mask` access to `n` for the caller.
pub fn check(n: &dyn Node, mask: u32) -> KResult<()> {
    let (u, g, c) = fs_ids();
    check_as(n, mask, u, g, c)
}

/// Owner or CAP_FOWNER (chmod, utimes with explicit times, ...): EPERM.
pub fn owner(n: &dyn Node) -> KResult<()> {
    let s = n.stat();
    if s.uid == fs_ids().0 || cap_on(CAP_FOWNER, &s) {
        Ok(())
    } else {
        Err(EPERM)
    }
}

/// Removing or renaming `victim` out of `dir`: write+search on `dir`, and in
/// a sticky directory only the file's or directory's owner may (EPERM).
pub fn may_delete(dir: &dyn Node, victim: &dyn Node) -> KResult<()> {
    check(dir, MAY_WRITE | MAY_EXEC)?;
    super::attr::deny_append(dir)?;
    super::attr::deny_change(victim)?;
    let u = fs_ids().0;
    let d = dir.stat();
    let v = victim.stat();
    if d.mode & S_ISVTX != 0 && d.uid != u && v.uid != u && !cap_on(CAP_FOWNER, &v) {
        return Err(EPERM);
    }
    Ok(())
}

/// A new node `n` in `dir`: owned by the caller's fs ids; the group (and a
/// subdirectory's setgid bit) comes from a setgid `dir`.
pub fn init_owner(dir: &dyn Node, n: &dyn Node) {
    let (u, g, _) = fs_ids();
    let d = dir.stat();
    let sgid = d.mode & S_ISGID != 0;
    let g = if sgid { d.gid } else { g };
    if u != 0 || g != 0 {
        let _ = n.set_owner(Some(u), Some(g));
    }
    if sgid && n.kind() == Kind::Dir {
        let _ = n.set_mode((n.stat().mode | S_ISGID) & 0o7777);
    }
}

/// fs.protected_fifos, protected_hardlinks, protected_regular and
/// protected_symlinks (in that order), as distributions set them.
pub static PROTECTED: [core::sync::atomic::AtomicU64; 4] = [
    core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(1),
    core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(1),
];

/// protected_symlinks (Linux may_follow_link): a symlink in a sticky,
/// world-writable directory is followed only by its owner, or if the
/// directory's owner owns it. No capability overrides this.
pub fn may_follow(dir: &dyn Node, link: &dyn Node) -> KResult<()> {
    if PROTECTED[3].load(core::sync::atomic::Ordering::Relaxed) == 0 {
        return Ok(());
    }
    let l = link.stat();
    if l.uid == fs_ids().0 {
        return Ok(());
    }
    let d = dir.stat();
    if d.mode & (S_ISVTX | 0o002) != (S_ISVTX | 0o002) || d.uid == l.uid {
        Ok(())
    } else {
        Err(EACCES)
    }
}

/// protected_fifos and protected_regular (Linux may_create_in_sticky):
/// an O_CREAT open of an existing FIFO or regular file `n` in sticky
/// directory `dir` fails with EACCES unless the file is the opener's or
/// the directory owner's, or the directory is neither world-writable nor
/// (with the setting at 2) group-writable. No capability overrides it.
pub fn may_create_in_sticky(dir: &dyn Node, n: &dyn Node) -> KResult<()> {
    use core::sync::atomic::Ordering::Relaxed;
    let level = match n.kind() {
        Kind::Fifo => PROTECTED[0].load(Relaxed),
        Kind::File => PROTECTED[2].load(Relaxed),
        _ => return Ok(()),
    };
    let (d, s) = (dir.stat(), n.stat());
    if level == 0 || d.mode & S_ISVTX == 0 || s.uid == d.uid || s.uid == fs_ids().0 {
        return Ok(());
    }
    if d.mode & 0o002 != 0 || (d.mode & 0o020 != 0 && level >= 2) {
        Err(EACCES)
    } else {
        Ok(())
    }
}

/// protected_hardlinks (Linux may_linkat): only the owner (or CAP_FOWNER)
/// may link a file unless it is a safe source: a regular file without
/// setuid or setgid+group-exec that the caller can read and write. EPERM.
pub fn may_link(n: &dyn Node) -> KResult<()> {
    if PROTECTED[1].load(core::sync::atomic::Ordering::Relaxed) == 0 {
        return Ok(());
    }
    let s = n.stat();
    let safe = n.kind() == Kind::File
        && s.mode & S_ISUID == 0
        && s.mode & (S_ISGID | 0o010) != (S_ISGID | 0o010)
        && check(n, MAY_READ | MAY_WRITE).is_ok();
    if safe || owner(n).is_ok() {
        Ok(())
    } else {
        Err(EPERM)
    }
}

/// chown permission (Linux chown_ok/chgrp_ok): CAP_CHOWN, or the owner
/// keeping the uid and choosing a group it belongs to.
pub fn may_chown(s: &Stat, uid: Option<u32>, gid: Option<u32>) -> KResult<()> {
    if cap_on(CAP_CHOWN, s) {
        return Ok(());
    }
    let u = fs_ids().0;
    let uid_ok = uid.is_none_or(|v| s.uid == u && v == s.uid);
    let gid_ok = gid.is_none_or(|v| s.uid == u && (v == s.gid || in_group(v)));
    if uid_ok && gid_ok { Ok(()) } else { Err(EPERM) }
}
