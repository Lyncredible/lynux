//! POSIX ACLs (Linux fs/posix_acl.c): system.posix_acl_access and
//! system.posix_acl_default, kept as the node's extended attributes in
//! the xattr format with kernel ids (ext2/3/4 convert to ext4_acl on
//! disk), on filesystems that opt in (`Node::posix_acl`). Validation, mode equivalence, the permission
//! algorithm, chmod and inheritance at create.
use super::{Kind, Node};
use crate::errno::*;
use alloc::vec::Vec;

pub const ACCESS: &str = "system.posix_acl_access";
pub const DEFAULT: &str = "system.posix_acl_default";

const USER_OBJ: u16 = 1;
const USER: u16 = 2;
const GROUP_OBJ: u16 = 4;
const GROUP: u16 = 8;
const MASK: u16 = 0x10;
const OTHER: u16 = 0x20;
const UNDEFINED: u32 = u32::MAX;
const VERSION: u32 = 2;

#[derive(Clone, Copy)]
pub struct Entry {
    tag: u16,
    perm: u16,
    /// Kernel uid/gid for USER/GROUP, else UNDEFINED.
    id: u32,
}

pub type Acl = Vec<Entry>;

pub fn is_acl(name: &str) -> bool {
    name == ACCESS || name == DEFAULT
}

/// Parse the xattr form; ids map from the caller's namespace (`down`)
/// or are kernel ids already (stored form). None for an empty ACL.
fn parse(v: &[u8], down: Option<&dyn Fn(u32, bool) -> Option<u32>>) -> KResult<Option<Acl>> {
    if v.len() < 4 {
        return Err(EINVAL);
    }
    if u32::from_le_bytes(v[..4].try_into().unwrap()) != VERSION {
        return Err(EOPNOTSUPP);
    }
    if !(v.len() - 4).is_multiple_of(8) {
        return Err(EINVAL);
    }
    let mut acl = Vec::new();
    for e in v[4..].chunks(8) {
        let tag = u16::from_le_bytes([e[0], e[1]]);
        let perm = u16::from_le_bytes([e[2], e[3]]);
        let raw = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
        let id = match tag {
            USER | GROUP => match down {
                Some(f) => f(raw, tag == GROUP).ok_or(EINVAL)?,
                None => raw,
            },
            USER_OBJ | GROUP_OBJ | MASK | OTHER => UNDEFINED,
            _ => return Err(EINVAL),
        };
        acl.push(Entry { tag, perm, id });
    }
    Ok(if acl.is_empty() { None } else { Some(acl) })
}

fn serialize(acl: &Acl, up: Option<&dyn Fn(u32, bool) -> u32>) -> Vec<u8> {
    let mut o = VERSION.to_le_bytes().to_vec();
    for e in acl {
        let id = match (e.tag, up) {
            (USER | GROUP, Some(f)) => f(e.id, e.tag == GROUP),
            _ => e.id,
        };
        o.extend_from_slice(&e.tag.to_le_bytes());
        o.extend_from_slice(&e.perm.to_le_bytes());
        o.extend_from_slice(&id.to_le_bytes());
    }
    o
}

/// posix_acl_valid: entries in tag order, one of each *_OBJ and OTHER,
/// MASK required with named entries, perms rwx only.
fn valid(acl: &Acl) -> KResult<()> {
    // States: expect USER_OBJ, then USER*, GROUP_OBJ, GROUP*, MASK?, OTHER.
    let (mut state, mut needs_mask) = (USER_OBJ, false);
    for e in acl {
        if e.perm & !7 != 0 {
            return Err(EINVAL);
        }
        state = match (e.tag, state) {
            (USER_OBJ, USER_OBJ) => USER,
            (USER, USER) | (GROUP, GROUP) => {
                needs_mask = true;
                state
            }
            (GROUP_OBJ, USER) => GROUP,
            (MASK, GROUP) => OTHER,
            (OTHER, OTHER) => 0,
            (OTHER, GROUP) if !needs_mask => 0,
            _ => return Err(EINVAL),
        };
    }
    if state == 0 { Ok(()) } else { Err(EINVAL) }
}

/// The mode bits an ACL implies, and whether the mode says it all
/// (posix_acl_equiv_mode).
fn equiv_mode(acl: &Acl) -> (u32, bool) {
    let (mut mode, mut equiv) = (0u32, true);
    for e in acl {
        let p = e.perm as u32;
        match e.tag {
            USER_OBJ => mode |= p << 6,
            GROUP_OBJ => mode |= p << 3,
            OTHER => mode |= p,
            MASK => {
                mode = (mode & !0o070) | p << 3;
                equiv = false;
            }
            _ => equiv = false,
        }
    }
    (mode, equiv)
}

fn stored(n: &dyn Node, name: &str) -> Option<Acl> {
    let v = n.xattr_get(name).ok()?;
    parse(&v, None).ok().flatten()
}

fn store(n: &dyn Node, name: &str, acl: Option<&Acl>) -> KResult<()> {
    match acl {
        Some(a) => n.xattr_set(name, &serialize(a, None), 0),
        None => match n.xattr_remove(name) {
            Err(ENODATA) => Ok(()),
            r => r,
        },
    }
}

/// setxattr of an ACL name: validate, require the owner (or CAP_FOWNER);
/// an access ACL the mode can express only sets the mode; an empty one
/// removes it. Default ACLs only on directories (EACCES).
pub fn set(n: &dyn Node, name: &str, v: &[u8]) -> KResult<()> {
    if !n.posix_acl() {
        return Err(EOPNOTSUPP);
    }
    let down = |id: u32, gid: bool| crate::userns::down(id, gid);
    let acl = parse(v, Some(&down))?;
    if let Some(a) = &acl {
        valid(a)?;
    }
    if name == DEFAULT && n.kind() != Kind::Dir {
        return if acl.is_some() { Err(EACCES) } else { Ok(()) };
    }
    super::perm::owner(n)?;
    let mut acl = acl;
    if name == ACCESS {
        if let Some(a) = &acl {
            let (bits, equiv) = equiv_mode(a);
            let s = n.stat();
            let mut mode = (s.mode & 0o7777 & !0o777) | bits;
            if !super::perm::in_group(s.gid) && !super::perm::cap_fsetid(&s) {
                mode &= !super::perm::S_ISGID;
            }
            n.set_mode(mode)?;
            if equiv {
                acl = None;
            }
        }
    }
    store(n, name, acl.as_ref())
}

/// getxattr of an ACL name, ids in the caller's namespace.
pub fn get(n: &dyn Node, name: &str) -> KResult<Vec<u8>> {
    let v = n.xattr_get(name)?;
    let acl = parse(&v, None)?.ok_or(ENODATA)?;
    let up = |id: u32, gid: bool| crate::userns::munge(id, gid);
    Ok(serialize(&acl, Some(&up)))
}

/// The access ACL decision for a non-owner (posix_acl_permission), or
/// None without one. `want`: MAY_* rwx bits.
pub fn permission(n: &dyn Node, uid: u32, member: &dyn Fn(u32) -> bool, want: u32) -> Option<bool> {
    if !n.posix_acl() {
        return None;
    }
    let acl = stored(n, ACCESS)?;
    let s = n.stat();
    let want = want as u16 & 7;
    let mask = acl.iter().find(|e| e.tag == MASK).map_or(7, |e| e.perm);
    let mut found = false;
    for e in &acl {
        match e.tag {
            USER_OBJ if s.uid == uid => return Some(e.perm & want == want),
            USER if e.id == uid => return Some(e.perm & mask & want == want),
            GROUP_OBJ | GROUP => {
                let g = if e.tag == GROUP_OBJ { s.gid } else { e.id };
                if member(g) {
                    found = true;
                    if e.perm & want == want {
                        return Some(e.perm & mask & want == want);
                    }
                }
            }
            OTHER => return Some(!found && e.perm & want == want),
            _ => {}
        }
    }
    Some(false)
}

/// chmod: the access ACL follows the new mode (owner, mask or group,
/// other).
pub fn chmod(n: &dyn Node, mode: u32) {
    if !n.posix_acl() {
        return;
    }
    let Some(mut acl) = stored(n, ACCESS) else {
        return;
    };
    let has_mask = acl.iter().any(|e| e.tag == MASK);
    for e in acl.iter_mut() {
        match e.tag {
            USER_OBJ => e.perm = (mode >> 6 & 7) as u16,
            OTHER => e.perm = (mode & 7) as u16,
            MASK => e.perm = (mode >> 3 & 7) as u16,
            GROUP_OBJ if !has_mask => e.perm = (mode >> 3 & 7) as u16,
            _ => {}
        }
    }
    let _ = store(n, ACCESS, Some(&acl));
}

/// ACLs for a node created in `dir` with requested `mode` (type bits
/// excluded): the mode to create with (umask applies only without a
/// default ACL), and the access and default ACLs to give it
/// (posix_acl_create).
pub struct Inherit {
    access: Option<Acl>,
    default: Option<Acl>,
}

pub fn create_mode(dir: &dyn Node, kind: Kind, mode: u32, umask: u32) -> (u32, Inherit) {
    let none = Inherit {
        access: None,
        default: None,
    };
    let def = if dir.posix_acl() && kind != Kind::Symlink {
        stored(dir, DEFAULT)
    } else {
        None
    };
    let Some(def) = def else {
        return (mode & !umask, none);
    };
    let mut acl = def.clone();
    let mut m = mode & 0o777;
    let mut not_equiv = false;
    let (mut group_obj, mut mask_obj) = (None, None);
    for (i, e) in acl.iter_mut().enumerate() {
        match e.tag {
            USER_OBJ => {
                e.perm &= (m >> 6) as u16 & 7;
                m &= (e.perm as u32) << 6 | !0o700;
            }
            USER | GROUP => not_equiv = true,
            GROUP_OBJ => group_obj = Some(i),
            OTHER => {
                e.perm &= m as u16 & 7;
                m &= e.perm as u32 | !0o007;
            }
            MASK => {
                mask_obj = Some(i);
                not_equiv = true;
            }
            _ => {}
        }
    }
    if let Some(i) = mask_obj.or(group_obj) {
        acl[i].perm &= (m >> 3) as u16 & 7;
        m &= (acl[i].perm as u32) << 3 | !0o070;
    }
    let mode = (mode & !0o777) | m;
    (
        mode,
        Inherit {
            access: not_equiv.then_some(acl),
            default: (kind == Kind::Dir).then_some(def),
        },
    )
}

/// Give a new node the ACLs computed by create_mode.
pub fn apply(n: &dyn Node, inh: Inherit) {
    if let Some(a) = &inh.access {
        let _ = store(n, ACCESS, Some(a));
    }
    if let Some(d) = &inh.default {
        let _ = store(n, DEFAULT, Some(d));
    }
}

/// ext2/3/4 on-disk ACL (ext4_acl_from_disk): version 1, 4-byte entries
/// for the *_OBJ, MASK and OTHER tags, 8-byte ones for named users and
/// groups. To the xattr form.
pub fn from_disk(v: &[u8]) -> KResult<Vec<u8>> {
    if v.len() < 4 || u32::from_le_bytes(v[..4].try_into().unwrap()) != 1 {
        return Err(EINVAL);
    }
    let mut acl = Vec::new();
    let mut i = 4;
    while i < v.len() {
        if i + 4 > v.len() {
            return Err(EINVAL);
        }
        let tag = u16::from_le_bytes([v[i], v[i + 1]]);
        let perm = u16::from_le_bytes([v[i + 2], v[i + 3]]);
        let id = match tag {
            USER_OBJ | GROUP_OBJ | MASK | OTHER => {
                i += 4;
                UNDEFINED
            }
            USER | GROUP => {
                if i + 8 > v.len() {
                    return Err(EINVAL);
                }
                let id = u32::from_le_bytes(v[i + 4..i + 8].try_into().unwrap());
                i += 8;
                id
            }
            _ => return Err(EINVAL),
        };
        acl.push(Entry { tag, perm, id });
    }
    Ok(serialize(&acl, None))
}

/// The xattr form to the on-disk one (ext4_acl_to_disk).
pub fn to_disk(v: &[u8]) -> KResult<Vec<u8>> {
    let acl = parse(v, None)?.unwrap_or_default();
    let mut o = 1u32.to_le_bytes().to_vec();
    for e in &acl {
        o.extend_from_slice(&e.tag.to_le_bytes());
        o.extend_from_slice(&e.perm.to_le_bytes());
        if matches!(e.tag, USER | GROUP) {
            o.extend_from_slice(&e.id.to_le_bytes());
        }
    }
    Ok(o)
}
