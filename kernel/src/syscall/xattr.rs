//! Extended attribute syscalls (setxattr .. fremovexattr, 188-199, and the *at family, 463-466).
use super::fs::{AT_EMPTY_PATH, AT_FDCWD, AT_SYMLINK_NOFOLLOW, file, lookup_at};
use crate::errno::*;
use crate::fs::{Kind, Node, perm};
use crate::uaccess;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

const NAME_MAX: usize = 255;
const SIZE_MAX: usize = 65536;

/// Where the attribute lives: a path (following symlinks or not) or an fd.
pub enum Target {
    Path(u64, bool),
    Fd(i32),
    File(Arc<crate::fd::File>),
    At(i32, u64, u32),
}

fn node(t: Target) -> KResult<Arc<dyn Node>> {
    Ok(node_path(t)?.0)
}

/// The node and, for a path, the entry it was reached through (inotify).
fn node_path(t: Target) -> KResult<(Arc<dyn Node>, super::fs::Via)> {
    match t {
        Target::Path(p, follow) => node_path(Target::At(
            AT_FDCWD,
            p,
            if follow { 0 } else { AT_SYMLINK_NOFOLLOW },
        )),
        Target::At(fd, p, flags) => {
            let empty = flags & AT_EMPTY_PATH != 0;
            if empty && p == 0 {
                return node_path(Target::Fd(fd));
            }
            let s = uaccess::read_cstr(p, 4096)?;
            if s.is_empty() {
                return if empty {
                    node_path(Target::Fd(fd))
                } else {
                    Err(ENOENT)
                };
            }
            let r = lookup_at(fd, &s, flags & AT_SYMLINK_NOFOLLOW == 0)?;
            Ok((r.node.clone(), super::fs::Via::Entry(r)))
        }
        Target::Fd(fd) => node_path(Target::File(file(fd)?)),
        Target::File(f) => {
            if f.flags() & crate::fd::O_PATH != 0 {
                return Err(EBADF);
            }
            Ok((f.node.clone(), super::fs::Via::Fd(f)))
        }
    }
}

fn name(p: u64) -> KResult<String> {
    let n = uaccess::read_cstr(p, NAME_MAX + 1)
        .map_err(|e| if e == ENAMETOOLONG { ERANGE } else { e })?;
    if n.is_empty() || n.len() > NAME_MAX {
        return Err(ERANGE);
    }
    match ["user.", "trusted.", "security.", "system."]
        .iter()
        .find(|p| n.starts_with(*p))
    {
        None => return Err(EOPNOTSUPP),
        Some(p) if n.len() == p.len() => return Err(EINVAL),
        _ => {}
    }
    Ok(n)
}

fn trusted_visible() -> bool {
    crate::task::cred::capable(crate::ns::CAP_SYS_ADMIN)
}

/// Linux hides trusted attributes from unprivileged readers. The user
/// namespace of attributes is limited to ordinary files and directories.
fn check_access(node: &dyn Node, name: &str, mask: u32) -> KResult<()> {
    let writing = mask == perm::MAY_WRITE;
    if writing {
        crate::fs::attr::deny_change(node)?;
    }
    if name.starts_with("trusted.") && !trusted_visible() {
        return Err(if writing { EPERM } else { ENODATA });
    }
    // security.*: file capabilities need CAP_SETFCAP over the file, the
    // rest CAP_SYS_ADMIN (Linux cap_inode_setxattr/removexattr).
    if writing && name.starts_with("security.") {
        const CAP_SETFCAP: u32 = 31;
        let ok = if name == crate::task::cred::XATTR_NAME_CAPS {
            perm::cap_on(CAP_SETFCAP, &node.stat())
        } else {
            crate::task::cred::own_capable(crate::ns::CAP_SYS_ADMIN)
        };
        if !ok {
            return Err(EPERM);
        }
    }
    if !name.starts_with("user.") {
        return Ok(());
    }
    match node.kind() {
        Kind::File => (),
        Kind::Dir => {
            if writing && node.stat().mode & perm::S_ISVTX != 0 {
                perm::owner(node)?;
            }
        }
        _ => return Err(if writing { EPERM } else { ENODATA }),
    }
    perm::check(node, mask)
}

pub fn sys_setxattr(t: Target, n: u64, value: u64, size: u64, flags: u32) -> KResult<u64> {
    if flags & !3 != 0 {
        return Err(EINVAL);
    }
    let n = name(n)?;
    if size as usize > SIZE_MAX {
        return Err(E2BIG);
    }
    let mut v = alloc::vec![0u8; size as usize];
    uaccess::read_bytes(value, &mut v)?;
    let (node, r) = node_path(t)?;
    if n == crate::task::cred::XATTR_NAME_CAPS {
        crate::task::cred::check_caps_xattr(&v)?;
    }
    super::fs::deny_ro_via(&node, &r)?;
    check_access(&*node, &n, perm::MAY_WRITE)?;
    if crate::fs::acl::is_acl(&n) && node.posix_acl() {
        crate::fs::acl::set(&*node, &n, &v)?;
    } else {
        node.xattr_set(&n, &v, flags)?;
    }
    super::fs::notify(&node, &r, crate::inotify::IN_ATTRIB);
    Ok(0)
}

pub fn sys_getxattr(t: Target, n: u64, value: u64, size: u64) -> KResult<u64> {
    let n = name(n)?;
    let node = node(t)?;
    check_access(&*node, &n, perm::MAY_READ)?;
    let mut v = if crate::fs::acl::is_acl(&n) && node.posix_acl() {
        crate::fs::acl::get(&*node, &n)?
    } else {
        node.xattr_get(&n)?
    };
    if n == crate::task::cred::XATTR_NAME_CAPS {
        v = crate::task::cred::read_caps_xattr(v);
    }
    if size != 0 {
        if (size as usize) < v.len() {
            return Err(ERANGE);
        }
        uaccess::write_bytes(value, &v)?;
    }
    Ok(v.len() as u64)
}

pub fn sys_listxattr(t: Target, list: u64, size: u64) -> KResult<u64> {
    let names = match node(t)?.xattr_list() {
        Ok(n) => n,
        Err(EOPNOTSUPP) => Vec::new(),
        Err(e) => return Err(e),
    };
    let mut b = Vec::new();
    let trusted = trusted_visible();
    for n in names {
        if !trusted && n.starts_with("trusted.") {
            continue;
        }
        b.extend_from_slice(n.as_bytes());
        b.push(0);
    }
    if size != 0 {
        if (size as usize) < b.len() {
            return Err(ERANGE);
        }
        uaccess::write_bytes(list, &b)?;
    }
    Ok(b.len() as u64)
}

pub fn sys_removexattr(t: Target, n: u64) -> KResult<u64> {
    let n = name(n)?;
    let (node, r) = node_path(t)?;
    super::fs::deny_ro_via(&node, &r)?;
    check_access(&*node, &n, perm::MAY_WRITE)?;
    if crate::fs::acl::is_acl(&n) && node.posix_acl() {
        perm::owner(&*node)?;
    }
    node.xattr_remove(&n)?;
    super::fs::notify(&node, &r, crate::inotify::IN_ATTRIB);
    Ok(0)
}

/// Native struct xattr_args has a 64-bit pointer and two 32-bit fields.
/// As with copy_struct_from_user, only zero-filled extensions are valid.
fn xattr_args(addr: u64, size: u64) -> KResult<(u64, u64, u32)> {
    if size < 16 {
        return Err(EINVAL);
    }
    if size > 4096 {
        return Err(E2BIG);
    }
    let bytes = uaccess::read_vec(addr, size as usize)?;
    if bytes[16..].iter().any(|&v| v != 0) {
        return Err(E2BIG);
    }
    Ok((
        u64::from_le_bytes(bytes[..8].try_into().unwrap()),
        u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as u64,
        u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
    ))
}

pub fn sys_xattrat(nr: u64, a: [u64; 6]) -> KResult<u64> {
    let flags = a[2] as u32;
    let check = || {
        if flags & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW) != 0 {
            Err(EINVAL)
        } else {
            Ok(Target::At(a[0] as i32, a[1], flags))
        }
    };
    // setxattrat and getxattrat read struct xattr_args before the flags.
    match nr {
        463 => {
            let (value, size, opts) = xattr_args(a[4], a[5])?;
            sys_setxattr(check()?, a[3], value, size, opts)
        }
        464 => {
            let (value, size, opts) = xattr_args(a[4], a[5])?;
            if opts != 0 {
                return Err(EINVAL);
            }
            sys_getxattr(check()?, a[3], value, size)
        }
        465 => sys_listxattr(check()?, a[3], a[4]),
        466 => sys_removexattr(check()?, a[3]),
        _ => Err(ENOSYS),
    }
}
