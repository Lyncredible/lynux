//! Extended attribute syscalls (setxattr .. fremovexattr, 188-199).
use super::fs::{AT_FDCWD, file, lookup_at};
use crate::errno::*;
use crate::fs::{Kind, Node};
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
}

fn node(t: Target) -> KResult<Arc<dyn Node>> {
    Ok(node_path(t)?.0)
}

/// The node and, for a path, the entry it was reached through (inotify).
fn node_path(t: Target) -> KResult<(Arc<dyn Node>, super::fs::Via)> {
    match t {
        Target::Path(p, follow) => {
            let s = uaccess::read_cstr(p, 4096)?;
            let r = lookup_at(AT_FDCWD, &s, follow)?;
            Ok((r.node.clone(), super::fs::Via::Entry(r)))
        }
        Target::Fd(fd) => {
            let f = file(fd)?;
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
    // user.* only on regular files and directories (as Linux).
    if n.starts_with("user.") && !matches!(node.kind(), Kind::File | Kind::Dir) {
        return Err(EPERM);
    }
    node.xattr_set(&n, &v, flags)?;
    super::fs::notify(&node, &r, crate::inotify::IN_ATTRIB);
    Ok(0)
}

pub fn sys_getxattr(t: Target, n: u64, value: u64, size: u64) -> KResult<u64> {
    let n = name(n)?;
    let v = node(t)?.xattr_get(&n)?;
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
    for n in names {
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
    node.xattr_remove(&n)?;
    super::fs::notify(&node, &r, crate::inotify::IN_ATTRIB);
    Ok(0)
}
