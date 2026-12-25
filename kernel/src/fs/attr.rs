//! Inode flags as the FS_IOC_*FLAGS and FS_IOC_FS*XATTR ioctls and
//! file_getattr and file_setattr give them (Linux fs/file_attr.c), and
//! what immutable and append-only files refuse.
use super::{Kind, Node, perm};
use crate::errno::*;

pub const SYNC_FL: u32 = 0x8;
pub const IMMUTABLE_FL: u32 = 0x10;
pub const APPEND_FL: u32 = 0x20;
pub const NODUMP_FL: u32 = 0x40;
pub const NOATIME_FL: u32 = 0x80;
const VERITY_FL: u32 = 0x10_0000;
const DAX_FL: u32 = 0x200_0000;
const PROJINHERIT_FL: u32 = 0x2000_0000;

const X_EXTSIZE: u32 = 0x800;
const X_EXTSZINHERIT: u32 = 0x1000;
const X_COWEXTSIZE: u32 = 0x1_0000;
/// PREALLOC, VERITY and HASATTR: ignored when set (FS_XFLAG_RDONLY_MASK).
const X_RDONLY: u32 = 0x8002_0002;
/// FS_XFLAGS_MASK.
const X_ALL: u32 = 0x8003_fffb;

/// The flags both forms have: (FS_*_FL, FS_XFLAG_*).
const COMMON: [(u32, u32); 8] = [
    (SYNC_FL, 0x20),
    (IMMUTABLE_FL, 0x8),
    (APPEND_FL, 0x10),
    (NODUMP_FL, 0x80),
    (NOATIME_FL, 0x40),
    (DAX_FL, 0x8000),
    (VERITY_FL, 0x2_0000),
    (PROJINHERIT_FL, 0x200),
];

/// struct fsxattr's and file_attr's fields that can be set.
pub struct Xattr {
    pub xflags: u32,
    pub extsize: u32,
    pub projid: u32,
    pub cowextsize: u32,
}

pub fn xflags(n: &dyn Node) -> u32 {
    let f = n.inode_flags();
    COMMON
        .iter()
        .filter(|(fl, _)| f & fl != 0)
        .map(|(_, x)| x)
        .sum()
}

/// Whether every bit is a flag some filesystem has.
pub fn xflags_known(x: u64) -> bool {
    x & !(X_ALL as u64) == 0
}

/// vfs_fileattr_set with FS_*_FL flags.
pub fn set_flags(n: &dyn Node, flags: u32) -> KResult<()> {
    perm::owner(n)?;
    let guarded = IMMUTABLE_FL | APPEND_FL;
    if (flags ^ n.inode_flags()) & guarded != 0
        && !crate::task::cred::capable(crate::task::cred::CAP_LINUX_IMMUTABLE)
    {
        return Err(EPERM);
    }
    n.set_inode_flags(flags)
}

/// vfs_fileattr_set with the FS_XFLAG_* form. Extent sizes and project ids
/// are kept by no filesystem here: tmpfs refuses both (and flags only this
/// form has), ext only project ids.
pub fn set_xattr(n: &dyn Node, a: &Xattr) -> KResult<()> {
    perm::owner(n)?;
    let mut x = a.xflags & !X_RDONLY;
    let old = n.inode_flags();
    let common: u32 = COMMON.iter().map(|(fl, _)| fl).sum();
    let new = old & !common
        | COMMON
            .iter()
            .filter(|(_, xf)| x & xf != 0)
            .map(|(fl, _)| fl)
            .sum::<u32>();
    if (new ^ old) & (IMMUTABLE_FL | APPEND_FL) != 0
        && !crate::task::cred::capable(crate::task::cred::CAP_LINUX_IMMUTABLE)
    {
        return Err(EPERM);
    }
    let kind = n.kind();
    if x & X_EXTSIZE != 0 && kind != Kind::File || x & X_EXTSZINHERIT != 0 && kind != Kind::Dir {
        return Err(EINVAL);
    }
    if a.extsize == 0 {
        x &= !(X_EXTSIZE | X_EXTSZINHERIT);
    }
    if a.cowextsize == 0 {
        x &= !X_COWEXTSIZE;
    }
    let known: u32 = COMMON.iter().map(|(_, xf)| xf).sum();
    let sized = x & !known != 0 || a.extsize != 0 || a.cowextsize != 0;
    if a.projid != 0 || sized && !n.ignores_extsize() {
        return Err(EOPNOTSUPP);
    }
    n.set_inode_flags(new)
}

pub fn immutable(n: &dyn Node) -> bool {
    n.inode_flags() & IMMUTABLE_FL != 0
}

pub fn append_only(n: &dyn Node) -> bool {
    n.inode_flags() & APPEND_FL != 0
}

/// EPERM on an append-only file.
pub fn deny_append(n: &dyn Node) -> KResult<()> {
    if append_only(n) { Err(EPERM) } else { Ok(()) }
}

/// EPERM on an immutable or append-only file: changes of mode, owner,
/// chosen times and attributes, new links, removal.
pub fn deny_change(n: &dyn Node) -> KResult<()> {
    if n.inode_flags() & (IMMUTABLE_FL | APPEND_FL) != 0 {
        Err(EPERM)
    } else {
        Ok(())
    }
}
