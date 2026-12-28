//! The ioctls every file has (Linux do_vfs_ioctl), apart from the
//! descriptor and I/O mode ones of sys_ioctl.
use crate::errno::*;
use crate::fd::File;
use crate::fs::{Kind, attr};
use crate::sync::SpinLock;
use crate::task::cred::{CAP_SYS_ADMIN, CAP_SYS_RAWIO, capable};
use crate::uaccess;
use alloc::collections::BTreeMap;

pub const FIBMAP: u32 = 1;
const FIGETBSZ: u32 = 2;
const FIOQSIZE: u32 = 0x5460;
const FIFREEZE: u32 = 0xc004_5877;
const FITHAW: u32 = 0xc004_5878;
const FS_IOC_FIEMAP: u32 = 0xc020_660b;
const FS_IOC_GETFSUUID: u32 = 0x8011_1500;
const FS_IOC_GETFLAGS: u32 = 0x8008_6601;
const FS_IOC_SETFLAGS: u32 = 0x4008_6602;
const FS_IOC_FSGETXATTR: u32 = 0x801c_581f;
const FS_IOC_FSSETXATTR: u32 = 0x401c_5820;
const FS_IOC_GETFSSYSFSPATH: u32 = 0x8081_1501;

/// None: left to the file's own ioctl.
pub fn ioctl(f: &File, cmd: u32, arg: u64) -> Option<KResult<u64>> {
    let kind = || {
        let m = f.node.stat().mode;
        // Anonymous inodes have no type.
        (m & 0o170000 != 0).then(|| Kind::from_mode(m))
    };
    Some(match cmd {
        FIBMAP if kind() == Some(Kind::File) => fibmap(f, arg),
        FIGETBSZ => {
            let s = super::mount::statfs_of(&f.node);
            // PROC_SUPER_MAGIC: statfs reports a page, the superblock 1024.
            let bs = if s.magic == 0x9fa0 { 1024 } else { s.bsize };
            uaccess::write::<i32>(arg, bs as i32).map(|_| 0)
        }
        FIOQSIZE => match kind() {
            Some(Kind::File | Kind::Dir | Kind::Symlink) => {
                // inode_get_bytes: ramfs keeps no i_blocks, though its stat
                // counts the cached pages.
                let st = f.node.stat();
                let q = if crate::fs::tmpfs::ramfs_mode(st.dev).is_some() {
                    0
                } else {
                    st.blocks * 512
                };
                uaccess::write::<u64>(arg, q).map(|_| 0)
            }
            _ => Err(ENOTTY),
        },
        // No filesystem here can be frozen, so none is.
        FIFREEZE | FITHAW if !capable(CAP_SYS_ADMIN) => Err(EPERM),
        FIFREEZE => Err(EOPNOTSUPP),
        FITHAW => Err(EINVAL),
        FS_IOC_FIEMAP => Err(EOPNOTSUPP),
        FS_IOC_GETFSUUID => match uuid(f) {
            Some(u) => {
                let mut b = [16u8; 17];
                b[1..].copy_from_slice(&u);
                uaccess::write_bytes(arg, &b).map(|_| 0)
            }
            None => Err(ENOTTY),
        },
        FS_IOC_GETFSSYSFSPATH => Err(ENOTTY),
        // On other files, the file's own ioctl answers.
        FS_IOC_GETFLAGS | FS_IOC_SETFLAGS | FS_IOC_FSGETXATTR | FS_IOC_FSSETXATTR
            if f.node.has_fileattr() =>
        {
            fileattr(f, cmd, arg).map(|_| 0)
        }
        _ => return None,
    })
}

fn fileattr(f: &File, cmd: u32, arg: u64) -> KResult<()> {
    let n = &f.node;
    let want_write = || super::fs::deny_ro(&f.cur_path());
    match cmd {
        FS_IOC_GETFLAGS => uaccess::write::<u32>(arg, n.inode_flags()),
        FS_IOC_SETFLAGS => {
            let flags = uaccess::read::<u32>(arg)?;
            want_write()?;
            attr::set_flags(&**n, flags)
        }
        FS_IOC_FSGETXATTR => {
            uaccess::write::<[u32; 7]>(arg, [attr::xflags(&**n), 0, 0, 0, 0, 0, 0])
        }
        _ => {
            let [xflags, extsize, _, projid, cowextsize, ..]: [u32; 7] = uaccess::read(arg)?;
            if !attr::xflags_known(xflags as u64) {
                return Err(EOPNOTSUPP);
            }
            want_write()?;
            let a = attr::Xattr {
                xflags,
                extsize,
                projid,
                cowextsize,
            };
            attr::set_xattr(&**n, &a)
        }
    }
}

/// ioctl_fibmap: the block number is written back, as 0, even on failure
/// of the lookup.
fn fibmap(f: &File, arg: u64) -> KResult<u64> {
    if !capable(CAP_SYS_RAWIO) {
        return Err(EPERM);
    }
    if uaccess::read::<i32>(arg)? < 0 {
        return Err(EINVAL);
    }
    match f.node.ioctl(FIBMAP, arg) {
        // The filesystem has no such mapping.
        Err(ENOTTY) => {
            uaccess::write::<i32>(arg, 0)?;
            Err(EINVAL)
        }
        r => r,
    }
}

/// The filesystem's UUID: ext's own, a random one per tmpfs, sysfs, devtmpfs
/// and cgroup2 instance (shmem_fill_super, kernfs_get_tree), none elsewhere.
fn uuid(f: &File) -> Option<[u8; 16]> {
    let dev = f.node.stat().dev;
    if let Some(u) = crate::fs::ext2::uuid(dev) {
        return Some(u);
    }
    // Below the mounted ones: memfds' tmpfs, then pipefs, sockfs and
    // anonymous inodes.
    const MEMFD_DEV: u64 = 1;
    const FIRST_DEV: u64 = 0x10;
    let magic = super::mount::statfs_of(&f.node).magic;
    if dev < FIRST_DEV && dev != MEMFD_DEV
        || !matches!(magic, 0x0102_1994 | 0x6265_6572 | 0x6367_7270)
    {
        return None;
    }
    static UUIDS: SpinLock<BTreeMap<u64, [u8; 16]>> = SpinLock::new(BTreeMap::new());
    Some(*UUIDS.lock().entry(dev).or_insert_with(|| {
        let mut u = [0u8; 16];
        crate::dev::fill_random(&mut u);
        u[6] = u[6] & 0x0f | 0x40;
        u[8] = u[8] & 0x3f | 0x80;
        u
    }))
}
