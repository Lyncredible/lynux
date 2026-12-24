# 115: Generic file ioctls, inode flags, statfs types

- [x] The ioctls every file has (`syscall/fileioctl.rs`): FIGETBSZ,
  FIOQSIZE, FIBMAP, FIFREEZE/FITHAW's and FS_IOC_FIEMAP's errors,
  FS_IOC_GETFSUUID; any ioctl on an O_PATH descriptor is EBADF; the
  /dev/random ioctls; EPIOCSPARAMS and EPIOCGPARAMS; landlock exempts the
  filesystem UUID and sysfs path. Directories on tmpfs, and everything on
  ramfs, take 0 blocks. Test: `fileioctl` (Linux output).
- [ ] Inode flags on tmpfs, ext and memfd: FS_IOC_GETFLAGS, SETFLAGS,
  FSGETXATTR, FSSETXATTR, and immutable and append-only enforced.
  file_getattr gives zeros and file_setattr succeeds without effect.
- [ ] ext4: FIEMAP, FIFREEZE and FITHAW.
- [ ] statfs falls back to tmpfs's type and counts for every node without
  its own (sysfs; to check: pipes, sockets, anonymous inodes).
- [ ] Fixed device numbers (mqueue 0x13, devpts 0x1d, cgroup 0x1e) lie in
  the range `tmpfs::new_dev` hands out from 0x10, so st_dev can clash.
- [ ] st_blksize is always 4096 (Linux: 1024 on proc).
