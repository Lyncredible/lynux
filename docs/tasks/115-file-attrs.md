# 115: Generic file ioctls, inode flags, statfs types

- [x] The ioctls every file has (`syscall/fileioctl.rs`): FIGETBSZ,
  FIOQSIZE, FIBMAP, FIFREEZE/FITHAW's and FS_IOC_FIEMAP's errors,
  FS_IOC_GETFSUUID; any ioctl on an O_PATH descriptor is EBADF; the
  /dev/random ioctls; EPIOCSPARAMS and EPIOCGPARAMS; landlock exempts the
  filesystem UUID and sysfs path. Directories on tmpfs, and everything on
  ramfs, take 0 blocks. Test: `fileioctl` (Linux output).
- [x] Inode flags on tmpfs and memfds (`fs/attr.rs`): FS_IOC_GETFLAGS,
  SETFLAGS, FSGETXATTR, FSSETXATTR, file_getattr, file_setattr, statx's
  attributes; immutable and append-only enforced in the generic layer;
  nodump and noatime inherited. utime() refuses read-only mounts. Test:
  `inodeflags` (Linux output).
- [x] The same on ext: flags on disk enforced, kept and inherited; writes
  through descriptors from before a file became immutable fail too. Test:
  `inodeflags-ext4` (Linux output).
- [ ] ext: changing the extents flag doesn't convert the file (EOPNOTSUPP,
  as Linux where it can't); SYNC, DIRSYNC, JOURNAL_DATA and DAX are kept
  without effect; project ids are refused.
- [ ] ext4: FIEMAP, FIFREEZE and FITHAW.
- [x] statfs types of every filesystem, pipes, sockets and anonymous inodes;
  st_blksize (1024 on proc and devpts); directory sizes. Test: `statfs`.
- [x] Fixed device numbers don't clash with the ones handed out.
- [ ] Not there to mount: securityfs, debugfs, tracefs, bpf, configfs,
  fusectl, pstore, hugetlbfs. A MFD_HUGETLB memfd reports tmpfs's type.
