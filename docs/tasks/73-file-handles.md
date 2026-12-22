# 73 File handles: name_to_handle_at, open_by_handle_at

- [x] Export operations: tmpfs (shmem: type 1, generation + 64-bit inode,
  random generation per inode; stale once unlinked) and ext2/3/4
  (`FILEID_INO32_GEN`: inode + generation; in-use and generation checks).
  Other filesystems (proc, sysfs, ...) have none: `EOPNOTSUPP`.
- [x] `name_to_handle_at(2)` (303): flags (`AT_SYMLINK_FOLLOW`,
  `AT_EMPTY_PATH`, `AT_HANDLE_FID`, `AT_HANDLE_MNT_ID_UNIQUE`,
  `AT_HANDLE_CONNECTABLE`), `MAX_HANDLE_SZ`, `EOVERFLOW` with the needed
  size and `FILEID_INVALID`, mount ID as in `/proc/pid/mountinfo`.
- [x] `open_by_handle_at(2)` (304): decodes on `mountdirfd`'s mount
  (`ESTALE` on another superblock), opens with the usual checks.
- [x] `/proc/pid/mountinfo`: mount IDs and parent IDs shared with
  statmount(2) and name_to_handle_at(2).
- [x] `AT_HANDLE_CONNECTABLE`: on ext2/3/4 a non-directory's handle also
  names its parent as walked (`FILEID_INO32_GEN_PARENT`, 16 bytes); the
  type carries `FILEID_IS_CONNECTABLE` (and `FILEID_IS_DIR` for a
  directory). `EINVAL` with `AT_HANDLE_FID` or `AT_EMPTY_PATH`;
  `EOPNOTSUPP` where there is no `fh_to_parent` (tmpfs). Decoding accepts
  only those user flags (`EINVAL`), and a directory-marked handle must
  name a directory (`ESTALE`). Test `fhconn` (ext4 disk; output as Linux
  7.0's, `LYNUX_REF_DISK` for the reference).

Compare `tools/linux-ref.sh build/user/bin/fhandle` with
`python3 tests/run.py -k fhandle`.
