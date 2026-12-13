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
- [ ] `AT_HANDLE_CONNECTABLE` parent encoding (`FILEID_INO32_GEN_PARENT`).

Compare `tools/linux-ref.sh build/user/bin/fhandle` with
`python3 tests/run.py -k fhandle`.
