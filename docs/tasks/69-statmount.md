# 69 Mount inspection: statmount and listmount

- [x] Monotonic unique 64-bit mount IDs per mount and per mount namespace
  (`Mount::id`, `MntNs::root_id`, `path::mount_entries()`).
- [x] `listmount(2)` (458): lists mounts under `LSMT_ROOT` or a specific
  mount ID, supports `LISTMOUNT_REVERSE` and `req.param` pagination,
  validates `struct mnt_id_req` size/flags (`EINVAL`, `E2BIG`, `ENOENT`).
- [x] `statmount(2)` (457): populates Linux's 512-byte `struct statmount` +
  NUL-terminated `str[]` table for `STATMOUNT_SB_BASIC`, `STATMOUNT_MNT_BASIC`,
  `STATMOUNT_MNT_ROOT`, `STATMOUNT_MNT_POINT`, `STATMOUNT_FS_TYPE`,
  `STATMOUNT_MNT_NS_ID`, `STATMOUNT_SB_SOURCE`, `STATMOUNT_SUPPORTED_MASK`,
  `STATMOUNT_BY_FD` (`EINVAL` on non-mounted fds like pipes), and returns
  `EOVERFLOW` when `bufsize` is too small.
- [x] Bind mounts (mount --bind, open_tree clone) report the source mount's
  device and filesystem type, and the bound directory as mountinfo's root
  field and `STATMOUNT_MNT_ROOT` (findmnt shows `tmpfs[/sub]`); statfs on
  /proc reports PROC_SUPER_MAGIC with zero counts (mountcli test).
- [x] Filesystem options in /proc/mounts and mountinfo (tmpfs `inode64`,
  size/mode/uid/gid when not default, tasks 104; proc `hidepid=`, task
  106).
- [x] mountinfo's major:minor is the device stat(2) gives the mount's
  root, as statmount reports it (it showed 0:0 for /, /proc and /sys,
  whose mount records carry no device). Test `proc` checks / and /proc.
- [x] Unique mount ids lie above MNT_UNIQUE_ID_OFFSET (2^31), as Linux:
  listmount, statmount, STATX_MNT_ID_UNIQUE and AT_HANDLE_MNT_ID_UNIQUE
  give them; mountinfo and statmount's old fields keep the small ids.
  Ids at or below the offset are EINVAL, unknown ones ENOENT; listmount
  lists in id order and pages from any id (test `mntuniq`, output as
  Linux 7.0's).
- [x] Another mount namespace, named by `mnt_ns_id` or an nsfs fd in
  `mnt_ns_fd` (not both: EINVAL; a non-mount fd: EINVAL; an unknown id:
  ENOENT). By id, one not the caller's needs CAP_SYS_ADMIN over it
  (listmount: ENOENT, statmount: EPERM); by fd, none (test `mntnsid`,
  output as Linux 7.0's). STATMOUNT_BY_FD with a namespace id is
  EINVAL.

Compare `tools/linux-ref.sh build/user/bin/statmount build/rootfs-base.cpio`
with `python3 tests/run.py -k statmount`.
