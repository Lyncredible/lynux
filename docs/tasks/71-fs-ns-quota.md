# 71 Extended mount/file/namespace and quota syscalls

- [x] `open_tree_attr(2)` (467): validates `struct mount_attr` size/fields,
  rejects attribute changes on non-cloned mounts (`EBUSY`), atomically
  applies `MOUNT_ATTR_RDONLY`/`MOUNT_ATTR_NOSUID` on detached cloned trees.
- [x] `file_getattr(2)` (468) and `file_setattr(2)` (469): validates
  `struct file_attr` size (>= 24, <= 4096) and `AT_*` flags, resolves path
  or `AT_EMPTY_PATH` fd.
- [x] `listns(2)` (470): lists caller's visible namespace IDs with `ns_type`
  filtering, `user_ns_id` (`LISTNS_CURRENT_USER`) filtering, and `ns_id`
  pagination.
- [x] `quotactl(2)` (179) and `quotactl_fd(2)` (443): validates quota type
  (`EINVAL`), supports `Q_SYNC` with `NULL`, checks target block device
  (`ENOENT`/`ENOTBLK`) and fd (`EBADF`), returns `ENOSYS` when quotas are
  not enabled.

Compare `tools/linux-ref.sh build/user/bin/fsnsquota build/rootfs-base.cpio`
with `python3 tests/run.py -k fsnsquota`.
