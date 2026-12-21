# 113 ramfs

Linux's ramfs: tmpfs nodes without size or inode limits.

- [x] `mount -t ramfs`: root owned by the mounter, `mode=` (default 0755),
  other options ignored, bad mode EINVAL; mountable in a user namespace.
- [x] statfs as `simple_statfs` (RAMFS_MAGIC, no counts); `mode=` shown
  only when not 0755; listed in /proc/filesystems and sysfs(2).
- [x] `tests/scripts/ramfs.sh`, compared with Linux by `make test-abi`.
