# 116: Access times and per-mount flags

- [x] Reads, mmap, sendfile, splice, copy_file_range, getdents, readlink,
  following a symlink and exec update the access time on tmpfs and ext by
  the relatime rule; O_NOATIME, a read-only mount and ext's noatime inode
  flag prevent it. Tests: `atime`, `atime-ext4` (match Linux).
- [x] An open FIFO has its file's attributes (fstat, fchmod, fchown, times);
  writing to it updates the file's mtime.
- [ ] Mounts keep only `ro` and `nosuid`: noatime, nodiratime, strictatime,
  nodev, noexec and nosymfollow are accepted and forgotten, in mount(2),
  mount_setattr and /proc/mounts alike.
- [ ] Terminals update their inode's times (at most every 8 seconds).
- [ ] tmpfs's noatime inode flag (kept by task 115) does not prevent it yet.
