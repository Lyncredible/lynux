# 116: Access times and per-mount flags

- [x] Reads, mmap, sendfile, splice, copy_file_range, getdents, readlink,
  following a symlink and exec update the access time on tmpfs and ext by
  the relatime rule; O_NOATIME, a read-only mount and ext's noatime inode
  flag prevent it. Tests: `atime`, `atime-ext4` (match Linux).
- [x] An open FIFO has its file's attributes (fstat, fchmod, fchown, times);
  writing to it updates the file's mtime.
- [x] Mounts keep nosuid, nodev, noexec, noatime, nodiratime, strictatime
  and nosymfollow, from mount(2), remount, fsmount and mount_setattr. They
  are enforced, shown in /proc/mounts, mountinfo, statfs and statmount,
  copied by binds, and locked in a less privileged user namespace, on copies
  too. Lookups and open files know their mount (`Resolved::mnt`,
  `File::mnt`), whatever the root is by then. Tests: `mntflags`, `mntlocks`
  (match Linux).
- [ ] The root mount can't be remounted; proc and sysfs never allow exec on
  Linux (SB_I_NOEXEC); MS_REC and AT_RECURSIVE change one mount.
- [ ] Creating a file needs the caller's IDs mapped in the filesystem's user
  namespace (EOVERFLOW).
- [ ] A copy with MS_REC or AT_RECURSIVE has no submounts yet; read-only
  checks (EROFS) still go by the path under the caller's root.
- [ ] Terminals update their inode's times (at most every 8 seconds).
- [ ] tmpfs's noatime inode flag (kept by task 115) does not prevent it yet.
