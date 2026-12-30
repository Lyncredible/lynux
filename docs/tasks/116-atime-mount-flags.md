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
- [x] `..` from a mount's root goes by the mount it was reached through:
  to where that one is attached, or nowhere once unmounted. Test: `dotdot`
  (matches Linux). proc, cgroup and devpts directories know their real
  parents. Test: `pseudodd` (matches Linux).
- [x] The root mount is remounted like any other, from a `ro` boot too. Tests:
  `rootmnt` (matches Linux), `diskroot-ro`.
- [x] Procfs and sysfs deny execution and executable mappings even without
  MS_NOEXEC (SB_I_NOEXEC). Ordinary attributes reject mmap with ENODEV,
  while proc_reg_mmap without a handler returns EIO. Test `pseudomap`
  checks access, exec, mmap and the target of /proc/self/exe on Linux 7.0.
- [ ] MS_REC and AT_RECURSIVE change only one mount.
- [x] Creating a file needs the caller's IDs mapped in the filesystem's user
  namespace (EOVERFLOW), and what exists is EEXIST before EROFS. O_TMPFILE is
  EROFS on a read-only mount. Tests: `idmapfs`, `idmapord` (match Linux).
- [x] Nothing is made in or moved to a removed directory (ENOENT). Test:
  `deaddir` (matches Linux), which also moves indexed ext4 directories.
- [ ] A mount covers its directory in every mount that shows it, where on
  Linux only in its parent. So copies need no submounts (MS_REC,
  AT_RECURSIVE), but binds can form a loop, and a copy shows what a locked
  mount covers once pivot_root drops that mount.
- [ ] Read-only checks (EROFS) go by the path under the caller's root;
  remount of a covered mount changes the one on top.
- [ ] Terminals update their inode's times (at most every 8 seconds).
- [x] A dead process gives up its namespaces but the user and PID ones before
  it is reaped; `/proc/PID/mounts` stays with the namespace it was opened in;
  contexts keep their filesystem alive; fspick needs a mount's root
  (`nsexit`).
- [ ] A tracer hears of an exit before the root, working directory and
  namespaces go (Linux: after). A zombie's `/proc/PID/net` lists `.` and `..`
  (Linux: nothing).
- [ ] An ext filesystem mounted ro without a type: Linux skips the unknown
  ro_compat features when it picks one.
- [ ] ext: a ro boot leaves the orphan list alone (Linux cleans it), also when
  remounted rw later.
- [x] Remounting tmpfs read-only fails with EBUSY until its last removed
  inode is released. A bind may still become read-only. Test `mntunlinked`
  checks hard links, O_PATH, replacement, an outstanding mapping, and that
  a failed fsconfig reconfigure leaves the size and flags unchanged.
