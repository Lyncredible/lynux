# 76 /proc/PID/fdinfo, statx mount fields, open file flags

- [x] `/proc/PID/fdinfo/N`: `pos`, `flags` (O_CLOEXEC from the
  descriptor), `mnt_id`, `ino`, then per type: eventfd (count, id,
  semaphore), signalfd (sigmask), timerfd (clockid, ticks, settime flags,
  it_value, it_interval), epoll (`tfd:` lines in (file, fd) order, with
  EPOLLERR|EPOLLHUP), inotify (watches with file handles), pidfd (Pid,
  NSpid; -1 once reaped), unix sockets (`scm_fds`).
- [x] statx: STATX_MNT_ID (or STATX_MNT_ID_UNIQUE on request), the same
  ID as mountinfo; STATX_ATTR_MOUNT_ROOT; Linux's attributes_mask per
  filesystem; on tmpfs, mtime/ctime only when requested (multigrain
  timestamps). Files without a path (pipes, sockets, anon inodes, memfd)
  are on internal mounts, one ID per st_dev, never in mountinfo.
- [x] Open files keep Linux's flags (F_GETFL, fdinfo): O_LARGEFILE added,
  O_CREAT/O_EXCL/O_NOCTTY/O_TRUNC dropped, O_TMPFILE kept; memfd O_RDWR |
  O_LARGEFILE.
- [x] `lock:` lines for flock, POSIX and OFD locks and leases.
- [x] fanotify (group flags; inode, mount and filesystem marks newest
  first, with inode fids) and userfaultfd (pending, total, API) extras
  (test `fdinfox`, output as Linux 7.0's). Lynux lists only the
  userfaultfd ioctls it has, and keys mount marks by superblock, so a
  second mount of one filesystem shares the first's mark.
- [x] STATX_BTIME, on request only: tmpfs creation times (not sysfs or
  ramfs), ext4 `i_crtime` where the inode has room (written on create).
  Tests `statxbtime` (output as Linux 7.0's) and `ext4-edge` (the host
  reads the crtime back with debugfs).

Test: `fdinfo` (identical to Linux; IDs checked against statx, fstat and
mountinfo). Ad hoc: `tools/lynux-run.sh BIN` vs `tools/linux-ref.sh BIN`.
