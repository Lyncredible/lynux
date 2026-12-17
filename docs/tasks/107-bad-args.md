# 107. Syscalls with bad arguments fail as Linux

A probe calls every syscall number with all arguments set to -1 and
compares the result with Ubuntu's 7.0 kernel. The set of numbers that give
ENOSYS already matches exactly. This task tracks the rest.

- [x] brk(-1), or any address past the top of user space, wrapped to 0
  and freed the whole heap, so the caller crashed. It now fails and
  returns the current break, as Linux (brkrange test).
- [x] Errno order: when several arguments are bad, return the error Linux
  checks first (for example EINVAL for bad flags before EFAULT or EBADF).
  All 461 syscalls now match Linux with every argument -1 (badargs test,
  which embeds the table recorded on Linux).
- [x] Calls that succeed on Lynux but fail on Linux with these arguments
  (msync, setitimer, timer_settime, close_range).
- [x] Real bugs the sweep found along the way, each checked in badargs:
  - timer_gettime, timer_settime and timer_delete on id -1 reached the
    internal ITIMER_REAL timer, so they changed alarm().
  - close_range ignored unknown flags and first > last, and
    CLOSE_RANGE_UNSHARE did not unshare the table.
  - pwritev and preadv with offset -1 used the file position (that is
    pwritev2's meaning); they now fail with EINVAL.
  - renameat2 ignored RENAME_WHITEOUT; it now leaves a 0:0 character
    device, and rejects WHITEOUT or NOREPLACE with EXCHANGE.
  - epoll_pwait ignored sigsetsize, and epoll_ctl allowed an epoll fd to
    watch itself.
  - getrandom ignored its flags and stopped at 1 MiB.
  - flock with LOCK_MAND failed; Linux ignores it and returns 0.
  - fsconfig, statx, fstatat, unlinkat, linkat, fchownat, dup3, flock,
    inotify_add_watch and io_uring_register now check flags before the
    fd or path, as Linux.
- [ ] Other argument values (0, small numbers, huge sizes) are not swept
  yet.

CPU-time timers (ITIMER_VIRTUAL, ITIMER_PROF and the process and thread
CPU clocks for timer_create) are task 108.
