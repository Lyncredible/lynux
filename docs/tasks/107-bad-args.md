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
- [x] All arguments 0: all 460 syscalls match Linux too (badargs). Fixed
  on the way:
  - fchmod, fchown and futimes on an open terminal, /dev/null or other
    device fd failed with EPERM; they now change the device's inode.
  - /dev/console is mode 0600, as Linux's devtmpfs makes it.
  - futimesat and utimensat with a null path work on the dirfd, check the
    times before the path, and two UTIME_OMITs skip the lookup.
  - getrlimit and setrlimit with a null pointer are EFAULT; quotactl with
    no device is ENODEV; sched_getparam with a null pointer is EINVAL.
  - setns on an fd that is neither a namespace nor a pidfd is EINVAL;
    finit_module on a non-regular file is EINVAL.
  - process_vm_readv and process_vm_writev with empty iovecs return 0
    before looking up the pid; sendfile from a tty into a file is EINVAL.
  - socketpair stores the fd numbers (EFAULT) before checking the family.
- [x] All six arguments 1: every syscall but ustat matches Linux (459;
  whether device 0:1 exists for ustat depends on the machine). Fixed:
  - shmctl(IPC_SET) reads the new values (EFAULT) before the id lookup.
  - connect finds the fd (EBADF), then copies the address (EINVAL,
    EFAULT), then wants a socket (ENOTSOCK); accept4 checks its flags
    between the fd and the socket check.
  - clock_settime refuses a clock that can't be set before reading the
    time; splice takes a zero length first and reads its offsets before
    anything else; faccessat2 checks its flags with the mode.
  - pidfd_send_signal takes PIDFD_SIGNAL_THREAD, _THREAD_GROUP or
    _PROCESS_GROUP (one at most) and PIDFD_SELF_THREAD and
    PIDFD_SELF_THREAD_GROUP, checks the fd before the signal, and
    copies and checks a given siginfo.
  - SysV IPC ids run 0, 1, 2 as Linux hands them out (cyclic indexes,
    the sequence part moving only when they wrap); every new object
    moved the sequence on, giving 0, 32769, 65538.
- [ ] Other argument values (huge sizes, valid pointers with garbage)
  are not swept yet.

CPU-time timers (ITIMER_VIRTUAL, ITIMER_PROF and the process and thread
CPU clocks for timer_create) are task 108.
