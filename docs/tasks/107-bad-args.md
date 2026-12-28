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
- [x] Random numbers come from ChaCha20 that erases its key (`kernel/src/rng.rs`), seeded
  by RDRAND and the TSC and mixed with what is written to /dev/random. Without RDRAND
  the seed is only the TSC.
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
- [x] All six arguments the address of 64 KiB of 0xff bytes (mapped at
  0x10000000): every syscall but munmap matches Linux (459; whether that
  range holds the randomized heap depends on the boot). Fixed:
  - open and openat check their flags before the path: O_DIRECTORY with
    O_CREAT is EINVAL (Lynux allowed it), __O_TMPFILE needs O_DIRECTORY,
    and O_PATH ignores both, as build_open_how.
  - mmap looks up a file mapping's fd (EBADF) before the length and type;
    mremap checks its flags, lengths and new address as
    check_mremap_params (it took any flags); madvise refuses unknown
    advice first (it took any).
  - semget checks the count against SEMMSL before the key; rt_sigqueueinfo
    and rt_tgsigqueueinfo look up the target (ESRCH) before the signal.
  - sigaltstack reads the new stack before it writes the old one (they may
    share a buffer).
  - mount copies its type and source first, a string past PATH_MAX being
    EINVAL, and checks privilege after the target lookup; add_key and
    request_key take an over-long type or description as EINVAL;
    delete_module cuts a long name instead of refusing it; init_module
    reads the whole image (EFAULT) before its header.
  - futex keeps every bit but the private and clock flags in the command,
    so stray bits are ENOSYS; pselect6 checks the timeout and the mask
    size before reading the mask.
- [x] Follow-ups from the garbage sweep's review (tests/user/mmedge.c):
  - madvise accepts MADV_COLLAPSE: a private anonymous mapping that can
    hold an aligned huge page, with a page present in each one asked for,
    succeeds; anything else is EINVAL, as Linux with transparent huge pages.
  - mount copies its data page (as far as it is readable; EFAULT only if
    its first byte is not) with the type and source, before the target
    lookup and the privilege check.
  - mremap page-aligns both lengths before checking them, and applies the
    new-address checks, overlap included, to MREMAP_DONTUNMAP alone too.
    MREMAP_DONTUNMAP now always moves and leaves the old mapping in place
    without its pages, as Linux does.
- [x] All six arguments 0x7fffffff (a 2 GiB size, INT_MAX for an int, an
  unmapped low address for a pointer): 4 calls differed, now fixed:
  - shmget with SHM_HUGETLB checks the huge page size (EINVAL unless the
    default, 2 MiB or 1 GiB) and, with no huge pages reserved, is ENOMEM
    unless SHM_NORESERVE; mmap's MAP_HUGETLB does the same.
  - sched_setparam and sched_setscheduler copy their parameters (EFAULT)
    before looking up the target; a negative policy is EINVAL first.
  - clock_nanosleep checks the clock before the time: unknown clocks are
    EINVAL, and the thread CPU clock, the raw and coarse clocks, the
    auxiliary clocks and descriptor clocks are EOPNOTSUPP. Sleeps on CPU
    clocks now wait for that clock (CPU time spent by others), and one on
    the caller's own thread clock is EINVAL.
- [x] Follow-up from the 0x7fffffff sweep's review (tests/user/mmedge.c):
  - MAP_HUGETLB and SHM_HUGETLB with no reservation map whole huge pages
    (2 MiB, or 1 GiB with MAP_HUGE_1GB) at a huge page boundary; with no
    huge pages free, every touch is SIGBUS (BUS_ADRERR), and munmap cuts
    them only at a huge page boundary. MAP_HUGE_* size bits were lost
    before, so 2 MiB and 1 GiB sizes given explicitly were EINVAL.
  - A file page wholly past the end of the file is SIGBUS (BUS_ADRERR),
    shared or private, and EFAULT when the kernel reads it.
- [ ] /proc/PID/maps shows unreserved huge mappings without the hugetlbfs
  device and inode numbers.

CPU-time timers (ITIMER_VIRTUAL, ITIMER_PROF and the process and thread
CPU clocks for timer_create) are task 108.
- [x] RENAME_EXCHANGE swaps the two (it deleted the target), a rename on
  tmpfs replaces its target without a moment when neither is there, and
  mount points can't be renamed or removed (EBUSY). Test: `renexch` (matches
  Linux).
- [x] RENAME_WHITEOUT makes the whiteout in the same step.
- [ ] A rename on ext doesn't check the limit on a directory's links (EMLINK).
- [ ] A file with a mount on it is known by its path: after its directory is
  renamed it can be removed.
