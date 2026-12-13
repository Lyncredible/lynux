# 31: Missing everyday syscalls

Goal: syscalls programs use routinely that returned ENOSYS.

- [x] timerfd_create/settime/gettime: monotonic, realtime, boottime (and
  _ALARM with CAP_WAKE_ALARM); one-shot, periodic (missed periods
  counted), TFD_TIMER_ABSTIME; read/poll/epoll; TFD_IOC_SET_TICKS. Expired
  by the timer tick.
- [x] preadv2/pwritev2 (offset -1 = file position, RWF_* flags; RWF_APPEND/
  NOAPPEND placement, with the position following for offset -1).
- [x] mlock/mlock2/munlock/mlockall/munlockall: range checks; mlock
  populates (no swap, so nothing else to do).
- [x] getcpu, readahead, sync_file_range (validation; data is written
  through).
- Tests: `timerfd` (C, matches Linux); `workloads` runs python's
  `os.timerfd_*` with selectors, and `timeout`.
- Limits: TFD_TIMER_CANCEL_ON_SET never cancels (the clock cannot be set);
  no VmLck accounting.
- [x] `uretprobe` (335) / `uprobe` (336) outside a probe trampoline: SIGILL
  and EPROTO, as Linux (no uprobes, so never inside one). Test: `uprobe`.
- [x] `arch_prctl` beyond FS/GS (test `archprctl`, identical to Linux):
  CPUID faulting (ARCH_GET/SET_CPUID: MSR_MISC_FEATURES_ENABLES follows the
  running task; inherited by fork, reset by exec; ENODEV without
  MSR_PLATFORM_INFO support); ARCH_GET_XCOMP_SUPP/PERM/GUEST_PERM (XCR0) and
  ARCH_REQ_XCOMP_PERM (EOPNOTSUPP: no dynamic features); MAP_VDSO (EEXIST,
  x32 EINVAL); shadow-stack options with Linux's check order (status 0, lock
  kept across fork, reset by exec, enable EOPNOTSUPP); SET_FS/GS at or above
  TASK_SIZE_MAX EPERM. ARCH_GET_FS/GS no longer fault with the task locked.
