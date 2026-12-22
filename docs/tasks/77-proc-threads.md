# 77 Per-thread /proc, status/stat/statm/limits parity

- [x] `/proc/PID/task/TID` is that thread's directory (it was the
  process's): stat, status, comm, schedstat, cwd, fd, fdinfo per thread;
  `children` (pids the thread created); no `task` or `timens_offsets`.
- [x] `comm` writable within the thread group (15 bytes, trailing newline
  dropped; EINVAL otherwise): pthread_setname_np/getname_np on other threads.
- [x] status: Linux 7.0's fields and order (State names, real Umask,
  FDSize growth, Kthread, Vm*/Rss* split, VmData/Stk/Exe/Lib/PTE, SigQ,
  Cpus_allowed, Mems_allowed, x86 lines).
- [x] stat: per-thread values; PF_FORKNOEXEC; wchan 1 when blocked;
  exit_signal -1 for threads; processor, policy, rt_priority; obsolete
  signal fields masked to 31 bits; startcode/endcode/start_data/end_data and
  startstack from the ELF and initial stack (recorded at exec); RLIMIT_RSS.
- [x] statm from the same figures; full `limits`; default rlimits as Linux
  (MEMLOCK 8 MiB, NICE and RTPRIO 0, NPROC and SIGPENDING from RAM).
- [x] The stack starts as the pages in use plus 128 KiB and grows on
  faults (VmStk 132 kB at start, as Linux); VmLck counts mlock'd pages
  (test `vmstk`, output as Linux 7.0's).

Test: `procthread` (identical to Linux; boot-dependent values checked).
