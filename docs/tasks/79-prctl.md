# 79: prctl parity

`kernel/src/syscall/prctl.rs`. Test: `prctl` (137 lines), identical to
Linux 7.0 (`tools/linux-ref.sh build/user/bin/prctl`).

- [x] Every option's argument checks and errors; unknown, other-arch and
  not-built options (Yama PR_SET_PTRACER) EINVAL; PR_SCHED_CORE ENODEV;
  RSEQ slice extension ENOTSUPP.
- [x] PDEATHSIG: sent when the parent *thread* exits (children move to a
  sibling thread) or the parent process does; not inherited; cleared by a
  credential change or set-id exec.
- [x] CHILD_SUBREAPER: orphans go to the nearest live subreaper ancestor
  below the namespace reaper; zombies notify their new parent.
- [x] MDWE: no W+X mmap, no exec gain in mprotect (EACCES); sticky;
  NO_INHERIT clears it for fork and exec.
- [x] PR_SET_TSC: CR4.TSD per thread (rdtsc → SIGSEGV, SI_KERNEL);
  inherited, kept across exec.
- [x] Speculation control (SSB, indirect branch, L1D flush) state and
  /proc/PID/status lines; DISABLE_NOEXEC ends at exec.
- [x] Syscall user dispatch (exclusive and inclusive ranges, selector,
  SIGSYS with SYS_USER_DISPATCH, vDSO sigreturn exempt); not inherited,
  off at exec.
- [x] MCE_KILL, THP_DISABLE, MEMORY_MERGE (ksm_stat), IO_FLUSHER,
  TIMER_CREATE_RESTORE_IDS (timer_create takes the given id), FUTEX_HASH
  slots (recorded), GET_AUXV, GET_TID_ADDRESS, PR_SET_NAME EFAULT.
- [x] auxv in Linux's order.

- [x] PR_SET_VMA anonymous names: task 81.
- [x] PR_SET_MM: single fields (CAP_SYS_RESOURCE), MAP/MAP_SIZE
  (unprivileged; exe_fd needs CAP_CHECKPOINT_RESTORE), AUXV (partial
  replace), EXE_FILE (EBUSY while the old exe is mapped); Linux's
  validate_prctl_map_addr. saved auxv is 448 bytes (PR_GET_AUXV);
  cmdline follows setproctitle() past arg_end. Test `setmm`.

## Remaining

- [ ] Securebits beyond the default; ambient capabilities.
