# 33 — seccomp

- [x] seccomp(2) and prctl PR_GET/SET_SECCOMP: STRICT (read/write/exit/
  rt_sigreturn; others SIGKILL), FILTER, GET_ACTION_AVAIL, GET_NOTIF_SIZES.
- [x] Classic BPF over `seccomp_data` (arch AUDIT_ARCH_X86_64), validated as
  Linux (bounded, aligned loads, forward jumps, ends in RET, no /0 or bad
  shifts); 4096 insns per filter, 32768 per chain.
- [x] Stacked filters: the most restrictive action wins (newest on ties).
  KILL_PROCESS (SIGSYS, core), KILL_THREAD, TRAP (SIGSYS with SYS_SECCOMP,
  call addr, syscall, arch, errno = data; rax rolled back), ERRNO (≤ 4095),
  TRACE (PTRACE_EVENT_SECCOMP; tracer may change or skip; ENOSYS when not
  traced; GET_SYSCALL_INFO op SECCOMP), LOG, ALLOW.
- [x] Needs no_new_privs or CAP_SYS_ADMIN; inherited over clone, kept over
  exec; TSYNC (and TSYNC_ESRCH); `/proc/<pid>/status` Seccomp fields.
- [ ] USER_NOTIF / NEW_LISTENER (EINVAL), SPEC_ALLOW is accepted as a no-op.
- Tests: `seccomp` (every action and mode, vs reference Linux); `strace`
  `--seccomp-bpf` across fork/exec, checking the tracee runs filtered.
- [x] Review fixes: after a seccomp ptrace stop the syscall is rechecked
  under the thread's current filters (a sibling may TSYNC more in); BPF
  variable shifts use X's low five bits; scratch loads must follow a
  store on every path (check_load_and_stores); strict mode kills only the
  offending thread.
