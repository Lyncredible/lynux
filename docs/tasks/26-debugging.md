# 26: Debugging (gdb)

Goal: distro `gdb` debugs programs built in the guest.

- [x] Fault siginfo: si_code and si_addr for SIGSEGV (MAPERR/ACCERR, cr2 in
  the signal context), SIGILL, SIGFPE, SIGBUS and SIGTRAP (int3: SI_KERNEL).
  Executing a mapping without PROT_EXEC faults instead of looping.
- [x] ptrace: SINGLESTEP (trap flag hidden from the tracer; a stepped
  syscall reports TRAP_BRKPT at its exit), FP registers (GETFPREGS,
  SETFPREGS, NT_PRFPREG), debug registers through PEEKUSER/POKEUSER
  (DR0-3, DR6, DR7: write/access watchpoints and execute breakpoints,
  switched with the task), GET_SYSCALL_INFO, syscall stop event messages,
  si_addr in GETSIGINFO. PEEK/POKE and /proc/<pid>/mem write through
  read-only private mappings (copy-on-write).
- [x] `/proc/<pid>/mem` (ptrace access check at open), `/proc/<pid>/auxv`,
  personality(2) (recorded; there is no ASLR to disable).
- [x] SIGKILL ends a ptrace-stop or job-control stop.
- Limits: no XSAVE state (AVX registers); hardware breakpoints are not
  triggered by kernel accesses to user memory.

Tests: `debug` (C; also passes on real Linux), `gdb` (breakpoints, finish,
step/stepi, variables and xmm registers, hardware and software watchpoints,
hbreak, threads, attach; needs gdb on the host).
