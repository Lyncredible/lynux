# 29: XSAVE state (AVX)

Goal: programs and libraries built for x86-64-v3 run (glibc picks its AVX2
paths), with the vector state kept as Linux keeps it.

- [x] Boot enables CR4.OSXSAVE and XCR0 = x87 | SSE | AVX (| AVX-512 when
  present as a whole); AMX is not enabled. Tasks keep an XSAVE area
  (standard format), switched with XSAVE/XRSTOR.
- [x] Signal frames hold the XSAVE area marked as Linux does
  (FP_XSTATE_MAGIC1/2, sw_reserved sizes and features, UC_FP_XSTATE).
  sigreturn takes it back, or a legacy-only frame with the rest reset;
  user data is sanitized (MXCSR against the CPU's mask, XSTATE_BV within
  XCR0, standard format) so XRSTOR cannot fault.
- [x] ptrace: PTRACE_GETREGSET/SETREGSET NT_X86_XSTATE (XCR0 at byte 464);
  FP register writes keep the AVX state.
- [x] /proc/cpuinfo flags from CPUID (vector extensions only when their
  state is enabled).
- [x] Alternate stacks: AT_MINSIGSTKSZ is the largest frame (XSAVE area, magic, frame,
  alignment); a frame that does not fit on the alternate stack kills with
  SIGSEGV (as Linux get_sigframe); sigaltstack ENOMEM/EINVAL/EPERM.
- Tests: `xsave` (C, matches Linux: context switches, fork, signal frames,
  ptrace) and `avx` (`ld.so` reports x86-64-v3 supported, `-march=x86-64-v3`
  programs run side by side, lscpu flags, gdb reads and writes `$ymm3`).
- [x] Core dumps carry NT_X86_XSTATE per thread (gdb shows ymm from a core).
- Limits: no XSAVES/compacted format.
