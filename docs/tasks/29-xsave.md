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

## Core layout comparison

Linux emits one [NT_X86_XSAVE_LAYOUT note](https://github.com/torvalds/linux/blob/master/arch/x86/kernel/fpu/xstate.c)
describing the standard-format components, in addition to each thread's
register data. The coredump test checks each 16-byte record against
CPUID leaf 0xd and XCR0. On this KVM host Linux 7.0.0-48 enables both
MPX components and reports XCR0 0x1f, a 1088-byte area and a 48-byte
layout. Lynux initially reported 0x7 and 832 bytes. Both now agree.

- [x] Include BNDREGS and BNDCSR together when supported and emit one layout per core.
- [x] CI failure on an AVX-512 runner: the core's NT_X86_XSTATE was
  2432 bytes (compact AVX-512 layout, no PKRU -- the hypervisor masks
  PKU from the guest). gdb (15.1 in the Ubuntu 24.04 image, still 17)
  guesses a core's layout from (xcr0, size) with a five-case table
  (2696/2440 with PKRU, 2688, 1088, 832) that has no 2432 case, so it
  fell back to an x87 target description and `$ymm3` was not a vector
  ("Attempt to extract a component of a value that is not a
  structure"). Linux's core on the same VM fares the same; the layout
  note above is the eventual fix once gdb reads it. The avx test now
  verifies the core directly (ymm3 bytes at the layout note's AVX
  offset, xcr0/layout consistency) and requires gdb's reading only
  for (xcr0, size) combinations gdb can guess.
