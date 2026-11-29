# 04 User mode & syscalls

- [x] `syscall` entry (LSTAR/STAR/FMASK) builds the same `TrapFrame` as interrupts; return via `iretq`.
- [x] Per-task 64 KiB kernel stacks, GS-based per-CPU block, TSS.rsp0 on switch.
- [x] ELF loader: ET_EXEC, PIE (`0x555555554000`), PT_INTERP, bss tail zeroing, auxv, `#!` scripts.
- [x] FXSAVE state per task; fresh state on exec.
- [x] VMAs with demand paging, COW fork, shared anon via tmpfs, mprotect/mremap/madvise.
- [x] ~150 syscalls (files, mm, process, signals, time, futex). Unimplemented ones log and return ENOSYS.
- [x] Tests: `hello` and `basic` (static glibc) — fork/exec/pipes/signals/mmap/pthreads.
