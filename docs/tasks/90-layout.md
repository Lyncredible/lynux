# 90: Address-space layout

Was: the mmap area started 1 GiB below a fixed top; a 1-page [vdso] at a
fixed address; no [vvar] or [vsyscall]; mprotect back to read-only left
split mappings.

- [x] mmap base as Linux's (no randomization): TASK_SIZE minus the stack
  rlimit plus guard gap, clamped to [128 MiB, 5/6 of TASK_SIZE], set at exec;
  top-down also for an unlimited stack (Linux 7.0). Address hints are taken up to TASK_SIZE.
- [x] [vvar] (4 pages), [vvar_vclock] (2), [vdso] (2) mapped top-down after
  the interpreter; AT_SYSINFO_EHDR follows.
- [x] [vsyscall] (vsyscall=xonly): listed in maps/smaps; calls to its
  gettimeofday/time/getcpu entries are emulated; reads, writes and other
  entries raise SIGSEGV (MAPERR, or SI_KERNEL as Linux).
- [x] mprotect to read-only drops VM_ACCOUNT from unfaulted private
  anonymous memory, so it merges again.
- [x] Randomization unless ADDR_NO_RANDOMIZE or randomize_va_space 0:
  mmap base (32 bits of pages, as mmap_rnd_bits), stack top (22 bits of
  pages) plus up to 8 KiB below it, PIE base; brk (a page, then up to 1 GiB)
  when randomize_va_space > 1. /proc/sys/kernel/randomize_va_space.
- [x] An ET_DYN without an interpreter (static PIE, ld.so run directly) and
  page-aligned segments is mapped top-down like mmap, above the vdso; its brk
  starts a page above ELF_ET_DYN_BASE. Others honour p_align above a page.
- Tests: `layout`, `vsyscall`, `aslr`, `staticpie` (Linux output).
