# 28: Core dumps

Goal: a crashed program leaves a core file that `gdb prog core` reads.

- [x] Signals whose default action is "core" write an ELF core
  (`task/coredump.rs`) when RLIMIT_CORE is at least a page and the process
  is dumpable. WCOREDUMP is set only when a file was made, even one cut
  short by the limit, as on Linux.
- [x] Notes: NT_PRSTATUS and NT_FPREGSET for every thread (the faulting
  one first; NT_X86_XSTATE too with XSAVE), NT_PRPSINFO, NT_SIGINFO,
  NT_AUXV, NT_FILE.
- [x] Memory as Linux's vma_dump_size under `coredump_filter`: mappings
  with anonymous memory of their own (bit 0; present pages, PROT_NONE
  included), shared anonymous memory (bit 1: nlink-0 backing), private
  and shared file mappings (bits 2, 3), the first page of an ELF file
  mapped at offset 0 (bit 4); MADV_DONTDUMP excluded. Test `corefilter`.
- [x] `/proc/sys/kernel/core_pattern` (`%p %P %i %I %u %g %s %t %h %e %E %%`)
  and `core_uses_pid`. An existing file is replaced; the new one is created
  0600, O_EXCL, without following symlinks.
- Tests: `coredump` (C, matches Linux) and the `core ok` part of `gdb.sh`
  (backtraces of both threads, globals, locals, shared libraries).
- [x] RLIMIT_CORE charges the bytes written, chunk by chunk (holes are free),
  as Linux; the walk visits only present pages of private anonymous memory.
- Limits: pipe patterns (`|program`) are not supported (no dump).
