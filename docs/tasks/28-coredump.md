# 28: Core dumps

Goal: a crashed program leaves a core file that `gdb prog core` reads.

- [x] Signals whose default action is "core" write an ELF core
  (`task/coredump.rs`) when RLIMIT_CORE is at least a page and the process
  is dumpable. WCOREDUMP is set only when a file was made, even one cut
  short by the limit, as on Linux.
- [x] Notes: NT_PRSTATUS and NT_FPREGSET for every thread (the faulting
  one first; NT_X86_XSTATE too with XSAVE), NT_PRPSINFO, NT_SIGINFO,
  NT_AUXV, NT_FILE.
- [x] Memory, as the default coredump_filter: private anonymous memory
  (present pages; holes stay holes), shared anonymous memory (nlink-0
  backing: MAP_SHARED|MAP_ANONYMOUS, memfd, SysV shm), written private file
  mappings (RELRO included), and the first page of other private file
  mappings. Shared file mappings and PROT_NONE are not dumped.
- [x] `/proc/sys/kernel/core_pattern` (`%p %P %i %I %u %g %s %t %h %e %E %%`)
  and `core_uses_pid`. An existing file is replaced; the new one is created
  0600, O_EXCL, without following symlinks.
- Tests: `coredump` (C, matches Linux) and the `core ok` part of `gdb.sh`
  (backtraces of both threads, globals, locals, shared libraries).
- [x] RLIMIT_CORE charges the bytes written, chunk by chunk (holes are free),
  as Linux; the walk visits only present pages of private anonymous memory.
- Limits: pipe patterns (`|program`) are not supported (no dump);
  `coredump_filter` is fixed.
