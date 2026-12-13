# 80: VMA flags (mlock, madvise) and merging

`kernel/src/mm/vm.rs`, `kernel/src/syscall/mm.rs`. Test: `vmaflags`
(112 lines), identical to Linux 7.0.

- [x] Per-VMA VM_ flags: LOCKED, LOCKONFAULT, DONTCOPY, WIPEONFORK,
  DONTDUMP, HUGEPAGE, NOHUGEPAGE, SEQ/RAND_READ, MERGEABLE, ACCOUNT;
  smaps VmFlags in Linux's order (`ac`, `nr`, `sd`, `lo`, `lf`, `dc`,
  `wf`, `dd`, `hg`, `nh`, `mg`, `sr`, `rr`, `de`); no `sh`/`mw` for a
  read-only descriptor's shared mapping (mprotect to write: EACCES).
- [x] mlock/mlock2(ONFAULT)/munlock, mlockall(CURRENT|FUTURE|ONFAULT),
  munlockall, MAP_LOCKED; RLIMIT_MEMLOCK and CAP_IPC_LOCK; VmLck,
  smaps Locked:.
- [x] fork: DONTFORK mappings absent, WIPEONFORK zero-filled, locks
  dropped.
- [x] Neighbouring compatible mappings merge (mmap, mprotect, madvise,
  mlock), with Linux's anon_vma rule: pieces with distinct anonymous
  memory don't merge.
- [x] smaps Pss/Locked count mappings, not the page cache's reference.

## Remaining

- [ ] Coredumps ignore VM_DONTDUMP and coredump_filter.
- [ ] No KSM or THP behind `mg`/`hg`.
