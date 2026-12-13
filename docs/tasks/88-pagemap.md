# 88: pagemap, clear_refs, map_files

Was: /proc/PID/pagemap, clear_refs and map_files were missing (the last
/proc/PID entries Linux has); anonymous reads allocated a page each;
smaps always showed "sd".

- [x] Shared zero page: private anonymous reads map one read-only zero
  frame (copy on write; never refcounted, not in RSS or smaps). Populate
  (MAP_POPULATE, mlock) of read-only memory maps it too.
- [x] Soft-dirty: VM_SOFTDIRTY on new mappings (mmap, brk) and merges;
  write faults set the PTE's soft-dirty bit, as do mremap moves.
  clear_refs 4 clears both and write-protects writable pages so the next
  write is seen (fork and mprotect keep that state). smaps "sd" follows
  VM_SOFTDIRTY.
- [x] pagemap: 8-byte aligned reads up to TASK_SIZE; present, file or
  shared-anonymous, exclusively mapped (mapcount 1), soft-dirty; PFNs for
  CAP_SYS_ADMIN openers; ptrace read access at open.
- [x] clear_refs: 1-3 clear accessed bits, 4 soft-dirty, 5 resets VmHWM
  (kept apart from ru_maxrss); others EINVAL.
- [x] map_files: a link per file-backed mapping ("start-end"), mode from
  the mapped descriptor's access, target with " (deleted)"; readlink
  needs ptrace read access, following needs CAP_SYS_ADMIN or
  CAP_CHECKPOINT_RESTORE (EPERM).
- [x] Test `procmem` (identical to Linux 7.0).

## Remaining
- No swap, so no swapped entries; no THP (PMD) entries.
- clear_refs 1-3 have no reclaim to affect.
