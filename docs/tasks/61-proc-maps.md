# 61 /proc/pid/maps and address space layout

- [x] Line format: addresses at least 8 hex digits, major:minor of the
  file's device, names from column 73, `\n` in paths as `\012`,
  " (deleted)" for unlinked files, shared anonymous memory as
  "/dev/zero (deleted)".
- [x] Merge adjacent mappings with the same attributes, as Linux does (`vmaflags`).
- [x] `[vdso]` (`AT_SYSINFO_EHDR`, `linux-vdso.so.1` exporting
  `__vdso_clock_gettime`, `__vdso_gettimeofday`, `__vdso_time`,
  `__vdso_getcpu`, `__vdso_clock_getres`); `[vvar]`, `[vvar_vclock]`,
  `[vsyscall]` (see 90).
- [x] /proc/pid/smaps, smaps_rollup, numa_maps.
- [x] Paths follow renames and deletion (`fs/live.rs`): fd links, map names, cwd, exe (`renamepath`). Not followed: renames in another mount namespace or through another bind mount of the same directory.

Compare `tools/linux-ref.sh build/user/bin/procmaps build/rootfs-base.cpio`
with `python3 tests/run.py -k procmaps`.
- [x] Growing stack: `[stack]` starts as the pages in use plus 128 KiB (as
  Linux's setup_arg_pages; 132 KiB for a small program) and grows on faults
  below it, user or kernel (syscall buffers), up to RLIMIT_STACK and not
  within 1 MiB (stack_guard_gap) above another mapping. MAP_GROWSDOWN
  mappings grow the same way. Test: `stackgrow` (identical to Linux).
