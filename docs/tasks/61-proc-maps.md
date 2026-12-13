# 61 /proc/pid/maps and address space layout

- [x] Line format: addresses at least 8 hex digits, major:minor of the
  file's device, names from column 73, `\n` in paths as `\012`,
  " (deleted)" for unlinked files, shared anonymous memory as
  "/dev/zero (deleted)".
- [ ] Merge adjacent mappings with the same attributes, as Linux does.
- [x] `[vdso]` (`AT_SYSINFO_EHDR`, `linux-vdso.so.1` exporting
  `__vdso_clock_gettime`, `__vdso_gettimeofday`, `__vdso_time`,
  `__vdso_getcpu`, `__vdso_clock_getres`); `[vvar]`/`[vsyscall]` not yet mapped.
- [x] /proc/pid/smaps, smaps_rollup, numa_maps.
- [ ] Paths of renamed files (Lynux keeps the path at open).

Compare `tools/linux-ref.sh build/user/bin/procmaps build/rootfs-base.cpio`
with `python3 tests/run.py -k procmaps`.
