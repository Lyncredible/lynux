# 61 /proc/pid/maps and address space layout

- [x] Line format: addresses at least 8 hex digits, major:minor of the
  file's device, names from column 73, `\n` in paths as `\012`,
  " (deleted)" for unlinked files, shared anonymous memory as
  "/dev/zero (deleted)".
- [ ] Merge adjacent mappings with the same attributes, as Linux does.
- [ ] [vvar], [vvar_vclock], [vdso] (AT_SYSINFO_EHDR) and [vsyscall].
- [ ] /proc/pid/smaps, smaps_rollup, numa_maps.
- [ ] Paths of renamed files (Lynux keeps the path at open).

Compare `tools/linux-ref.sh build/user/bin/procmaps build/rootfs-base.cpio`
with `python3 tests/run.py -k procmaps`.
