# 64 Process and secret memory syscalls

- [x] `process_madvise(2)` (440): pidfd target lookup (`EBADF`/`ESRCH`),
  `may_access` permission check (`EPERM`), `iovec` validation and partial
  progress counts, `MADV_DONTNEED`/`MADV_FREE`/`MADV_POPULATE_READ`/
  `MADV_POPULATE_WRITE`, sealed mapping enforcement (`EPERM`), and unmapped
  range check (`ENOMEM`).
- [x] `memfd_secret(2)` (447): `O_CLOEXEC` flag validation, `SECRETMEM_MAGIC`
  (`0x5345434d`), single `ftruncate` from size 0, `EINVAL` on `read`/`write`
  and `MAP_PRIVATE`, `MAP_SHARED` backing frames zeroed on drop.
- [x] `remap_file_pages(2)` (216): emulated via `MAP_FIXED | MAP_SHARED`
  remap of the underlying file VMA, rejecting `prot != 0`, anonymous,
  unmapped, and sealed ranges.
- [x] `map_shadow_stack(2)` (453): `EOPNOTSUPP` without Intel CET SHSTK.

Compare `tools/linux-ref.sh build/user/bin/mmsys build/rootfs-base.cpio`
with `python3 tests/run.py -k mmsys`.
