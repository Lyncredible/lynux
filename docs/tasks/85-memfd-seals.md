# 85: memfd seals, fallocate, /proc/sys/vm

Was: F_ADD_SEALS/F_GET_SEALS returned 0; memfd_create checked no flags
(mode 0600); fallocate allowed only mode 0; no /proc/sys/vm.

- [x] memfd_create: flags as Linux's sanitize_flags (EINVAL, EACCES under
  vm.memfd_noexec=2), then the name (EINVAL past 249 bytes). Mode 0777,
  0666 with MFD_NOEXEC_SEAL (adds F_SEAL_EXEC, allows sealing). Owner is
  the caller's fs ids.
- [x] Seals on tmpfs files (shmem): F_SEAL_SEAL unless MFD_ALLOW_SEALING;
  other files EINVAL. F_ADD_SEALS needs a writable fd (EPERM). F_SEAL_WRITE
  is refused (EBUSY) while any address space maps the file shared with
  VM_MAYWRITE. EXEC on an executable file implies the write seals.
- [x] Enforcement: WRITE/FUTURE_WRITE refuse write, punch hole and shared
  writable mmap (EPERM); read-only shared maps lose VM_MAYWRITE (mprotect
  EACCES). SHRINK/GROW refuse truncation; GROW refuses writes past EOF
  per page piece (partial writes, as Linux) and fallocate past it. EXEC
  refuses chmod of the x bits.
- [x] fallocate: vfs_fallocate's checks in order (EINVAL, EOPNOTSUPP mode
  combinations, EBADF, ESPIPE, EISDIR, ENODEV, EFBIG). tmpfs: KEEP_SIZE and
  PUNCH_HOLE (frees whole pages, zeroes partial ones); other filesystems:
  allocate and KEEP_SIZE.
- [x] /proc/sys/vm: Linux 7.0's entries, modes and defaults. memfd_noexec
  is live (0-2). Sysctl files check access by mode alone, as test_perm
  (root cannot read 0200 drop_caches).
- [x] Test `seals` (identical to Linux 7.0).

## Remaining
- memfd_noexec is global, not per PID namespace.
- MFD_HUGETLB gives an ordinary memfd.
- [x] fallocate reserves pages on tmpfs (all or none; test `shfalloc`) and has all of
  ext4's modes on ext (`extfalloc`); block-mapped files only punch, as on Linux.
