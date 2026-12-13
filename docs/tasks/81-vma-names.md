# 81: Anonymous VMA names (PR_SET_VMA)

`prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, addr, len, name)`. Test:
`vmaname` (55 lines), identical to Linux 7.0.

- [x] `[anon:N]` and `[anon_shmem:N]` in maps/smaps; a null name clears.
- [x] Name rules: printable, no `` \`$[] ``, under 80 bytes (EINVAL);
  EFAULT; unaligned EINVAL; file mappings EBADF; holes ENOMEM after
  naming the mapped parts.
- [x] Names split and merge mappings; kept across fork and mremap.
