# 60 Memory sealing and protection keys

- [x] mseal: sealed mappings refuse munmap, mprotect, mremap, MAP_FIXED
  replacement, brk shrinking and discarding madvise on read-only private
  anonymous memory (EPERM).
- [x] mprotect in Linux order: argument checks, then mappings changed one
  by one until a hole (ENOMEM) or a sealed mapping (EPERM);
  PROT_GROWSDOWN, PROT_SEM.
- [x] Protection keys as on a CPU without PKU (this machine): pkey_alloc
  ENOSPC, pkey_free EINVAL, pkey_mprotect only with key -1.
- [x] shmdt of a sealed attachment: returns 0, sealed parts stay mapped
  and attached, unsealed parts go (test `shmseal`, output as Linux 7.0's).
- [x] /proc/pid/smaps (VmFlags "sl").

Compare `tools/linux-ref.sh build/user/bin/mseal build/rootfs-base.cpio`
with `python3 tests/run.py -k mseal`.
