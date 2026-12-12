# 56 Process object comparison

- [x] Implement kcmp(2) for files, address spaces, descriptor tables,
  filesystem contexts, signal handlers, I/O contexts, SysV undo lists and
  epoll targets.
- [x] Check ESRCH, EPERM (ptrace read access), EBADF, EINVAL, ENOENT and
  EFAULT, and consistent ordering in both directions.
- [x] Return EINTR from a direct restart_syscall(2).

Ordering is per boot and per type, as Linux obfuscates addresses. Linux
allocates I/O contexts and SysV undo lists lazily: Lynux treats them as
allocated once a process sets an I/O priority or uses SEM_UNDO.

Compare `tools/linux-ref.sh build/user/bin/kcmp build/rootfs-base.cpio`
with `python3 tests/run.py -k kcmp`.
