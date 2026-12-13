# 68 Userspace page fault handling (userfaultfd)

- [x] `userfaultfd(2)` (323): validates `O_CLOEXEC`, `O_NONBLOCK`, and
  `UFFD_USER_MODE_ONLY` (requiring `CAP_SYS_PTRACE` without `UFFD_USER_MODE_ONLY`).
- [x] `UFFDIO_API` handshake with `UFFD_FEATURE_MISSING_SHMEM`,
  `UFFD_FEATURE_SIGBUS`, `UFFD_FEATURE_THREAD_ID`, and
  `UFFD_FEATURE_EXACT_ADDRESS`.
- [x] `UFFDIO_REGISTER` (`UFFDIO_REGISTER_MODE_MISSING`), `UFFDIO_UNREGISTER`,
  `UFFDIO_WAKE`, `UFFDIO_COPY` (with `DONTWAKE` and `EEXIST`), and
  `UFFDIO_ZEROPAGE` (with `DONTWAKE` and `EEXIST`).
- [x] Missing-page user faults queue 32-byte `struct uffd_msg` events
  (readable via `read(2)` and pollable via `poll`/`epoll`) and block the
  faulting thread until resolved, woken, unregistered, or closed;
  `UFFD_FEATURE_SIGBUS` delivers `SIGBUS` immediately.

Compare `tools/linux-ref.sh build/user/bin/uffd build/rootfs-base.cpio`
with `python3 tests/run.py -k uffd`.
