# 63 Linux asynchronous I/O (AIO)

- [x] `io_setup(2)` (206) and `io_destroy(2)` (207): shared `[aio]` ring
  mapping with Linux `struct aio_ring` header (`magic = 0xa10a10a1`,
  `compat_features = 1`, `header_length = 32`); per-`Mm` lifetime (not
  inherited across `fork`, cleaned up on `execve`/exit, shared across
  `CLONE_VM` threads).
- [x] `io_submit(2)` (209): `IOCB_CMD_PREAD`, `IOCB_CMD_PWRITE`,
  `IOCB_CMD_PREADV`, `IOCB_CMD_PWRITEV`, `IOCB_CMD_FSYNC`,
  `IOCB_CMD_FDSYNC`, `IOCB_CMD_POLL`, `IOCB_FLAG_RESFD` (eventfd
  signaling), partial submission counts, and `-errno` in `io_event.res`
  for I/O faults.
- [x] `io_cancel(2)` (210): cancels pending `IOCB_CMD_POLL` requests
  (completes with `res = 0`, returns `EINPROGRESS`).
- [x] `io_getevents(2)` (208) and `io_pgetevents(2)` (333): `min_nr`/`nr`
  validation, relative timeouts, temporary `sigmask` via `struct __aio_sigset`,
  blocking wakeup on pending polls and context destruction.
- [ ] Async background signaling of `IOCB_FLAG_RESFD` for a deferred
  `IOCB_CMD_POLL` without calling `io_getevents`.

Compare `tools/linux-ref.sh build/user/bin/aio build/rootfs-base.cpio`
with `python3 tests/run.py -k aio`.
