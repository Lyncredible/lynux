# 91: io_uring

Was: io_uring_setup/enter/register returned ENOSYS.

- [x] io_uring_setup: Linux's validation (entries, CLAMP, CQSIZE, reserved
  fields, flag combinations), ring offsets, IORING_FEAT_* of 7.0; the
  rings and SQEs are mmapped (IORING_OFF_SQ_RING/CQ_RING/SQES; one region
  for both rings). Flags: CLAMP, CQSIZE, R_DISABLED, SUBMIT_ALL,
  COOP_TASKRUN, TASKRUN_FLAG, SINGLE_ISSUER, DEFER_TASKRUN, NO_SQARRAY.
- [x] io_uring_enter: submission, GETEVENTS waits (min_complete), EXT_ARG
  timeouts and signal masks, ABS_TIMER; EOPNOTSUPP for other fds.
- [x] Opcodes: NOP, READ(V)/WRITE(V)(_FIXED), FSYNC, SYNC_FILE_RANGE,
  FALLOCATE, OPENAT(2), CLOSE, STATX, FADVISE, MADVISE, RENAMEAT, UNLINKAT,
  MKDIRAT, SYMLINKAT, LINKAT, FTRUNCATE, xattr ops, SEND/RECV(MSG), ACCEPT,
  CONNECT, SHUTDOWN, SOCKET, BIND, LISTEN, EPOLL_CTL, SPLICE (no offsets),
  TEE, PIPE, FILES_UPDATE, MSG_RING, POLL_ADD (multishot)/REMOVE, TIMEOUT
  (relative, absolute, counting)/REMOVE, ASYNC_CANCEL, LINK_TIMEOUT.
- [x] Links and hard links, CQE_SKIP_SUCCESS, ASYNC, CQ overflow (NODROP),
  SQ dropped entries.
- [x] Completion order as Linux: inline requests first, then those Linux
  runs on io-wq (fsync, statx, file reads and writes, ...); cancelled
  requests at the end of the batch.
- [x] io_uring_register: BUFFERS, FILES (sparse), FILES_UPDATE, EVENTFD
  (signalled once per batch), PROBE, ENABLE_RINGS.
- [x] Task work: waiting requests (and due timeouts) run in the
  submitting thread on its way back to user mode, as Linux. Its
  interruptible sleeps end when the work is ready (TIF_NOTIFY_SIGNAL):
  restartable calls restart, epoll_wait gives EINTR. COOP_TASKRUN: no
  interrupting sleeps; DEFER_TASKRUN: only io_uring_enter runs it. Test
  `iouringbg` (Linux output). No kernel worker: a submitter blocked
  uninterruptibly doesn't run it. Multishot polls re-fire only in
  io_uring_enter and ring polls (the poll generation is global).
- [ ] SQPOLL, IOPOLL, SQE128/CQE32, NO_MMAP, provided buffers
  (BUFFER_SELECT), personalities, fixed-file install ops, futex/waitid
  ops, zero-copy send, uring_cmd.
- Tests: `iouring`, `iouring2` (Linux output).
