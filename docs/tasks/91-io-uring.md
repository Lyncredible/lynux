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
  uninterruptibly doesn't run it.
- [x] Multishot polls fire when their file changes (test `uringpoll`, output as
  Linux 7.0's). Files without a `PollHead` don't say so: theirs fire after any
  wakeup, only in io_uring_enter and ring polls.
- [x] Provided buffers: PROVIDE_BUFFERS/REMOVE_BUFFERS, IOSQE_BUFFER_SELECT
  on READ, READV, RECV, RECVMSG and SEND; buffer rings (user or
  IOU_PBUF_RING_MMAP memory, INC with min_left), PBUF_STATUS. Multishot
  RECV, RECVMSG, READ and ACCEPT; SOCK_NONEMPTY; SEND's destination
  address; no SIGPIPE from sends (test `iouringbuf`, Linux output).
- [x] Registered files on the socket operations, SYNC_FILE_RANGE,
  FALLOCATE, FADVISE and FTRUNCATE (they took the slot for a descriptor).
- [x] Direct descriptors: OPENAT, OPENAT2, ACCEPT, SOCKET, PIPE and CLOSE on
  the table (a slot or any, FILE_ALLOC_RANGE), FILES_UPDATE with ALLOC,
  FIXED_FD_INSTALL, MSG_RING's SEND_FD, and registered files on SPLICE, TEE
  and F*ETXATTR (test `uringdirect`, output as Linux 7.0's).
- [x] What is linked behind a hard-linked request that is cancelled, or a
  TIMEOUT that ends by its count, runs. TIMEOUT's ETIME_SUCCESS and MULTISHOT.
- [x] Repeating timeouts and polls end when the CQ is full; a ring may poll
  itself, another ring, or an epoll file with it (test `uringfull`, output as
  Linux 7.0's). Rings are refused in SCM_RIGHTS.
- [x] Exec cancels what waits; what a task leaves when it exits may finish, but
  runs nothing more.
- [x] Only the process that submitted a request runs it, also on a shared ring.
- [ ] Requests run with that process's credentials of the moment, not those it
  had when it submitted them.
- [x] Polls of a ring with DEFER_TASKRUN tell of work it has waiting, and don't
  run it.
- [x] FUTEX_WAIT, FUTEX_WAKE, FUTEX_WAITV, WAITID and EPOLL_WAIT (test
  `uringwait`, output as Linux 7.0's).
- [x] Chains as long as the ring, and requests that wait for their own ring,
  don't nest on the kernel stack (test `uringdeep`).
- [ ] While one thread retries another's request, that thread may go to sleep
  without watching for it.
- [ ] Many WAITIDs with many children: each check walks all children.
- [x] Of the requests waiting for one file the newest goes first (test
  `uringorder`).
- [ ] With DEFER_TASKRUN, requests on several files run in the order they were
  made, not in that of the wakeups.
- [x] Send and recv bundles (test `uringbundle`, output as Linux 7.0's).
- [ ] The I/O priority of reads and writes is ignored.
- [ ] SQPOLL, IOPOLL, SQE128/CQE32, NO_MMAP, personalities, zero-copy
  send, uring_cmd.
- [x] TIMEOUT_REMOVE with IORING_TIMEOUT_UPDATE or LINK_TIMEOUT_UPDATE (test
  `uringupd`, output as Linux 7.0's).
- [ ] While one thread retries a request, its link timeout may expire in
  another without finding it. Cancelling many scans the list for each.
- Tests: `iouring`, `iouring2`, `iouringbg`, `iouringbuf` (Linux output).
- [x] A stream's operation never blocks the submitter: it is tried without
  waiting, then again once poll says so, with the file it began with. Only
  the request's own flag gives EAGAIN, not O_NONBLOCK. MSG_WAITALL goes on
  where it stopped, and a cancelled one tells what it did (test
  `uringfirst`, output as Linux 7.0's).
- [x] ASYNC_CANCEL by every key, in Linux's order, and
  IORING_REGISTER_SYNC_CANCEL (test `uringcancel`, output as Linux 7.0's).
- [x] Message headers, iovecs, addresses, paths, xattr names and values,
  epoll events and timeouts are copied at submission (`uaccess::Kept`); a bad
  one fails there, ending the batch (test `uringstable`, output as Linux's).
- [x] SINGLE_ISSUER: EEXIST for others that submit, register or (DEFER_TASKRUN)
  get events (test `uringtwo`).
- [x] The eventfd is signalled when deferred work comes, before it is done (test
  `uringtwo`).
- [ ] IORING_REGISTER_EVENTFD_ASYNC also signals for what no worker did. The
  issuer is known by its tid, which can be reused. A thread that sleeps doesn't
  see to the eventfd of a ring that another thread submitted to.
- [ ] What waiting requests hold of the kernel's memory has no limit. RECVMSG
  with MSG_WAITALL writes the control data of each part over the last.
- [x] A thread that waits in io_uring_enter also does its other rings' work (test
  `uringtwo`, output as Linux 7.0's).
- [ ] poll(2) or epoll on a DEFER_TASKRUN ring isn't woken when one of its
  timeouts is due, but by the next other wakeup.
- [ ] While a thread waits for one ring, a request on its other rings that
  blocks as it is issued, as an open of a FIFO, holds up the wait.
