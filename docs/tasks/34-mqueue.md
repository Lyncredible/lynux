# 34 — POSIX message queues

- [x] mq_open/unlink/timedsend/timedreceive/notify/getsetattr (240–245):
  priority order (FIFO within), O_NONBLOCK, absolute CLOCK_REALTIME
  timeouts, poll, permissions.
- [x] Limits as Linux: msg_max 10, msgsize_max 8192, queues_max 256 (unless
  CAP_SYS_RESOURCE); hard 65536 / 16 MiB; RLIMIT_MSGQUEUE (819200) per uid.
- [x] mq_notify SIGEV_SIGNAL/NONE: once, on a message into an empty queue
  with no waiting receiver; SI_MESGQ siginfo; dropped when the owner closes a
  descriptor of the queue.
- [x] mqueue filesystem per IPC namespace (`/dev/mqueue`): QSIZE status,
  create/unlink/chmod, statfs magic; `/proc/sys/fs/mqueue`.
- [ ] SIGEV_THREAD (needs netlink notification sockets): EINVAL; sysctls
  read-only.
- Tests: `mqueue` (vs reference Linux); `ipc` (util-linux `ipcmk -q`,
  `ipcrm --posix-mqueue`, Python producer/consumer).
- [x] Review fixes: descriptors always close-on-exec; the registration is
  dropped on every close by the registering process (new `Node::flush`,
  called by close/dup2/close-on-exec/exit), not only on the last one; an RT
  notification that cannot be queued no longer fails the send.
