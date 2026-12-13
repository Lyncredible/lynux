# 55 Pipe transfers

- [x] Implement tee(2) between distinct pipes and FIFOs.
- [x] Check short transfers, repeated prefixes, source preservation,
  EOF, flag validation, blocking, nonblocking, poll, EPIPE and SIGPIPE.
- [x] Exercise simultaneous transfers in both directions.
- [x] Implement splice(2) between pipes, files and sockets.
- [x] Implement vmsplice(2); like Linux it ignores O_NONBLOCK.
- [x] Linux slot accounting: a ring of page slots (16 by default). A write's
  sub-page remainder merges into the last slot if it fits. Packets for
  O_DIRECT. tee/splice move or copy whole slots; a partial slot or a tee
  copy doesn't merge.
- [x] F_SETPIPE_SZ/F_GETPIPE_SZ (power-of-two pages, EBUSY below
  occupancy). /proc/sys/fs/pipe-max-size, pipe-user-pages-soft/-hard with
  per-user page accounting (2-slot pipes past soft, EPERM growing, ENFILE
  past hard). st_size 0.
- [x] O_NOTIFICATION_PIPE: writes and splices EXDEV, F_SETPIPE_SZ EBUSY,
  IOC_WATCH_QUEUE_SET_SIZE/SET_FILTER (nothing posts notifications yet).
- Test `pipesz` (identical to Linux 7.0).
- [x] vfork waits killably (SIGKILL ends the parent's wait, as
  wait_for_vfork_done); test `wchan`.

The pipetee, splice and vmsplice regressions run as a static executable on Linux and Lynux.
Compare `tools/linux-ref.sh build/user/bin/<test> build/rootfs-base.cpio`
with `python3 tests/run.py -k <test>`. The stress case duplicates one byte
1,000 times in each direction, consuming one destination byte per call.

Lynux keeps a ring of page slots. tee/splice copy slot contents (no shared
pages) while both pipe locks are held in inode order, then wake destination
waiters after release.

splice copies through a kernel buffer. Pipe to file takes up to the
request from the pipe and returns any unwritten tail to its front. File to
pipe waits for space, then reads at most the free space.
vmsplice copies rather than mapping user pages. A fault while copying out
leaves all the taken bytes in the pipe and returns EFAULT, as Linux does for
a single buffer.
