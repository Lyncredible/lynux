# 55 Pipe transfers

- [x] Implement tee(2) between distinct pipes and FIFOs.
- [x] Check short transfers, repeated prefixes, source preservation,
  EOF, flag validation, blocking, nonblocking, poll, EPIPE and SIGPIPE.
- [x] Exercise simultaneous transfers in both directions.
- [x] Implement splice(2) between pipes, files and sockets.
- [x] Implement vmsplice(2); like Linux it ignores O_NONBLOCK.
- [ ] Match Linux pipe buffer slot accounting and shared page semantics.

The pipetee, splice and vmsplice regressions run as a static executable on Linux and Lynux.
Compare `tools/linux-ref.sh build/user/bin/<test> build/rootfs-base.cpio`
with `python3 tests/run.py -k <test>`. The stress case duplicates one byte
1,000 times in each direction, consuming one destination byte per call.

Lynux stores bytes in a bounded deque. It copies a prefix while both pipe
locks are held in inode order, then wakes destination waiters after release.
Linux can share references to pages. Availability after many tiny transfers
may differ until the buffer representation accounts for occupied slots.

splice copies through a kernel buffer. Pipe to file takes up to the
request from the pipe and returns any unwritten tail to its front. File to
pipe waits for space, then reads at most the free space.
vmsplice copies rather than mapping user pages. A fault while copying out
leaves all the taken bytes in the pipe and returns EFAULT, as Linux does for
a single buffer.
