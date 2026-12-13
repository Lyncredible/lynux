# 55 Pipe transfers

- [x] Implement tee(2) between distinct pipes and FIFOs.
- [x] Check short transfers, repeated prefixes, source preservation,
  EOF, flag validation, blocking, nonblocking, poll, EPIPE and SIGPIPE.
- [x] Exercise simultaneous transfers in both directions.
- [ ] Implement splice(2) and vmsplice(2).
- [ ] Match Linux pipe buffer slot accounting and shared page semantics.

The pipetee regression runs as a static executable on Linux and Lynux.
Compare `tools/linux-ref.sh build/user/bin/pipetee build/rootfs-base.cpio`
with `python3 tests/run.py -k pipetee`. The stress case duplicates one byte
1,000 times in each direction, consuming one destination byte per call.

Lynux stores bytes in a bounded deque. It copies a prefix while both pipe
locks are held in inode order, then wakes destination waiters after release.
Linux can share references to pages. Availability after many tiny transfers
may differ until the buffer representation accounts for occupied slots.
