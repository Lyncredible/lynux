# 57 Futex ABI

- [x] Validate like Linux: alignment (EINVAL), timeouts (EFAULT, EINVAL),
  CLOCK_REALTIME only on absolute waits (ENOSYS), unknown ops (ENOSYS),
  negative requeue counts (EINVAL), shared keys on unmapped memory (EFAULT).
- [x] Requeue waiters to the second futex instead of waking them; return
  woken plus moved.
- [x] Sign-extend FUTEX_WAKE_OP arguments; apply the update before
  rejecting an unknown comparison.
- [x] Restart like Linux after signals: untimed waits under SA_RESTART
  (ERESTARTSYS), timed waits through restart_syscall(2) with the same
  deadline when no handler runs (ERESTART_RESTARTBLOCK), else EINTR.
- [ ] Priority-inheritance futexes (LOCK_PI, LOCK_PI2, TRYLOCK_PI,
  UNLOCK_PI, WAIT_REQUEUE_PI, CMP_REQUEUE_PI).
- [x] futex2: futex_waitv, futex_wake, futex_wait, futex_requeue. Only
  32-bit futexes, as Linux. FUTEX2_NUMA checks the node id after the value
  (one node; -1 becomes 0) and needs 8-byte alignment. FUTEX2_MPOL is
  accepted. futex_waitv returns the last index woken.

Compare `tools/linux-ref.sh build/user/bin/<test> build/rootfs-base.cpio`
with `python3 tests/run.py -k <test>` for `futex` and `futex2`.
