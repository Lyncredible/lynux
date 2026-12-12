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
- [ ] futex2: futex_waitv, futex_wake, futex_wait, futex_requeue.

Compare `tools/linux-ref.sh build/user/bin/futex build/rootfs-base.cpio`
with `python3 tests/run.py -k futex`.
