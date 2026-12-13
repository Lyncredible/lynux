# 84: Advisory file locks

Was: flock(2) a no-op; POSIX locks whole-file, owned by the pid.

- [x] `fs/locks.rs` after Linux fs/locks.c. POSIX byte ranges are owned by
  the fd table (files_struct). Same-type neighbours merge; other types split.
  Locks go when the table closes any descriptor of the file (close, dup2,
  exec, exit).
- [x] OFD locks (F_OFD_*) and flock locks are owned by the open file and go
  at its last close. They are shared across fork and dup. flock conversion is
  not atomic; LOCK_MAND is ignored.
- [x] F_GETLK reports the first conflict (pid, or -1 for OFD). Validation
  follows Linux's order (whence, EOVERFLOW, type, fmode EBADF). F_SETLKW and
  blocking flock return EDEADLK (POSIX chains, 10 deep) and ERESTARTSYS.
- [x] /proc/locks: newest first, with waiters ("-> "), in Linux's creation
  order (a split keeps its right part). fdinfo `lock:` lines.
- [x] Tests `locks` (identical to Linux 7.0) and `locktools` (flock(1),
  lslocks).

## Remaining

- [x] Leases (F_SETLEASE, F_GETLEASE): see 87. Mandatory locks were removed from Linux.
