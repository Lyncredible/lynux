# 86: Signal-driven I/O, fcntl queries, RW hints

Was: O_ASYNC was accepted but never signalled; F_SETOWN/F_SETSIG and the
_EX variants returned 0; F_DUPFD_QUERY, F_CREATED_QUERY and the RW hint
commands were EINVAL; F_SETFL ignored O_DIRECT and O_NOATIME.

- [x] Owners (fasync.rs): F_SETOWN/F_GETOWN (negative: process group),
  F_SETOWN_EX/F_GETOWN_EX (TID/PID/PGRP), ESRCH for unknown ids, INT_MIN
  EINVAL. The owner reads back as 0 once it is gone. Setting an owner
  records the setter's uid/euid for sigio_perm.
- [x] F_SETSIG/F_GETSIG (0 or 1-64). Plain SIGIO is sent with SI_KERNEL;
  any other signal is queued with si_code POLL_*, si_band and si_fd
  (also in signalfd's ssi_band/ssi_fd).
- [x] Events, as Linux sends them: pipes and FIFOs (every read/write
  attempt, splice/tee, close), unix sockets (data, connections, shutdown,
  peer close), inotify (each queued event), terminals and pty masters
  (input that became readable; echoes once per write), inet sockets
  (datagrams, connections, data, FIN twice; measured when the stack
  changes, as they have no event hooks). Regular files drop O_ASYNC.
- [x] F_DUPFD_QUERY, F_CREATED_QUERY (set by an open that created the file).
- [x] F_SET_RW_HINT/F_GET_RW_HINT per inode (owner only, 0-5);
  F_GET_FILE_RW_HINT EINVAL as Linux 7.0.
- [x] F_SETFL: O_DIRECT kept on tmpfs/ext2-4 files and pipes (pipes switch
  to packet mode), EINVAL elsewhere; O_NOATIME needs file ownership.
  Unknown commands check the descriptor first (EBADF).
- [x] Test `sigio` (identical to Linux 7.0).

## Remaining
- Inet sockets: no POLL_OUT (send space) or POLL_HUP; rechecks lag a tick
  when the socket was busy.
- Writers' POLL_OUT on unix sockets, and SIGURG (out-of-band data).
