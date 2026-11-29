# 14 Named AF_UNIX sockets

- [x] `net/unix.rs` rewrite: SOCK_STREAM / SOCK_SEQPACKET / SOCK_DGRAM; per-socket receive queues (256 KiB), no pipes.
- [x] Filesystem names (socket inode, EADDRINUSE, ECONNREFUSED/ENOENT), abstract names, autobind; listen/accept with backlog, nonblocking connect/accept, poll.
- [x] SCM_RIGHTS (fds in flight, MSG_CMSG_CLOEXEC, MSG_CTRUNC), SO_PASSCRED/SCM_CREDENTIALS, SO_PEERCRED, MSG_PEEK/TRUNC/WAITALL, shutdown.
- [x] Process-shared futexes in MAP_SHARED memory keyed by physical page (sem_open/pshared semaphores across processes).
- [x] Tests: `unix` (C; same assertions pass on host Linux), `unix-py` (multiprocessing fork/spawn/forkserver, send_fds, socketserver, asyncio).
- [ ] tmux (needs task 15 PTYs).
