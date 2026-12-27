# 21 Event APIs

Gaps found by probing the extra rootfs (`selectors`/asyncio, `tail -f`, tar, ...).

- [x] epoll (213, 232, 233, 281, 291, 441): level, edge (ET), ONESHOT, nested
  epoll with loop detection, close semantics (entry keyed by fd + open file,
  dropped with the file's last descriptor), sigmask, pwait2 timespec.
  ET reports again only after some pollable object changed state since the
  last report (global poll generation): never misses an edge, may repeat one.
  Scans round-robin across waits; delivery marks of events that fail to
  copy out are rolled back.
- [x] TCP accept queue: listeners keep up to 4 spare Listen-state sockets
  after every packet batch, within the free accept-queue room (backlog + 1,
  as Linux), so connect bursts queue instead of getting RST. A full queue
  resets new SYNs (Linux drops them and the client retries).
- [x] inotify (253-255, 294): watches keyed by (dev, ino); events from VFS
  syscalls (open/close/read/write/truncate, create/unlink/rename/link,
  chmod/chown/utimes/xattr) to the inode and, with the name, to its parent
  directory: the resolved entry, or for descriptors the entry they were
  opened through (shared per (dir, name, inode), moved by rename). Rename cookies, ONESHOT, MASK_ADD,
  MASK_CREATE, ONLYDIR, DONT_FOLLOW, event merging, queue overflow,
  FIONREAD. IN_DELETE_SELF + IN_IGNORED once the last link and descriptor
  are gone. Not reported: mmap writes, IN_UNMOUNT.
- [x] openat2 (437): RESOLVE_BENEATH, IN_ROOT, NO_SYMLINKS, NO_MAGICLINKS,
  NO_XDEV, CACHED (EAGAIN); extensible-struct size checks. GNU tar needs it.
- [x] pidfd_open, pidfd_send_signal, pidfd_getfd (434, 424, 438); pidfds
  poll readable on exit. waitid (247) incl. P_PIDFD, WNOWAIT, WSTOPPED,
  WCONTINUED, PIDFD_NONBLOCK (EAGAIN), CLONE_PIDFD, PIDFD_THREAD (test `pidfdthr`).
- [x] The thread that takes a process's signal is picked as it is sent, and
  another once that one blocks it or ends (tests `sigpick`, `sigstorm`); one waiting in sigtimedwait can be picked
  (tests `sigwaits`, `sigloss`).
- [x] A child's CPU times in SIGCHLD; an ended process with a tracer that
  isn't its parent is the tracer's first, then the parent's (test
  `childsig`). Any thread's number names its process for kill, prlimit,
  getpgid, cgroup.procs and the like; nice values and I/O priorities are
  per thread (test `bytid`).
- [x] /proc/TID of a thread that isn't the first, unlisted (test `proctid`).
- [x] /proc/PID's files and directories held open past its end: ESRCH, text
  already made still read; pidfd_send_signal takes the directory (test
  `procgone`).
- [x] /proc/PID of a zombie, or of a process whose first thread ended before
  others: the first thread's name, number, state and numbers stay (it counts
  in Threads and task/), its memory, files and namespaces are gone (tests
  `zomb`, `zombown`, `pidreuse`).
- [ ] /proc/PID/fdinfo files held open past the end (not measured).
- [x] Credentials: per-process real/effective/saved/fs uid and gid with the
  Linux set*id rules, PR_SET_DUMPABLE, auxv/`/proc/<pid>/status` ids.
  pidfd_getfd, process_vm_* and ptrace attach require privilege or matching
  ids plus a dumpable target; kill, tgkill and pidfd_send_signal use the
  Linux signal permission rule. RESOLVE_CACHED always gives EAGAIN (no
  cache-only walk). File permissions: task 22.

- [x] poll and epoll tell what Linux's drivers do (POLLRDNORM, POLLWRNORM,
  POLLWRBAND), and epoll takes the files that have a poll operation there:
  proc's but /proc/PID's, sysfs's, cgroups', not /dev/null (test `pollnorm`,
  output as Linux 7.0's). io_uring tries a write before it waits for
  POLLOUT (test `pollfirst`); a blocking one to /dev/kmsg, that Linux keeps
  waiting, is done at once.
- [x] POLLPRI | POLLERR for changes: of the mounts (/proc/PID/mounts,
  mountinfo), of cgroup.events, of the host and domain names (test
  `pollchg`, output as Linux 7.0's). Not of other cgroup files (memory.events,
  pids.events), nor of sysfs attributes.
- [x] Unix sockets take what the sender's SO_SNDBUF allows, by the memory of
  each message (truesize), and max_dgram_qlen + 1 datagrams from sockets the
  receiver isn't connected to; poll follows. A read or write of any size or
  number of buffers is one message, for all sockets but streams (test
  `unixqueue`, output as Linux 7.0's).
- [x] epoll's ready list (`PollHead`): pipes, unix sockets, eventfds, timerfds,
  signalfds, terminals and epoll files say what changed, so EPOLLET entries
  are told once for each event and events come in Linux's order (test
  `epollready`, output as Linux 7.0's). Epoll files nest 4 deep, with Linux's
  limits on paths (test `epollwake`).
- [x] The same for TCP, UDP, raw, ping, netlink and packet sockets (test
  `epollnet`, output as Linux 7.0's). TCP polls as writable once a third of its
  buffer is free.
- [x] So do pidfds, inotify, fanotify, message queues, userfaultfds, seccomp
  listeners and io_uring rings (test `epollmore`).
- [ ] The other files (perf events, cgroup.events, ...)
  don't: epoll asks them each time, and unrelated wakeups repeat EPOLLET events.

Tests: `epoll`, `inotify`, `procfd` (all checked against the host kernel), `events`
(asyncio TCP echo with 16 concurrent clients, asyncio subprocess, `tail -f`,
`tail -F` across a log rotation, tar round trip of /etc, Python pidfd + waitid).
- [ ] A read whose buffer faults after a whole pipe buffer or stream message
  gives EFAULT and keeps all of it; Linux gives the part before.
