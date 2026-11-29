# 21 Event APIs

Gaps found by probing the extra rootfs (`selectors`/asyncio, `tail -f`, tar, ...).

- [x] epoll (213, 232, 233, 281, 291, 441): level, edge (ET), ONESHOT, nested
  epoll with loop detection, close semantics (entry keyed by fd + open file,
  dropped with the file's last descriptor), sigmask, pwait2 timespec.
  ET reports again only after some pollable object changed state since the
  last report (global poll generation): never misses an edge, may repeat one.
- [x] TCP accept queue: listeners keep spare Listen-state sockets topped up
  after every packet batch, so connect bursts queue up to the backlog
  instead of getting RST.
- [ ] inotify (`tail -f`)
- [ ] openat2 (tar), pidfd_open, /proc/self/mountinfo
- [ ] python multiprocessing.Pool prints nothing

Tests: `epoll` (checked against the host kernel), `events` (asyncio TCP echo
with 16 concurrent clients, asyncio subprocess).
