# 70 Filesystem event notification (fanotify)

- [x] `fanotify_init(2)` (300): requires `CAP_SYS_ADMIN`, validates init
  flags (`FAN_CLOEXEC`, `FAN_NONBLOCK`, class bits, `FAN_UNLIMITED_QUEUE`,
  `FAN_UNLIMITED_MARKS`, `FAN_REPORT_TID`) and `event_f_flags`.
- [x] `fanotify_mark(2)` (301): `FAN_MARK_ADD`, `FAN_MARK_REMOVE`,
  `FAN_MARK_FLUSH`, inode marks, `FAN_MARK_MOUNT` / `FAN_MARK_FILESYSTEM`
  marks, `FAN_MARK_ONLYDIR`, `FAN_MARK_DONT_FOLLOW`, `FAN_EVENT_ON_CHILD`,
  `FAN_ONDIR`, and `FAN_MARK_IGNORED_MASK` / `FAN_MARK_IGNORE`.
- [x] 24-byte `struct fanotify_event_metadata` delivery via `read(2)` with
  freshly installed target fd (honoring `event_f_flags`), event coalescing
  for consecutive `(inode, pid)` events, `poll`/`epoll`, and `FIONREAD`.

Compare `tools/linux-ref.sh build/user/bin/fanotify build/rootfs-base.cpio`
with `python3 tests/run.py -k fanotify`.
