# 70 Filesystem event notification (fanotify)

- [x] `fanotify_init(2)` (300): Linux flag validation (class bits,
  `FAN_REPORT_FID`/`DIR_FID`/`NAME`/`TARGET_FID` combinations and
  notification-class requirement, `PIDFD` vs `TID`, `REPORT_MNT`,
  `ENABLE_AUDIT`), `event_f_flags`; unprivileged callers limited to
  fid/mount-id groups without admin flags.
- [x] `fanotify_mark(2)` (301): add/remove/flush; inode, mount and
  filesystem marks (kept and flushed separately); `ONLYDIR`, `DONT_FOLLOW`,
  `EVENT_ON_CHILD`, `ONDIR`, `IGNORED_MASK`/`IGNORE`; mask validation
  (unknown bits, permission events need a content class, `FS_ERROR` only
  on filesystem marks, inode/dir-entry events need a fid group and no
  mount mark); unprivileged groups get `EPERM` for mount/filesystem marks.
- [x] 24-byte `struct fanotify_event_metadata` delivery via `read(2)` with
  freshly installed target fd (honoring `event_f_flags`), event coalescing
  for consecutive `(inode, pid)` events, `poll`/`epoll`, and `FIONREAD`.
- [ ] Fid groups: adding a mark returns `EOPNOTSUPP` (as on a Linux
  filesystem without export operations) until Lynux filesystems export
  file handles (`name_to_handle_at`); then fid info records and
  create/delete/move/attrib/self events.
- [ ] Permission events (`FAN_*_PERM`) are accepted on content-class groups
  but not generated.

Compare `tools/linux-ref.sh build/user/bin/fanotify build/rootfs-base.cpio`
with `python3 tests/run.py -k fanotify`.
