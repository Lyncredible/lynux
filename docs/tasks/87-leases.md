# 87: File leases, dnotify

Was: F_SETLEASE, F_GETLEASE and F_NOTIFY were EINVAL; fcntl allowed any
command on O_PATH descriptors; concurrent writes to a terminal could
interleave.

- [x] Leases (fs/locks.rs, as Linux generic_add_lease/__break_lease): owner
  or CAP_LEASE; regular files only; conflicting opens (per-inode read-only
  and writable open counts) give EAGAIN; upgrade, downgrade and F_UNLCK of
  one's own lease; leases-enable.
- [x] Breaking: opens and truncate(2) break conflicting leases (writers:
  removal, readers: downgrade), signalling the holder (SIGIO, or the
  F_SETSIG signal with POLL_MSG and si_fd). O_NONBLOCK openers get
  EWOULDBLOCK; others wait for the release or lease-break-time.
  F_GETLEASE shows the target type while breaking; setting a lease makes
  the setter the file's owner, removing it clears owner and F_SETSIG.
- [x] /proc/locks and fdinfo LEASE lines (ACTIVE, BREAKING).
- [x] dnotify: F_NOTIFY masks per fd table and open file, OR-ed when
  re-armed, one-shot unless DN_MULTISHOT; events on the directory and its
  entries (DN_RENAME from fsnotify's FS_RENAME); removed on close or with
  no events; dir-notify-enable.
- [x] fcntl on O_PATH: only the F_DUPFD/F_GETFD/F_SETFD/F_GETFL/query
  commands (check_fcntl_cmd), else EBADF.
- [x] Terminal writes are atomic per write(2) (atomic_write_lock).
- [x] Test `leases` (identical to Linux 7.0).

## Remaining
- Lease breakers are not listed in /proc/locks ("-> LEASE  BREAKER").
- Delegations, layouts (NFS server only).
