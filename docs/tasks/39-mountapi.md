# 39 — New mount API; read-only mounts enforced

- [x] fsopen/fsconfig/fsmount: a filesystem context (source, ro/rw,
  per-type parameters, unknown ones refused with a message read from the
  fd), CMD_CREATE, a detached mount fd usable before it is attached.
- [x] open_tree (O_PATH, or OPEN_TREE_CLONE: a detached bind), move_mount
  (attach a detached mount, move an attached one, by fd or path), fspick +
  CMD_RECONFIGURE (superblock ro/rw), mount_setattr (MOUNT_ATTR_RDONLY;
  propagation accepted).
- [x] Read-only is enforced: per mount (bind remount, mount_setattr) and
  per superblock (remount, fspick); EROFS from open for write/truncate/
  create, mkdir/mknod/unlink/rename/link/symlink, truncate, chmod/chown,
  utimensat (devices, FIFOs and sockets stay usable). /proc/mounts and
  mountinfo show both.
- [x] Fix: MS_REMOUNT|MS_BIND on a bind mount did nothing; mounts sharing a
  root node (clones) are told apart by their target.
- [x] A mount, or a superblock, with a regular file open for writing
  can't be made read-only: mount_setattr, MS_REMOUNT (with or without
  MS_BIND) and fspick's reconfigure give EBUSY, as Linux's mount writer
  count does. Other mounts of the same directory are unaffected.
- [x] Reconfigure takes tmpfs `size` and `nr_inodes` (`mountapi`) and
  devpts `mode` and `gid` for new ptys, by fsconfig or MS_REMOUNT
  (`ptsreconf`, output as Linux 7.0's).
- Tests: `mountapi` (C; the read-only sections match Linux), `mountcli` (mount(8): bind,
  ro bind remount, move, remount ro/rw). Ubuntu's libmount is built without
  the fd-based API, so mount(8) itself still uses mount(2).
- [x] Count writers on their original mount through moves, overmounts,
  namespace copies and attachment of a detached tree. `mntwriters` checks
  per-mount and filesystem-wide EBUSY against Linux 7.0.
- Not done: MOVE_MOUNT_BENEATH, AT_RECURSIVE clones of submounts, idmapped
  mounts. See [116](116-atime-mount-flags.md) for mount flags.
