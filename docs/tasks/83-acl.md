# 83: POSIX ACLs

`kernel/src/fs/acl.rs` (Linux fs/posix_acl.c). Tests: `acl` (C,
identical to Linux 7.0), `acltools` (getfacl/setfacl, `ls` `+`, `cp -a`,
`tar --acls`).

- [x] system.posix_acl_access/default: version 2 (else EOPNOTSUPP),
  posix_acl_valid order and mask rules (EINVAL), ids through the user
  namespace, owner or CAP_FOWNER (EPERM); default ACLs on directories
  only (EACCES); empty removes; an access ACL the mode expresses only
  sets the mode (setgid dropped outside the group).
- [x] Permission checks for non-owners with group bits (named users and
  groups through the mask; capabilities still override).
- [x] chmod rewrites owner/mask(or group)/other entries.
- [x] Creation (open, mkdir, mknod, AF_UNIX bind) in a directory with a
  default ACL: umask ignored, ACL masked by the mode, directories inherit
  the default.
- [x] tmpfs and ext2/3/4 (the ext4_acl on-disk format; the ext tests check
  the bytes with debugfs and read a host-made ACL).

- [x] O_TMPFILE: created like any file (mode, umask or default ACL,
  owner, setgid directory) on tmpfs, linkable unless O_EXCL (ENOENT),
  shown as "dir/#ino (deleted)"; O_CREAT or read-only EINVAL before the
  lookup. Test `tmpfile`.
- [x] /proc/PID/fd: the process itself may always enter it (Linux
  proc_fd_permission); unlinked open files read " (deleted)".

## Remaining

- [ ] O_TMPFILE on ext2/3/4 (an anonymous tmpfs file there; linkat EXDEV).
