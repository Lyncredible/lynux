# 35 — pivot_root, mount moves, chroot-relative mounts

- [x] pivot_root(2): EBUSY when new_root/put_old are on the current root's
  mount, EINVAL when new_root is not a mount or put_old is not beneath it;
  the old root (initramfs too, as Linux with nullfs) goes to put_old;
  roots and cwds at the old root move to the new one; `pivot_root(".", ".")`.
- [x] mount(MS_MOVE) with submounts (ELOOP into itself); processes inside
  keep their place.
- [x] umount2: the topmost mount at the path; MNT_DETACH takes submounts.
- [x] Mount targets in namespace path space (chroot records its root
  path); /proc/<pid>/mounts and mountinfo show what is reachable from the
  root, relative to it; setns(mnt) enters the namespace's root.
- [ ] Bind mounts of one directory are indistinguishable by node (a bind
  of `/` cannot be the new root); no propagation.
- Tests: `pivot` (vs reference Linux); `container` (util-linux `unshare`,
  `pivot_root`, `umount -l`, `mount --move`, `findmnt`, `chroot`).
- [x] Review fix: after pivot_root, working directories are recomputed
  against the root each process ends up with (cwd under the new root of a
  process whose root was the old one).
- [x] umount2 without MNT_DETACH gives EBUSY while the mount is in use (MNT_FORCE too): an open file (O_PATH, a directory, unlinked), a working directory, an executable or file mapping, a process chrooted into it, in any process of the namespace; a file open through another bind mount doesn't count. Test: `umountbusy` (same assertions pass on Linux).
