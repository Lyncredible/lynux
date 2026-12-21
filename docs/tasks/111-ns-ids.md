# 111. Namespace ids as Linux 7.0

Linux 7.0 gives every namespace a 64-bit id besides its nsfs inode
number. `tests/user/nsids.c` checks both against Linux.

- [x] Initial namespaces' inode numbers: PROC_*_INIT_INO, including mnt
  (0xEFFFFFF8) and net (0xEFFFFFF9).
- [x] Ids: ipc 1, uts 2, user 3, pid 4, cgroup 5, time 6, net 7, mnt 8;
  new namespaces count from 11, never reusing one (Linux takes 9 and 10
  while booting).
- [x] NS_GET_ID, NS_GET_MNTNS_ID, NS_GET_{PID,TGID}_{FROM,IN}_PIDNS.
- [x] NS_MNT_GET_INFO, NS_MNT_GET_NEXT/PREV (a new descriptor for the
  adjacent mount namespace the caller administers). Version 0's 16 bytes
  are written whatever the size; under 16, ENOTTY.
- [x] statmount/listmount mnt_ns_id and listns use the ids; listns'
  owner filter leaves out the user namespace itself.
- [x] /proc/PID/ns/pid_for_children opens (ENOENT before) once the new
  pid namespace has its init.
- [x] listns lists every live namespace (held by a task, an open or
  bind-mounted nsfs file, or a namespace it owns) to a caller with
  CAP_SYS_ADMIN over the initial user namespace; to others, their own and
  those owned by user namespaces they administer. An owner filter must
  name a live user namespace (else EINVAL).
- [x] Namespaces are made in Linux's order (mnt, uts, ipc, pid, net,
  time), which orders their ids.
- Not kept: Linux's own boot-time mount namespace (devtmpfs, id 10).
