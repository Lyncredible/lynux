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
- [ ] listns lists only the caller's own namespaces; Linux lists every
  active one it may see (also Linux's devtmpfs mount namespace, id 10).
