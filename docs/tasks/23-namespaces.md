# 23: Namespaces and scheduling attributes

Goal: `unshare`, `nsenter`, `chrt`, `ionice`, `taskset` and `prlimit` work
as on Linux.

## Part 1
- [x] Namespace set per process (`ns.rs`): UTS (hostname, domainname),
  mount (`path::MntNs`, own copy of the mount table; mounts are private,
  with no propagation), and IPC (identity only; no SysV IPC exists).
- [x] unshare(2): CLONE_NEWNS/NEWUTS/NEWIPC, CLONE_FS, CLONE_FILES,
  CLONE_SYSVSEM. clone with CLONE_NEW* flags. setns(2) with a namespace
  file or a pidfd; joining a mount namespace moves root and cwd to its
  root. All need CAP_SYS_ADMIN; mnt also needs CAP_SYS_CHROOT.
- [x] `/proc/<pid>/ns/*` magic links ("uts:[ino]", nsfs inode numbers);
  `/proc/<pid>/mounts` and `mountinfo` per namespace; uname,
  sethostname/setdomainname, `/proc/sys/kernel/{hostname,domainname}`.
- [x] mount/umount need CAP_SYS_ADMIN. Unmounting a filesystem that is
  still mounted in another namespace only removes this namespace's entry.
- [x] Scheduling: SCHED_OTHER/BATCH/IDLE/FIFO/RR, RESET_ON_FORK, and
  sched_setattr/getattr. RT and raising priority need CAP_SYS_NICE.
  ioprio_get/set (RT class needs CAP_SYS_ADMIN or CAP_SYS_NICE).
  setpriority permission rules (EPERM for others, EACCES for lowering nice).
  Policy and RT priority are per thread; nice and ioprio are per process.
  The scheduler stays round-robin for every policy.
- Limits: namespaces belong to the process, so a multithreaded process
  can't unshare or join them (EINVAL), and CLONE_THREAD can't create them.
  User, PID, network, cgroup and time namespaces exist only as the initial
  ones (EINVAL to create). SCHED_DEADLINE is unsupported.

Tests: `ns` (C), `ns-tools` (util-linux workload).
