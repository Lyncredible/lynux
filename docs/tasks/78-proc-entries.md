# 78: More /proc/PID entries

Linux's per-pid entry set, modes and owners, minus those listed under
Remaining. Test: `procent`, identical to Linux 7.0
(`tools/linux-ref.sh build/user/bin/procent`).

- [x] Entry modes as Linux (environ/auxv 0400, fd 0500, ns 0511, ...);
  entries and per-pid dirs owned by the task's euid while dumpable.
- [x] nlink: /proc, /proc/PID, task, net count subdirectories; others 2.
- [x] personality, mountstats, patch_state (-1), cpu_resctrl_groups,
  ksm_merging_pages/ksm_stat (no KSM), arch_status (AVX-512 line only
  when enabled), latency (header; writes accepted).
- [x] sched: Linux's layout; PELT and NUMA fields are 0. Writes accepted.
- [x] autogroup: empty, writes EINVAL (autogroup disabled).
- [x] attr/ (with smack/, apparmor/): reads and writes EINVAL.
- [x] loginuid/sessionid: per thread, inherited; only the task writes
  its own; changing a set one needs CAP_AUDIT_CONTROL; -1 unsets.
- [x] coredump_filter: base-0 parse, 9 bits, kept across fork/exec.
- [x] timerslack_ns and PR_SET/GET_TIMERSLACK: default 50000, 0 restores
  the clone-time value, RT threads none, others' need CAP_SYS_NICE.
- [x] projid_map (user namespace maps: uid, gid, projid).
- [x] timers: POSIX timers newest first, with notify kind and target.
- [x] Thread dirs lack task, autogroup, timens_offsets, mountstats,
  coredump_filter, timers, timerslack_ns.
- [x] io: read/write syscall counts and bytes (read, pread, readv,
  sendfile, copy_file_range...), block I/O; the process adds exited
  threads and reaped children. syscall: number, arguments, sp, pc (kept
  through stops, as orig_ax), "running". wchan: the Linux 7.0 function
  for the syscall and file kind (Node::wchan); stack: that frame plus the
  syscall entry (a preempted task: the interrupt exit), offsets 0. Read-time ptrace checks (stack also needs
  CAP_SYS_ADMIN). Tests `procio`, `wchan`.

## Remaining

- [ ] Block I/O counts (read_bytes, write_bytes) come from the block
  layer, not page-cache dirtying; cancelled_write_bytes is 0.
- [x] pagemap, clear_refs, map_files: see [88](88-pagemap.md).
- [x] coredump honours coredump_filter (task 28).
- [x] Directory order as Linux's: table order for /proc/PID, by name for
  /proc/sys, newest first on tmpfs (checked against Linux 7.0).
- [x] prctl: see [79](79-prctl.md).
