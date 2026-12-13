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

## Remaining

- [ ] io (I/O accounting), syscall, wchan, stack.
- [ ] pagemap, clear_refs, map_files.
- [ ] coredump honouring coredump_filter (uses the default 0x33).
- [ ] Directory order: getdents lists by name (Linux: table order for
  procfs, newest first on tmpfs).
- [ ] prctl: unknown options return 0, not EINVAL; PDEATHSIG,
  CHILD_SUBREAPER, PR_SET_VMA, PR_SET_MM, THP_DISABLE, ... not implemented.
