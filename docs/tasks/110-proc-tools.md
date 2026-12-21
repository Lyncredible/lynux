# 110. Process tools as on Linux

`tests/scripts/proc-tools.sh` runs util-linux and coreutils process tools
under Linux and Lynux (`make test-abi`): prlimit, nice, renice, ionice,
chrt, taskset, timeout, kill, getconf, xargs, unshare, nsenter, setsid,
nohup, env. Both guests have 2 CPUs and 2 GiB.

- [x] All compared lines match Linux 7.0.
- [x] sched_getattr: a fair task's runtime is EEVDF's slice,
  0.7 ms * (1 + ilog2(min(CPUs, 8))); real-time policies report 0.
- [x] sched_rr_get_interval: 100 ms for SCHED_RR, 0 for SCHED_FIFO, the
  fair slice in whole jiffies (HZ 1000) otherwise.
- [x] sched_get_priority_max/min: 0 for SCHED_DEADLINE and SCHED_EXT.
- [x] kernel.watchdog_cpumask lists every CPU (seen once the reference
  had 2 CPUs).
- [ ] lsns order: namespace inode numbers and ids (task 111).
- Left out: pids, times and RAM-sized limits (CHILD_MAX).
