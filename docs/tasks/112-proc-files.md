# 112. /proc file layouts as Linux 7.0

`tests/scripts/proc-files.sh` compares, under Linux and Lynux, the keys and
field counts of /proc files that programs parse (values depending on the
machine, time or pids are left out).

- [x] Per-process: status, stat, statm, io, limits, smaps, smaps_rollup,
  maps, sched, schedstat, fdinfo, mountinfo, mountstats; the pid and task
  directories.
- [x] stat, loadavg, uptime, swaps, modules, sysvipc, net/dev, net/snmp,
  net/tcp, net/unix.
- [x] meminfo and vmstat: every key of Linux 7.0, in order and layout.
- [ ] cpuinfo keys; filesystems.
- [x] interrupts (per-CPU counts of the legacy lines, local timer,
  spurious, rescheduling and TLB interrupts; Linux's other rows read 0),
  softirqs (TIMER follows the local timer), pressure/{cpu,memory,io}.
- [ ] PSI triggers (writes to /proc/pressure files; mode 0666 on Linux).
- [ ] buddyinfo, zoneinfo, slabinfo, diskstats and partitions.
- [ ] net/netstat; the rest of /proc/net; the rest of /proc's top level.
