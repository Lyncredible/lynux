# 17 Accounting & /proc accuracy

- [x] `task/acct.rs`: per-thread user/system time by tick sampling (1 kHz), folded into the process on thread exit and into the parent on reap; system user/sys/idle ticks, context switches, forks, load average (5 s, Linux constants).
- [x] times(2), getrusage(SELF/CHILDREN/THREAD, ru_maxrss), wait4 rusage, CLOCK_PROCESS/THREAD_CPUTIME_ID and dynamic CPU clocks.
- [x] /proc/PID/stat (times, tpgid, nice, starttime, vsize, rss, layout), statm, status (VmSize/VmRSS/VmHWM, TracerPid, D/T/t states); /proc/stat, loadavg, uptime idle.
- [x] procfs files regenerate on reads from offset 0 (top rereads one open fd).
- [x] Tests: `acct` (C; also passes on host Linux), `proctools` (ps, top, uptime, free, bash `time`).
