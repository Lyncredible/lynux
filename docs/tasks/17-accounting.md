# 17 Accounting & /proc accuracy

- [x] `task/acct.rs`: per-thread user/system time by tick sampling (1 kHz), folded into the process on thread exit and into the parent on reap; system user/sys/idle ticks, context switches, forks, load average (5 s, Linux constants).
- [x] times(2), getrusage(SELF/CHILDREN/THREAD, ru_maxrss), wait4 rusage, CLOCK_PROCESS/THREAD_CPUTIME_ID and dynamic CPU clocks.
- [x] /proc/PID/stat (times, tpgid, nice, starttime, vsize, rss, layout), statm, status (VmSize/VmRSS/VmHWM, TracerPid, D/T/t states); /proc/stat, loadavg, uptime idle.
- [x] Event counts per thread, folded like CPU time: minor/major page faults (major: the fault read the disk), voluntary/involuntary context switches, blocks in/out. getrusage, wait4, /proc/PID/stat (min/maj flt, cmin/cmaj flt), status (`voluntary_ctxt_switches`), schedstat (runtime, run-queue wait, timeslices).
- [ ] /proc/PID/task/TID files show the process, not the thread.
- [x] procfs files regenerate on reads from offset 0 (top rereads one open fd).
- [x] Tests: `acct` (C; also passes on host Linux), `proctools` (ps, top, uptime, free, bash `time`).
