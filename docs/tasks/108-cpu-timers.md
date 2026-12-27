# 108. CPU-time timers

Linux counts down some timers in CPU time rather than wall time.

- [x] setitimer(ITIMER_VIRTUAL) and setitimer(ITIMER_PROF) count user time
  (user plus system for ITIMER_PROF) and send SIGVTALRM or SIGPROF;
  getitimer reads the time left. Neither runs while the process sleeps.
- [x] timer_create on CLOCK_PROCESS_CPUTIME_ID (2), CLOCK_THREAD_CPUTIME_ID
  (3) and the clock ids that clock_getcpuclockid and pthread_getcpuclockid
  return, with relative and absolute (TIMER_ABSTIME) times. A thread clock
  must be a thread of the caller's own process (EINVAL otherwise).
- [x] An absolute time on a CLOCK_THREAD_CPUTIME_ID timer is on the
  creating thread's clock, whichever thread sets it (it used the setter's).
  Once a timer's thread or process is gone, timer_gettime reads all zeros
  and timer_settime fails with ESRCH (it showed the old deadline).
- [x] RLIMIT_CPU: SIGXCPU at the soft limit, which then moves up a second
  (so the signal repeats each second, as Linux), and SIGKILL at the hard
  limit.
- [x] Test cputimers burns CPU and checks each timer; it passes on the
  Linux reference kernel too.
- [x] CPU time is exact in the clocks, getrusage, times, wait4 and
  /proc/PID/stat, split into user and system as the ticks were (test
  `cpuexact`). As on Linux, ITIMER_VIRTUAL, ITIMER_PROF, RLIMIT_CPU and
  SIGCHLD's times count ticks, and timers are looked at each tick.
- [ ] A cgroup's cpu.stat counts ticks.
- [ ] On an overloaded host a thread's end or a madvise can take milliseconds
  of CPU time, maybe waiting for a paused CPU to flush its TLB.
