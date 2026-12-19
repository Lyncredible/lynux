# 108. CPU-time timers

Linux counts down some timers in CPU time rather than wall time. Lynux
accepts them but never fires them.

- [ ] setitimer(ITIMER_VIRTUAL) and setitimer(ITIMER_PROF): count user
  time (and user plus system time for ITIMER_PROF) and send SIGVTALRM or
  SIGPROF. Today both store nothing and getitimer reads zero.
- [ ] timer_create on CLOCK_PROCESS_CPUTIME_ID (2), CLOCK_THREAD_CPUTIME_ID
  (3) and the per-process and per-thread CPU clock ids that clock_getcpuclockid
  and pthread_getcpuclockid return. Today these are EINVAL.
- [ ] RLIMIT_CPU: SIGXCPU at the soft limit and SIGKILL at the hard limit.
- [ ] A test that burns CPU and checks each timer fires, verified against the
  Linux reference kernel.
