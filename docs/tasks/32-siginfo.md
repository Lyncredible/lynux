# 32: Queued signals with siginfo

Goal: handlers, sigwaitinfo, signalfd and ptrace see who sent a signal,
and real-time signals queue as on Linux.

- [x] kill: SI_USER with si_pid (in the receiver's PID namespace) and
  si_uid; tgkill/tkill: SI_TKILL.
- [x] Real-time signals queue every instance (delivered in order with its
  details); standard signals coalesce while pending.
- [x] rt_sigqueueinfo / rt_tgsigqueueinfo (sigqueue, pthread_sigqueue):
  the caller's si_code/pid/uid/value kept; codes >= 0 and SI_TKILL only
  toward oneself (EPERM).
- [x] The recipient's RLIMIT_SIGPENDING (per queue): past it, sigqueue fails with EAGAIN;
  kill still delivers without details.
- [x] The details in signal frames, sigwaitinfo/sigtimedwait, signalfd
  (ssi_pid, ssi_uid, ssi_int/ptr) and PTRACE_GETSIGINFO.
- Tests: `siginfo` (C, matches Linux); `strace` checks si_pid/si_uid in
  strace's signal line and python's sigqueue + sigwaitinfo.
- Limits: the limit counts per pending set, not per user; kernel-sent
  signals (SIGPIPE, SIGALRM...) carry no details beyond SIGCHLD's.
