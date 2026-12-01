# 38 — OOM killer

- [x] User page faults keep a reserve (1/64 of memory) for the kernel; past
  it, the OOM killer picks the process with the highest badness (resident
  pages + oom_score_adj thousandths of memory; init and -1000 exempt),
  sends SIGKILL, and the faulting task retries once the victim is gone.
- [x] cgroup memory.max enforced (checked every 16 faults): an OOM kill
  within the cgroup; memory.events max/oom/oom_kill.
- [x] /proc/<pid>/oom_score, oom_score_adj (floor, CAP_SYS_RESOURCE),
  legacy oom_adj; inherited on fork; /proc/vmstat oom_kill.
- [x] Fix: a process killed in its own fault leaked its address space
  (exit_group from a frame holding the Mm).
- Kernel log lines as Linux ("Out of memory: Killed process N (comm) ...").
- Test: `oom` (also passes on Linux).
- Not done: memory.high throttling, reclaim/swap, oom.group.
