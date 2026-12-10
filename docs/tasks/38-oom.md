# 38 — OOM killer

- [x] User page faults keep a reserve (1/64 of memory) for the kernel; past
  it, the OOM killer picks the process with the highest badness (resident
  pages + oom_score_adj thousandths of memory; init and -1000 exempt),
  sends SIGKILL, and the faulting task retries once the victim is gone.
- [x] cgroup memory.max enforced: every user page (fault, MAP_POPULATE,
  mlock, kernel copies to user memory) is charged to each limited cgroup
  above the process; every 16 pages of its own, a group's usage is checked
  on the way back to user mode, and an OOM kill made within it.
  memory.events max/oom/oom_kill.
- [x] /proc/<pid>/oom_score, oom_score_adj (floor, CAP_SYS_RESOURCE),
  legacy oom_adj; inherited on fork; /proc/vmstat oom_kill.
- [x] Fix: a process killed in its own fault leaked its address space
  (exit_group from a frame holding the Mm).
- Kernel log lines as Linux ("Out of memory: Killed process N (comm) ...").
- Test: `oom` (also passes on Linux).
- Differs from Linux: a kernel copy past the limit kills (Linux fails the
  copy with EFAULT), since checks are batched rather than per page.
- Not done: memory.high throttling, reclaim/swap, oom.group.
