# 09 Threads & futex

- [x] clone(CLONE_VM | CLONE_THREAD | CLONE_SETTLS ...), thread groups, exit_group.
- [x] futex wait/wake (+bitset, timeouts), set_tid_address/CLONE_CHILD_CLEARTID, robust list registration.
- [x] Covered by `basic` (pthreads) and real workloads: git index-pack threads, curl resolver thread, gitstatusd.
