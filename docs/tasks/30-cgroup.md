# 30: cgroup v2

Goal: the `cgroup2` filesystem as container tools and scripts use it.

- [x] One hierarchy (`mount -t cgroup2`, statfs CGROUP2_SUPER_MAGIC) with
  the cpu, memory and pids controllers; `mkdir`/`rmdir` (EBUSY while
  populated or with children), `cgroup.max.depth`/`max.descendants`.
- [x] Membership: one cgroup per process, inherited at fork; moved by
  writing `cgroup.procs` (0 = self). `/proc/<pid>/cgroup` (`0::/path`),
  `/proc/cgroups`, `cgroup.events` (populated), `cgroup.stat`.
- [x] Controllers: `cgroup.controllers`/`cgroup.subtree_control`; the "no
  internal processes" rule for domain controllers (memory) as Linux.
- [x] pids: `pids.max` enforced at fork/clone (EAGAIN, counted in
  `pids.events`), `pids.current` (tasks).
- [x] cpu: `cpu.stat` usage, charged per tick to the cgroup and its ancestors
  (kept across exit, migration and rmdir of children); memory:
  `memory.current` counts the user and shmem pages charged here or below.
  As Linux's memcg, a page stays charged to the cgroup that allocated it
  until it is freed: moving a process moves none of its charges, and a
  removed cgroup's pages still count in its parents.
  `cpu.max`, `cpu.weight`, `memory.max/high/low/min` are validated and kept
  but not enforced.
- Tests: `cgroup` (C, matches Linux) and `cgroup-tools` (a dash "jail"
  refusing a fork, `ps -o cgroup`, findmnt/stat -f, python accounting).
- Limits: no cgroup namespaces (CLONE_NEWCGROUP is a no-op), threaded
  cgroups, freezer, io/cpuset controllers, or BPF device control.
- [ ] memory.current counts no page cache, page tables or kernel memory
  (Linux charges these too), and charges are exact rather than in
  per-CPU batches of 64 pages.
