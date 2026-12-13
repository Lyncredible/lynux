# 74 Performance events: perf_event_open

- [x] Attribute checks as Linux (`perf_copy_attr`, `perf_event_open`):
  size/E2BIG with write-back, reserved bits, sample/read formats, branch
  and register masks, stack sizes, sigtrap/remove_on_exec,
  inherit_thread, clock ids, `perf_event_max_stack`, flags, pid/cpu,
  group fds.
- [x] Permissions: `kernel.perf_event_paranoid` (default 2),
  CAP_PERFMON/CAP_SYS_ADMIN, ptrace access for other processes.
- [x] Software events in counting mode: cpu-clock, task-clock, page faults
  (all/minor/major), context switches, CPU migrations; others count 0.
  Per task (with `inherit`/`inherit_thread`) or per CPU.
- [x] Read formats (time enabled/running, id, lost, group), ENOSPC for
  short reads; groups (members count while the leader is enabled).
- [x] ioctls: ENABLE/DISABLE/RESET (with FLAG_GROUP), ID, REFRESH, PERIOD,
  SET_OUTPUT, SET_FILTER, PAUSE_OUTPUT; enable_on_exec, remove_on_exec,
  prctl(PR_TASK_PERF_EVENTS_DISABLE/ENABLE).
- [x] sysctls: perf_event_paranoid, perf_event_max_sample_rate,
  perf_event_max_stack, perf_event_mlock_kb, ...
- [ ] Ring buffer (mmap), sampling records and overflow signals.
- [ ] Hardware PMU (hardware, cache, raw events; rdpmc).
- [ ] Tracepoints, breakpoints, uprobes/kprobes, BPF.
- [ ] Per-task events restricted to one CPU count on all CPUs.

Compare `tools/linux-ref.sh build/user/bin/perf` with
`python3 tests/run.py -k perf -v`.
