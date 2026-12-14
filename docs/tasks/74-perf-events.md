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
- [x] Ring buffer (mmap): size and flag checks (EINVAL/EPERM as Linux),
  the user page (seqcount, count and times, data_head/tail, caps,
  pmc_width 48 as the KVM reference), writable (tail-respecting, LOST
  records, PERF_FORMAT_LOST) and read-only (overwrite) modes, watermark
  and wakeup_events wakeups with poll's take-once POLLIN, POLLHUP without
  a buffer, freed at the last munmap (not inherited by fork),
  SET_OUTPUT into another event's buffer.
- [x] PERF_RECORD_SAMPLE for page-fault events (each fault) and
  cpu-clock/task-clock (sampled on the tick by CPU time, so at most
  HZ samples a second in bursts of up to 16): every sample_type field in
  Linux order; callchains hold only the sampled IP; no user stack copy.
  exclude_user/kernel/idle, freq (clocks: 1e9/freq; others period 1),
  IOC_REFRESH limits.
- [ ] Side-band records (MMAP/MMAP2, COMM, FORK/EXIT, SWITCH), overflow
  signals (O_ASYNC SIGIO, sigtrap), write_backward, context-switch
  sampling, stack-walking callchains, perf_event_mlock_kb limits.
- [ ] Hardware PMU (hardware, cache, raw events; rdpmc).
- [ ] Tracepoints, breakpoints, uprobes/kprobes, BPF.
- [ ] Per-task events restricted to one CPU count on all CPUs.

Compare `tools/linux-ref.sh build/user/bin/perf` (and `perfring`) with
`python3 tests/run.py -k perf -v`.
