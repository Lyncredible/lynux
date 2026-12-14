# 96: bpf(2)

Was: ENOSYS (the last Linux syscall Lynux lacked).

- [x] Maps: array (mmapable), hash, queue, stack. Linux's create
  validation (flags per type, sizes, name, attr tail), element ops and
  flags, iteration, lookup-and-delete, freeze, RDONLY/WRONLY fds,
  object info, map IDs (next ID, fd by ID), fdinfo, `anon_inode:bpf-map`.
- [x] Root only by default: kernel.unprivileged_bpf_disabled (2; 1 is
  final; CAP_SYS_ADMIN to write).
- [x] Programs: BPF_PROG_LOAD for socket filters. Verifier (path walk
  with scalar bounds, stack spills, null checks, bounded loops, infinite
  loop detection, pruning by state containment and liveness; Linux's
  errnos), interpreter (all ALU/JMP/JMP32 ops incl. cpu v4, atomics,
  LD_ABS/IND, bpf-to-bpf calls), helpers (maps, queue/stack, skb loads,
  time, random, socket cookie/uid, trace_printk), tag (SHA-256),
  object info, IDs, fdinfo, `anon_inode:bpf-prog`, verifier log.
- [x] BPF_PROG_TEST_RUN (socket filters), SO_ATTACH_BPF / SO_DETACH_BPF.
- [ ] Other program types (kprobe, tracepoint, XDP, cgroup, ...), BTF,
  kfuncs, tail calls, the instruction trace in the verifier log
  (level 1 logs only the error and the summary), JIT.
- Gaps: reads of `struct bpf_map` through a map pointer are refused
  (Linux allows them via BTF); attached filters see no socket (cookie
  0, uid 65534).
- [ ] Other map types (per-CPU, LRU, ring buffer, prog/map-in-map
  arrays), batch ops, bpffs pinning, BTF, links.
- Gap: freezing fails with EBUSY once a writable mapping was ever made
  (Linux: only while one exists).
- [ ] From #153's review: map.rs RUNNING/GRAVE handover has a narrow
  window where a looked-up element can be freed; non-root PROG_LOAD gets
  the privileged verifier (Linux: unprivileged rules, or EPERM when
  `kernel.unprivileged_bpf_disabled`).
- Tests: `bpfmap`, `bpfprog`, `bpfverify` (Linux output).
