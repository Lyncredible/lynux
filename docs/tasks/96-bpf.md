# 96: bpf(2)

Was: ENOSYS (the last Linux syscall Lynux lacked).

- [x] Maps: array (mmapable), hash, queue, stack. Linux's create
  validation (flags per type, sizes, name, attr tail), element ops and
  flags, iteration, lookup-and-delete, freeze, RDONLY/WRONLY fds,
  object info, map IDs (next ID, fd by ID), fdinfo, `anon_inode:bpf-map`.
- [x] Root only by default: kernel.unprivileged_bpf_disabled (2; 1 is
  final; CAP_SYS_ADMIN to write).
- [ ] Programs: BPF_PROG_LOAD (socket filters; verifier, interpreter),
  SO_ATTACH_BPF, BPF_PROG_TEST_RUN.
- [ ] Other map types (per-CPU, LRU, ring buffer, prog/map-in-map
  arrays), batch ops, bpffs pinning, BTF, links.
- Gap: freezing fails with EBUSY once a writable mapping was ever made
  (Linux: only while one exists).
- Test: `bpfmap` (Linux output).
