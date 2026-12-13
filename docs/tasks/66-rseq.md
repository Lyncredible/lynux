# 66 Restartable sequences (rseq)

- [x] `AT_RSEQ_FEATURE_SIZE` (27 = 28) and `AT_RSEQ_ALIGN` (28 = 32) in ELF
  auxiliary vector so glibc registers `rseq` automatically on every thread.
- [x] `rseq(2)` (334): per-thread registration/unregistration (`EBUSY`,
  `EPERM` on signature mismatch, `EINVAL`, `EFAULT`), inherited across
  `fork`, not inherited by `CLONE_VM` threads, cleared on `execve`.
- [x] `notify_resume` on context switch / preemption and before signal
  frame delivery: updates `cpu_id_start`, `cpu_id`, `node_id`, `mm_cid`,
  aborts interrupted critical sections to `abort_ip` after verifying the
  4-byte signature at `abort_ip - 4`, and delivers `SIGSEGV` on signature
  mismatch or invalid `rseq_cs`.

Compare `tools/linux-ref.sh build/user/bin/rseq build/rootfs-base.cpio`
with `python3 tests/run.py -k rseq`.
