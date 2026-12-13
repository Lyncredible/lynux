# 62 x86-64 I/O port permissions (ioperm, iopl)

- [x] Per-task TSS I/O permission bitmap (8192 bytes + trailing 0xff byte)
  cached per CPU via `Arc::ptr_eq` to avoid redundant copies on context switch.
- [x] `ioperm(2)` (173): range validation before `CAP_SYS_RAWIO`, per-thread
  bitmap inherited across `fork`/`clone` and preserved across `execve`.
- [x] `iopl(2)` (172): modern Linux emulation (all-zero TSS bitmap at level 3,
  `EFLAGS.IOPL` stays 0, `CLI`/`STI` `#GP` fixup as no-ops at level 3,
  lowering to `< 3` restores the saved `ioperm` bitmap).

Compare `tools/linux-ref.sh build/user/bin/ioperm build/rootfs-base.cpio`
with `python3 tests/run.py -k ioperm`.
