# 72 x86-64 Local Descriptor Table (modify_ldt)

- [x] Per-`Mm` LDT (8192 descriptors, allocated on first write, copied on
  `fork`, dropped on `execve`).
- [x] Loaded into the CPU: GDT LDT descriptor at 0x50, `lldt` when a CPU
  switches address space; installing a new LDT reaches other CPUs running
  the mm through the TLB-flush IPI.
- [x] Per-task ds/es/fs/gs selectors saved and restored on context switch
  (a nonzero fs/gs takes its base from the descriptor, as on Linux);
  selectors whose descriptor was removed are reloaded as null; `execve`
  and `ARCH_SET_FS/GS` null them; `ARCH_GET_FS/GS` read the live base;
  ptrace `user_regs_struct` reports them.
- [x] `modify_ldt(2)` (154): `func == 0` reads the zero-filled table up to
  `bytecount` (max 64 KiB), `func == 2` reads 128 zero bytes,
  `func == 1`/`0x11` writes with `fill_ldt` encoding (L never set, AVL
  only in modern mode), `contents == 3` only for modern not-present
  segments, `LDT_empty`/legacy zero clearing, 32-bit zero-extended return.
- [x] `MAP_32BIT`: bottom-up placement in [1 GiB, 2 GiB).

Compare `tools/linux-ref.sh build/user/bin/ldt` with
`python3 tests/run.py -k ldt`.
