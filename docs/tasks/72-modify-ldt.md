# 72 x86-64 Local Descriptor Table (modify_ldt)

- [x] Per-`Mm` LDT table (inherited across `fork`, cleared on `execve`).
- [x] `modify_ldt(2)` (154): `func == 0` (read LDT), `func == 2` (read
  default zeroed LDT), `func == 1` (legacy write ignoring `useable`/`lm`),
  `func == 0x11` (modern write), `LDT_empty` clearing, exact 64-bit x86
  segment descriptor bit encoding, and Linux x86-64's 32-bit zero-extended
  return ABI.

Compare `tools/linux-ref.sh build/user/bin/ldt build/rootfs-base.cpio`
with `python3 tests/run.py -k ldt`.
