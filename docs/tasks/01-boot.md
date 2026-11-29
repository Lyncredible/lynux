# 01 Boot & serial

- [x] PVH ELF note; QEMU `-kernel` enters `_start32` (32-bit, paging off).
- [x] Boot page tables: identity + HHDM (`0xffff800000000000`) for 0..4GiB, kernel at `-2GiB`.
- [x] Long mode, call `kernel_entry(start_info)`.
- [x] COM1 serial console, `kprintln!`, panic handler.
- [x] isa-debug-exit for test pass/fail; `tests/run.py` harness; CI.
