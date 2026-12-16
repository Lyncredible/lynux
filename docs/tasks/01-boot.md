# 01 Boot & serial

- [x] PVH ELF note; QEMU `-kernel` enters `_start32` (32-bit, paging off).
- [x] Boot page tables: identity + HHDM (`0xffff800000000000`) for 0..4GiB, kernel at `-2GiB`.
- [x] Long mode, call `kernel_entry(start_info)`.
- [x] COM1 serial console, `kprintln!`, panic handler.
- [x] isa-debug-exit for test pass/fail; `tests/run.py` harness; CI.
- [x] Require KVM in GitHub Actions and whenever `LYNUX_ACCEL=kvm`
  is set. Keep automatic TCG fallback for an unspecified accelerator.
- [x] Fail on duplicate test names, suite import errors, missing build
  artifacts and filters that run no tests. Optional host tools and
  unrequested Internet tests may still be skipped.

`python3 tests/test_runner.py` checks selection and error reporting
without a VM. Run `LYNUX_ACCEL=kvm make test` for the full local suite
or add `K=leases` to run matching tests. The consolidated `leases`,
`acct` and `workloads` expectations passed under local QEMU/KVM.
