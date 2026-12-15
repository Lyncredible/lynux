# 98 User-mode vDSO

Was: every vDSO entry executed its syscall, so strace showed the calls,
seccomp filters applied, and the time was system time.

- [x] `__vdso_clock_gettime` for REALTIME, MONOTONIC(_RAW, _COARSE),
  BOOTTIME, TAI in user mode: TSC, `mult`/`boot` and the wall-clock base
  from the shared [vvar] data page (sequence count for wall-clock
  updates); other clocks make the syscall. The kernel's monotonic clock
  uses the same `mult` so both agree.
- [x] Time namespaces: offsets in the process's own second [vvar] page,
  set at exec, fork into a new namespace and setns.
- [x] `__vdso_gettimeofday` (timezone from [vvar]), `__vdso_time`,
  `__vdso_clock_getres` (_COARSE: 1 ms, as the syscall now).
- [x] `__vdso_getcpu` via the CPUNODE GDT entry (selector 0x7b,
  `lsl`); IA32_TSC_AUX holds the CPU for rdtscp/rdpid.
- Gap: _COARSE clocks read the precise time (Linux: last tick).

Test: `vdsouser` (Linux output).
