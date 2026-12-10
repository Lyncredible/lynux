# 40 — Multiprocessor (SMP)

- [x] CPUs from the ACPI MADT (PVH RSDP); APs started with INIT/SIPI
  through a real-mode trampoline at 0x8000 (`smp.rs`). `nr_cpus=` limits
  them; up to 64.
- [x] Per-CPU block at GS (`smp::PerCpu`): syscall scratch, kernel stack,
  current task, own GDT/TSS and idle task.
- [x] Local APIC (x2APIC, else xAPIC): IPIs on every CPU, LAPIC timer
  (1 kHz) for the APs' scheduler ticks. The BSP keeps the PIT and the
  8259 (serial) through LINT0.
- [x] Scheduler: one run queue shared by all CPUs. A task is picked only
  once it is off its previous CPU (`on_cpu`); a preempted task is queued
  again after the switch. Idle CPUs halt and get a reschedule IPI when
  work arrives. Signals to a thread running elsewhere send an IPI too.
  `sched_setaffinity` is honored (inherited on fork), `getcpu` reports
  the CPU.
- [x] Sleeping marks the task asleep before checking its condition, so
  wakeups from other CPUs aren't lost (wait queues, job-control stops).
- [x] TLB shootdown: each address space tracks the CPUs that have it
  loaded. Unmapping, protection changes, fork's write protection and
  copy-on-write copies flush the other CPUs when the mm lock is released,
  before the freed frames are reused. A CPU spinning on a lock still
  answers flush requests.
- [x] Spinlocks record their holder: a CPU stuck on one reports both
  sites. Lock order fix: a task's `inner` before its process's `sig`.
- [x] Reporting: `/proc/cpuinfo`, per-CPU `/proc/stat`, sysfs CPU
  topology and lists, `Cpus_allowed_list`, load average over all CPUs.
- [x] Core dumps and ptrace read registers only once the threads are off
  their CPUs.
- [x] One core dumper: a thread that loses the election just exits.
- [x] sched_setaffinity on another thread returns once it is off an
  excluded CPU (reschedule IPI, then wait).
- [x] xAPIC IPIs: ICR high/low written with interrupts off; `nox2apic`
  boot option forces xAPIC.
- [x] wait_event marks the task asleep before queueing: wake_all empties a
  queue and skips running tasks, so a task queued while still running lost
  later wakeups (sshd/scp hung in poll).
- [x] `taskdump=SECS` boot option: prints every task's state, CPU and
  kernel stack return addresses (addr2line) after SECS seconds.
- Limits: the kernel isn't preemptible; device interrupts go to the BSP;
  no CPU hotplug, NUMA, or per-CPU run queues (no load balancing needed).
- Tests: `smp` (4 CPUs), `smp-xapic` and `smp2`: spread, affinity,
  contended futexes, mprotect shootdown, parallel forks, remote affinity,
  simultaneous faults with core dumps, poll wakeups under load. The suite runs on 2 CPUs by default
  (`LYNUX_SMP`).
