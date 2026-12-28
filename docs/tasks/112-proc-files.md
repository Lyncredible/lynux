# 112. /proc file layouts as Linux 7.0

`tests/scripts/proc-files.sh` compares, under Linux and Lynux, the keys and
field counts of /proc files that programs parse (values depending on the
machine, time or pids are left out).

- [x] Per-process: status, stat, statm, io, limits, smaps, smaps_rollup,
  maps, sched, schedstat, fdinfo, mountinfo, mountstats; the pid and task
  directories.
- [x] stat, loadavg, uptime, swaps, modules, sysvipc, net/dev, net/snmp,
  net/tcp, net/unix.
- [x] keys and key-users: Linux's layouts, keys shown by view permission with
  possession (test `prockeys`, output as Linux 7.0's). No use counts are
  kept (shown as 1) and every key counts toward its owner's quota.
- [x] net/netlink: the kernel rtnetlink socket and the bound sockets of
  the namespace (test `nlproc`, fields and layout as Linux 7.0's).
- [x] meminfo and vmstat: every key of Linux 7.0, in order and layout.
- [x] cpuinfo: every key, from CPUID (vendor, family, model, stepping,
  model name, cache size from leaf 4, cpuid level, clflush size, address
  sizes, power flags) and the microcode revision (MSR 0x8B).
- [x] cpuinfo flags as Linux 7.0's: its feature words and names in its
  order, the synthetic words (arch_perfmon, rep_good, nopl, xtopology,
  cpuid, tsc_known_freq, cpuid_fault, ssbd/ibrs/ibpb/stibp, the VMX-derived
  tpr_shadow/flexpriority/ept/vpid/ept_ad and vnmi), and `vmx flags` from
  the VMX capability MSRs (test `cpuflags`; the whole line matched on the
  reference host but for pti). Usable features only: fsgsbase with
  CR4.FSGSBASE on (as Linux, with AT_HWCAP2's HWCAP2_FSGSBASE and bases
  saved from the CPU on switches, test `fsgsbase`), mpx with its XSAVE
  state.
- [x] cpuinfo `bugs` as Linux 7.0's cpu_set_bug_bits: its vulnerability
  white/blacklists (generated from common.c), IA32_ARCH_CAPABILITIES and
  the vendor errata (AMD sysret_ss_attrs, fxsave_leak, null_seg, div0,
  ...; Intel monitor, clflush_monitor), in X86_BUG order; it also sets
  ibrs_enhanced (test `cpubugs`; the whole line matched on the reference
  host).
- [ ] cpuinfo has no `pti`: Lynux does not isolate kernel page tables.
- [ ] old_microcode (bare metal only: Linux's microcode revision table).
- [x] /sys/devices/system/cpu/vulnerabilities: Linux 7.0's 19 files,
  from the same bug bits, each as Linux reports it with mitigations=off
  but claiming no protection Lynux lacks (l1tf and spectre_v1 plain
  Vulnerable); gds and mds as in a guest or on bare metal; old_microcode
  Unknown on bare metal (test `cpuvulns`; equal to Linux's
  mitigations=off files on the reference host but for l1tf, spectre_v1).
- [x] filesystems in Linux 7.0's registration order, with sockfs and
  pipefs (internal: mounting them is EINVAL) and devtmpfs (mounts the
  device directory made at boot, Linux's single instance) (test
  `fstypes`, as Linux 7.0's for the types Lynux has).
- [ ] filesystems: Linux also has cgroup (v1), configfs, debugfs,
  tracefs, securityfs, bpf, hugetlbfs, squashfs, vfat, ecryptfs, fuse,
  fuseblk, fusectl, efivarfs and pstore. devtmpfs mounts show no size,
  nr_inodes or mode options.
- [x] interrupts (per-CPU counts of the legacy lines, local timer,
  spurious, rescheduling and TLB interrupts; Linux's other rows read 0),
  softirqs (TIMER follows the local timer), pressure/{cpu,memory,io}.
- [x] PSI triggers (writes to /proc/pressure files, mode 0666): see #236
  (test `psitrig`).
- [x] buddyinfo, zoneinfo and slabinfo (diskstats and partitions are task 43).
- [x] net/protocols (socket kinds Lynux has, with in-use counts), xfrm_stat,
  rt_acct, anycast6, connector, ip6_flowlabel, the multicast routing
  tables, mcfilter(6) and wireless (`proc-net`, as Linux 7.0's).
- [x] net/igmp, igmp6 and dev_mcast: each interface's groups, newest
  first, with member counts (test `mcproc`, lo's as Linux 7.0's). No IGMP
  or MLD reports are sent, so timers and reporters stay 0.
- [x] net/ipv6_route (main table, then local, each ending with the null
  entry) and rt6_stats (test `v6route`, as Linux 7.0). The main table no
  longer has a `::1` route: Linux 7.0 keeps it in local only.
- [x] net/dev_snmp6 (a file per interface), netfilter/nf_log (no
  loggers) and stat/{arp,ndisc,rt}_cache (zero counters per CPU) (test
  `procnetdirs`, as Linux 7.0).
- [x] net/fib_trie and fib_triestat: Linux's LC-trie shape for the main
  and local routes (merged, as with no policy rules), its statistics, no
  lookup counters (`net/fibtrie.rs`; `tools/fibtrie.py` reproduces a Linux
  7.0 host's files exactly; test `fibtrie`).
- [x] dma (cascade), fb, bootconfig, mdstat (empty), latency_stats (off;
  writes taken), schedstat (version 17, run time per CPU, MC domain),
  sysrq-trigger (write-only, keys ignored), kmsg (syslog READ, CAP_SYSLOG)
  (test `proctop2`, as Linux 7.0).
- [x] acpi/wakeup (no devices; writes taken), driver/rtc (the CMOS
  clock), fs/{ext4,jbd2,nfsd} (empty) (test `proctop2`).
- [x] pagetypeinfo in Linux's layout, mode 0400: no migrate types, so
  free blocks and pageblocks all count as Movable (`proc-files`: layout
  and pageblocks per zone as Linux 7.0).
- [x] iomem and ioports: the firmware memory map with the kernel's
  sections, and the legacy ports; addresses zero without CAP_SYS_ADMIN.
  No PCI bus windows or BARs (`proc-files`: names, nesting, modes and
  the unprivileged view as Linux 7.0).
- [x] irq: a directory per legacy IRQ (0-15) with Linux's files and the
  handler subdirectories (i8042, ttyS0), default_smp_affinity; affinity
  writes are validated and stored, but the PIC still delivers to CPU 0
  (test `procirq` as Linux 7.0).
- [x] mtrr: the firmware's variable-range MTRRs read from the MSRs, root
  only (EPERM otherwise), malformed writes EINVAL (test `procmtrr` as
  Linux 7.0, the PCI hole's start masked: q35 and pc differ).
- [ ] Adding or removing MTRRs through /proc/mtrr (valid writes fail with
  EINVAL).
- [x] scsi as Linux's with no SCSI host: scsi, device_info (Linux 7.0's
  quirk table) and sg's settings, which writes change (test `procscsi`
  as Linux 7.0, devices aside: the reference VM has a CD-ROM).
- [x] bus/pci: devices (resources sized at the first scan, before drivers
  enable devices) and each function's configuration space, 64 bytes
  unless the opener has CAP_SYS_ADMIN; bus/input empty (test `procbus`
  as Linux 7.0, by properties: the machines differ).
- [ ] bus/input's devices and handlers (Lynux has no input layer), and
  the PCI files' ioctls and mmap.
- [x] dynamic_debug/control: the header (Lynux has no pr_debug call
  sites), writes parsed as Linux's queries (test `procddebug` as Linux
  7.0).
- [x] kpagecount, kpageflags, kpagecgroup: a u64 per frame, 8-byte
  aligned reads, mem_lseek (test `kpage`, output as Linux 7.0's). Flags:
  reserved (not RAM, never allocated), zero page, buddy heads (as
  buddyinfo splits free runs), user pages as anonymous (exclusive while
  mapped once); other kernel memory has none, page cache pages included.
- [x] timer_list in Linux's v0.10 layout for Lynux's periodic tick (PIT
  on CPU 0, LAPIC elsewhere, no broadcast device), sleeping tasks as
  hrtimer_wakeup timers; vmallocinfo empty (no vmalloc). Test
  `proctimer` checks layout and invariants against Linux 7.0.
- [x] kallsyms: the kernel's symbols by address, written into a reserved
  1 MiB table after linking (`tools/kallsyms.py`, run by `make build` and
  `tests/run.py`); zeros without CAP_SYSLOG (test `kallsyms`, output as
  Linux 7.0's). Rust names stay mangled, as Linux prints them.
- [x] kcore: an ELF core of the kernel image and the direct map's RAM,
  offsets as Linux's (address less 0xffff800000000000 plus the header);
  notes PRSTATUS, PRPSINFO, an empty TASKSTRUCT, VMCOREINFO (release,
  page size, _stext); open needs CAP_SYS_RAWIO (test `kcore`, output as
  Linux 7.0's). crypto lists Linux's built-in
  algorithms; Lynux has no kernel crypto (nor AF_ALG, a module the
  reference kernel lacks too).
- [x] tty/drivers, tty/ldiscs, consoles, execdomains, devices and misc for
  the devices Lynux has (`proc-files`, matching Linux 7.0 apart from the
  serial-port and VT counts).
- [x] An open /proc/PID file, link, `fd`, `fdinfo`, `map_files`, `task` or `net`
  keeps the owner it had when its path was last looked up (test `procowner`).
- [x] Following or reading `exe`, `cwd`, `root`, `fd/N` and `ns/*` of another
  process needs PTRACE_MODE_READ access to it, as do opening `maps`, `smaps`
  and `numa_maps` and reading `personality`, by the caller's filesystem ids
  (test `procaccess`).
- [x] A held `fd/N` link follows the descriptor and doesn't keep its file;
  `maps`, `smaps`, `smaps_rollup` and `numa_maps` show the memory they were
  opened for, nothing after an exec; `fdinfo` can be entered, and its files
  opened, only with access to the process, access(2) judging by the real user
  (test `procheld`).
- [x] In an exec, what gets at another process's memory, descriptors, robust
  list or events waits from the change of memory to that of credentials
  (`cred::access_to`, Linux's `exec_update_lock`; test `execwin`).
- [x] `stat` shows addresses, `wchan` and the exit code only with access to the
  process; /proc judges by the caller's effective capabilities, system calls by
  the permitted ones; perf events end at an exec that gains privileges (test
  `looks`).
- [x] An exec that gains capabilities (from the file, or root's again) makes the
  process undumpable as one that gains ids does; a secure one clears the
  parent-death signal (test `capexec`).
- [x] A process that joins a user namespace it doesn't own becomes undumpable;
  looking into an undumpable one takes CAP_SYS_PTRACE in the namespace its
  program was started in (`MemAttrs::ns`), whose root owns its files (test `nslook`).
- [x] A tracer can't read or write the memory of a program it may not read, nor
  of one whose ELF interpreter can't be read; an exec that may gain nothing
  lowers the ids only if it would change them (test `unread`).
- [x] `dumpable` and the namespace that goes with it are the memory's: shared by
  processes that share that, new in an exec (`cred::MemAttrs`, test `dumpshare`).
- [x] What a traced process may gain and its tracer read goes by the credentials
  the tracing began with; PTRACE_TRACEME asks that the parent hold the caller's
  capabilities (test `tracecred`).
- [x] So are MDWE, PR_SET_THP_DISABLE, PR_SET_MEMORY_MERGE and the core dump
  filter; `oom_score_adj` is set for all processes that share the memory, but
  not by or for a vfork child or an ended one. MDWE holds for shmat and a
  program's segments too (test `mmshare`).
- [ ] kcmp doesn't wait for an exec under way.
- [ ] Inode numbers of descriptors from 1024 up run into other entries'.
