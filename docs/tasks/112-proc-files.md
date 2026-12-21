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
- [ ] cpuinfo `vmx flags` (VMX capability MSRs) and the `bugs` list (empty).
- [ ] filesystems: Linux also has ramfs, bpf, debugfs, tracefs, configfs,
  hugetlbfs, securityfs, fuse, pstore, efivarfs, vfat, squashfs and more.
- [x] interrupts (per-CPU counts of the legacy lines, local timer,
  spurious, rescheduling and TLB interrupts; Linux's other rows read 0),
  softirqs (TIMER follows the local timer), pressure/{cpu,memory,io}.
- [x] PSI triggers: /proc/pressure files are 0666 and take one trigger
  per open file, parsed and checked as Linux (test `psitrig`, output as
  Linux 7.0's). Stall averages stay 0, so triggers never fire.
- [x] buddyinfo: each zone's free runs split into aligned blocks of
  order 0-10, as a buddy allocator would hold them.
- [x] zoneinfo in Linux's layout: free pages and watermarks per zone;
  event counters read 0.
- [x] slabinfo: SLUB's layout, mode 0400, with Linux 7.0's sizes for the
  caches Lynux counts (sockets, tmpfs inodes, files, processes, threads).
  Diskstats and partitions are task 43.
- [x] net/protocols (socket kinds Lynux has, with in-use counts), xfrm_stat,
  rt_acct, anycast6, connector, ip6_flowlabel, the multicast routing
  tables, mcfilter(6) and wireless (`proc-net`, as Linux 7.0's).
- [x] net/igmp, igmp6 and dev_mcast: each interface's groups, newest
  first, with member counts (test `mcproc`, lo's as Linux 7.0's). No IGMP
  or MLD reports are sent, so timers and reporters stay 0.
- [ ] /proc/net files that list routes: ipv6_route, rt6_stats, fib_trie,
  fib_triestat, and the dev_snmp6, netfilter and stat directories (#250).
- [x] dma (cascade), fb, bootconfig, mdstat (empty), latency_stats (off;
  writes taken), schedstat (version 17, run time per CPU, MC domain),
  sysrq-trigger (write-only, keys ignored), kmsg (syslog READ, CAP_SYSLOG)
  (test `proctop2`, as Linux 7.0).
- [x] acpi/wakeup (no devices; writes taken), driver/rtc (the CMOS
  clock), fs/{ext4,jbd2,nfsd} (empty) (test `proctop2`).
- [ ] The rest of /proc's top level (bus, crypto, dynamic_debug, iomem,
  ioports, irq, kallsyms, kcore, kpage*, mtrr, pagetypeinfo, scsi,
  timer_list, vmallocinfo).
- [x] tty/drivers, tty/ldiscs, consoles, execdomains, devices and misc for
  the devices Lynux has (`proc-files`, matching Linux 7.0 apart from the
  serial-port and VT counts).
