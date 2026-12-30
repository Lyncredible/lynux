# 109. /proc/sys as Linux lays it out

Programs read and write /proc/sys directly (sysctl, systemd, tuning
scripts). The fs, kernel and user trees now hold every entry of Linux 7.0,
with its mode and default.

- [x] Boot the sysctl comparison with the reference guest's `loglevel=1`
  and assert all four values of `kernel/printk` in the local and CI test.
- [x] All entries of /proc/sys/fs, kernel and user and their
  subdirectories (fs/epoll, fanotify, inotify, quota, verity; kernel/keys,
  pty, random, seccomp, firmware_config, usermodehelper), with Linux's
  modes and defaults. Most keep what root writes, checked as numbers where
  Linux takes numbers; RAM-sized ones (file-max, threads-max, the
  inotify, fanotify and epoll limits, user/max_*_namespaces) use Linux's
  formulas.
- [x] Live: kernel.pid_max (default 32768; pids wrap around to 300 past
  it, skipping ids still used by a task, a zombie, a process group or a
  session), kernel.ns_last_pid (read and write), kernel.threads-max,
  fs.nr_open (bounds RLIMIT_NOFILE), fs.file-nr (open files),
  kernel.hostname and domainname (writable), fs.protected_symlinks and
  protected_hardlinks (0 turns the checks off), kernel.random.boot_id
  (one per boot; it changed on every read), and the IPC limits shmmax,
  shmall, shmmni, shm_rmid_forced, sem, msgmax, msgmnb and msgmni, which
  are per IPC namespace, writable and enforced by shmget, semget,
  semtimedop, msgget, msgsnd and msgctl.
- [x] Test `sysctl` prints the same ABI lines on Linux 7.0 and Lynux
  (tests/compare-tools.sh compares it too).
- [x] /proc/sys/net: every entry of Linux 7.0 (core, ipv4, ipv6, mptcp,
  netfilter, unix) with its mode and default, and conf and neigh
  directories for all, default and each interface. Values are per network
  namespace; a new one starts at the defaults. Writes are checked as Linux
  does (numbers, ranges, the port range against the privileged port
  start, known congestion controls, stable_secret as an IPv6 address).
- [x] Live: net.ipv4.ip_unprivileged_port_start (binding a lower TCP or UDP
  port needs CAP_NET_BIND_SERVICE; Lynux let anyone bind any port),
  ip_local_port_range (ports picked for port 0; Lynux used 49152 to
  65000), ping_group_range (ICMP echo sockets only for those groups, root
  included; Lynux let everyone make them) and core.somaxconn (the listen
  backlog limit; Lynux used 128).
- [x] Tests `sysnet` (compared against Linux) and `netsysctl`.
- [x] Positions as Linux (sysctl_writes_strict=1): /proc/sys entries take
  pread/pwrite; past 0, a number entry ignores the write (all of it is
  taken), a string entry (by the entry's kind, not its value: `hostname`
  `123` is a string) is written from that position (`hh`, then `zz` at 1:
  `hzz`), appended at its end, and ignored past it.
  `/proc/PID/oom_score_adj` takes pwrite, ignoring the position;
  `uid_map`, `setgroups`, `timens_offsets` and `comm` take pread but not
  pwrite (ESPIPE) (test `ctlpwrite`, output as Linux 7.0's).
- [x] ip_forward and conf/*/forwarding move together as Linux's: ipv4's
  ip_forward and conf/all/forwarding are one value, and changing it sets
  default and every interface (writing the same value again keeps their
  overrides); ipv6's conf/all/forwarding sets all, default and every
  interface on any write; default or one interface changes only itself
  (test `ipfwd`, output as Linux 7.0's).
- [ ] Most net values change nothing (forwarding included: Lynux does not
  route); RAM-sized ones (tcp_mem, udp_mem, tcp_rmem,
  bpf_jit_limit, the hash sizes) are Linux's values on a 2 GB machine.
- [x] /proc/sys/abi (vsyscall32), debug (exception-trace,
  kprobes-optimization) and dev (hpet, raid, scsi, tty; no cdrom without a
  drive) with Linux's modes, defaults and write ranges: 0..1 for
  vsyscall32, kprobes-optimization and ldisc_autoload, unsigned
  logging_level, boolean legacy_tiocsti (test `sysdirs`, output as
  Linux 7.0's).
- [x] Number entries of the generic table parse as Linux's proc_dointvec
  and kin: base 0 (hex, octal), '-' but not '+', each entry's type and
  range (from bisection on Linux 7.0), values past the entry's count
  ignored and unwritten ones kept, the bytes taken as the write's count,
  an empty write 0 (test `sysint`, output as Linux 7.0's).
- [x] sched_rt_period_us and sched_rt_runtime_us check each other as
  Linux's sched_rt_handler: runtime -1 up to the period, else EINVAL;
  bandwidth under the deadline servers' (fair and ext, 50 ms/s each)
  EBUSY (test `sysrt`, output as Linux 7.0's).
- [x] sched_util_clamp_min stays at or under sched_util_clamp_max, else
  EINVAL, checked and stored under one lock with the RT pair's (test
  `sysuclamp`, output as Linux 7.0's).
- [x] sched_deadline_period_min_us goes up to _max_us and _max_us from
  _min_us; kexec_load_limit_* take 0 up, under the current limit once
  set (test `syslimits`, output as Linux 7.0's).
- [x] net number entries parse as the others, with Linux 7.0's ranges
  (all 731 one-number entries bisected with lo and eth0; an interface's
  ipv6 mtu up to the link's), the many-valued ones (tcp_rmem 4096 up,
  tcp/udp_mem ulong, the port and gid ranges kept whole on an error) and
  sticky nf_hooks_lwtunnel. A bad value after good ones stores those and
  fails, as Linux's handlers do (lowmem_reserve_ratio ends without an
  error) (test `netint`, output as Linux 7.0's).
- [x] vm number entries parse as the generic table's, with Linux 7.0's
  ranges (dirty_bytes two pages at least, mmap_rnd_bits 28..32, ...) and
  its dirty limits' bytes/ratio pairs: dirty_bytes and dirty_ratio zero
  each other on a change, the background pair on any write (test
  `vmint`, output as Linux 7.0's).
- [x] TIOCSTI as Linux's tiocsti: legacy_tiocsti or CAP_SYS_ADMIN (EIO),
  then the controlling tty or CAP_SYS_ADMIN (EPERM), the byte through the
  line discipline; on a pty master CAP_SYS_ADMIN only, the byte the
  master's to read (test `tiocsti`, output as Linux 7.0's).
- [x] fs/binfmt_misc: the mount point and the filesystem (status,
  register, entries), exec through entries ahead of `#!` (magic with
  offset and mask, extension; flags P, O, C, F), as Linux 7.0's module
  (test `binfmt`).
- [ ] binfmt_misc: one instance, where Linux has one per user namespace
  (mounting from a user namespace is EPERM); entry names and
  interpreters must be UTF-8, where Linux takes any bytes.
- [x] Up to five interpreter rewrites per exec, as exec_binprm (test
  `execdepth`, output as Linux 7.0's).
- [ ] fs/fuse is missing.
- [x] protected_fifos and protected_regular: O_CREAT opens of existing
  files in sticky directories, as may_create_in_sticky (test
  `stickycreate`, output as Linux 7.0's).
- [x] threads-max: 1 to 0x3fffffff; fork and clone fail with EAGAIN at
  the limit, root included (test `threadsmax`, output as Linux 7.0's).
  Lynux counts live threads; Linux also zombie leaders until reaped.
- [x] kernel.printk (with syslog(2)'s console actions and the boot's
  quiet, debug and loglevel=), printk_devkmsg and dmesg_restrict (test
  `printk`, output as Linux 7.0's).
- [x] `printk.devkmsg=` sets the initial /dev/kmsg policy and locks the
  sysctl on a recognized prefix. `bootkmsg` checks all three modes, an
  unrecognized value and a recognized prefix against Linux.
- [ ] The console's lines carry no "[time] " (printk.time). printk_delay
  and printk_ratelimit change nothing; kernel messages are all of level 6.
- [ ] Most other stored values (panic, sysrq and so on) change nothing.
- [x] The default hostname is "(none)", as Linux's (it was "lynux").
- [x] kernel.ns_last_pid belongs to the reader's pid namespace: reads
  give its cursor less one (the last number handed out, or the value
  written), and numbering skips numbers in use, wrapping at pid_max. Writing needs
  CAP_CHECKPOINT_RESTORE or CAP_SYS_ADMIN (test `nslastpid`, output as
  Linux 7.0's).
