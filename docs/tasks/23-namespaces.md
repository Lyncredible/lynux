# 23: Namespaces and scheduling attributes

Goal: `unshare`, `nsenter`, `chrt`, `ionice`, `taskset` and `prlimit` work
as on Linux.

## Part 1
- [x] Namespace set per process (`ns.rs`): UTS (hostname, domainname),
  mount (`path::MntNs`, own copy of the mount table; mounts are private,
  with no propagation), and IPC (its System V objects, see
  [27](27-sysvipc.md)).
- [x] unshare(2): CLONE_NEWNS/NEWUTS/NEWIPC, CLONE_FS, CLONE_FILES,
  CLONE_SYSVSEM. clone with CLONE_NEW* flags. setns(2) with a namespace
  file or a pidfd; joining a mount namespace moves root and cwd to its
  root. All need CAP_SYS_ADMIN; mnt also needs CAP_SYS_CHROOT.
- [x] `/proc/<pid>/ns/*` magic links ("uts:[ino]", nsfs inode numbers);
  `/proc/<pid>/mounts` and `mountinfo` per namespace; uname,
  sethostname/setdomainname, `/proc/sys/kernel/{hostname,domainname}`.
- [x] mount/umount need CAP_SYS_ADMIN. Unmounting a filesystem that is
  still mounted in another namespace only removes this namespace's entry.
- [x] Scheduling: SCHED_OTHER/BATCH/IDLE/FIFO/RR, RESET_ON_FORK, and
  sched_setattr/getattr. RT and raising priority need CAP_SYS_NICE.
  ioprio_get/set (RT class needs CAP_SYS_ADMIN or CAP_SYS_NICE).
  setpriority permission rules (EPERM for others, EACCES for lowering nice).
  Policy and RT priority are per thread; nice and ioprio are per process.
- [x] Run FIFO and RR tasks in descending real-time priority on an
  allowed CPU. A FIFO task keeps its position across preemption. Yield
  rotates peers, and RR rotates on slice expiry. Wakeup and policy changes
  can preempt a lower priority. A core dumper sleeps for its siblings.
  `rtdispatch` checks wakeup, yield, preemption and demotion against Linux
  on one CPU. `fatalsig` also relies on this ordering.
- [x] Apply the per-CPU real-time budget from `sched_rt_period_us` and
  `sched_rt_runtime_us`. A negative runtime disables throttling. Changing
  `sched_rr_timeslice_ms` affects dispatch and `sched_rr_get_interval`.
  `rtslice` exercises the sysctl parser, RR peer rotation and progress
  for fair tasks on a CPU with RT work. `make test-rt` checks accounting
  across short periods with fixed tick times, including overshoot and idle
  time. It is included in `make test`.
- [ ] RT runtime sharing across CPUs and per-cgroup bandwidth control.
- [ ] Weight fair tasks by nice and account for SCHED_IDLE and SCHED_BATCH
  in dispatch. The fair class still uses round-robin dispatch.
- Limits: namespaces belong to the process, so a multithreaded process
  can't unshare or join them (EINVAL), and CLONE_THREAD can't create them.
  Cgroup namespaces exist only as the initial one (EINVAL to create).
  SCHED_DEADLINE is unsupported.

## Part 2: user namespaces
- [x] `userns.rs`: namespace tree (33 levels; ENOSPC beyond), owner ids,
  uid/gid maps written once through `/proc/<pid>/{uid,gid}_map` (from the
  namespace or its parent; unprivileged only the owner's own id, a gid
  after `setgroups` "deny"; CAP_SET[UG]ID in the parent for more),
  `/proc/<pid>/setgroups`. Map files are root-owned while their process
  isn't dumpable, and refuse pwrite (ESPIPE), as Linux.
- [x] Credentials hold kernel ids; syscalls translate (getuid & co, set*id
  with EINVAL for unmapped ids, getgroups/setgroups, stat, chown, auxv,
  SO_PEERCRED, SCM_CREDENTIALS, `/proc/<pid>/status`; unmapped reads as
  65534).
- [x] Capabilities are scoped: entering a namespace (unshare, clone, setns)
  grants every capability in it; a namespace's creator has them all there.
  Root for set*id/exec is the kernel uid mapped to 0. File overrides apply
  only to files whose owner and group are mapped. Global operations (mknod
  of devices, nice/RT, ext2, proc mounts) need the initial namespace.
- [x] UTS/mount/IPC namespaces have an owning user namespace that governs
  sethostname, mount/umount and setns. A user namespace may mount tmpfs
  (owned by the mounter) and devpts. Mounts copied into a namespace owned
  by another user namespace are locked: no umount (EINVAL), no clearing a
  read-only flag (EPERM).
- [x] Signals, ptrace access and renice check capabilities in the target's
  user namespace.
- Limits: no idmapped mounts or
  filesystem (superblock) user namespaces beyond tmpfs ownership.

Tests: `ns`, `userns` (C; also pass as root on real Linux via
`tools/linux-ref.sh`), `ns-tools` (util-linux workload including
`unshare -r`, `--map-user`, `nsenter -U`).

## Part 3: PID namespaces
- [x] `pidns.rs`: nested namespaces (32 levels; ENOSPC beyond) numbering
  their tasks from 1; ids stay global inside the kernel and are translated
  at syscalls (getpid & co, clone/wait/waitid/siginfo, kill/tgkill/pidfd,
  pgid/sid, ptrace, prlimit/priority/sched, CPU clocks, tty pgrp,
  SO_PEERCRED, F_GETLK) and in /proc (listing, self, stat, status with
  NSpid/NStgid/NSpgid/NSsid). Ids outside the caller's namespace read 0.
- [x] unshare/setns change only `pid_for_children`; clone(CLONE_NEWPID).
- [x] Namespace init: adopts orphans; drops signals it has no handler for
  (SIGKILL/SIGSTOP still work from ancestors); its exit kills the
  namespace, after which fork there fails with ENOMEM.
- [x] proc mounted on proc (`--mount-proc`) no longer loops in lookup.
- Limits: /proc numbers pids by the reader's namespace, not the mounter's.

Tests: `pidns` (C; also passes on real Linux), `ns-tools` (`unshare -pf
--mount-proc` with ps, `nsenter -p`).

## Part 4: network namespaces
- [x] Each namespace has its own smoltcp stack, port table and interfaces;
  sockets stay in the namespace they were created in. The initial one has
  `lo` and `eth0`; a new one only `lo`, down and without addresses (127/8
  still bindable; connect gives ENETUNREACH) until SIOCSIFFLAGS brings it
  up (CAP_NET_ADMIN in the owner).
- [x] Interface ioctls: SIOCGIFCONF, SIOCGIFINDEX/NAME, SIOCG/SIFFLAGS,
  SIOCGIFADDR/NETMASK/BRDADDR/MTU/HWADDR.
- [x] Abstract unix names are per namespace; path sockets are shared.
- [x] connect (TCP or UDP) or sendto to an unrouted destination fails with
  ENETUNREACH. A resolver in a new namespace no longer waits out its timeout.
- [x] Down links keep their addresses. lo gets 127.0.0.1 and ::1 when first
  brought up.
- Limits: no veth.

Tests: `netns` (C; also passes on real Linux), `ns-tools` (HTTP server and
curl inside `unshare -n` and unprivileged `unshare -rn`, beside one on the
same port outside).

## Part 5: netlink
- [x] NETLINK_ROUTE sockets in the socket's network namespace. Port ids are
  the pid first, then unique negative ones. Dumps arrive in datagrams of up
  to 4 KiB; MSG_PEEK|MSG_TRUNC report the size.
- [x] Links: dump, get by index or name, and set up/down or MTU.
- [x] Addresses: dump, add and delete.
- [x] Routes: the main table dump, `ip route get`, and the IPv4 default
  route added or deleted. A secondary address shares its prefix's route;
  IPv4 prefixes on lo are local-table only (test `fibaddr`).
- [x] The local table in route dumps (`ip route show table local`): host,
  broadcast and lo prefix routes, IPv6 addresses as local (test `rtdump`,
  lo's as Linux 7.0).
- [x] Changes need CAP_NET_ADMIN in the namespace's owner.
- [x] getifaddrs and if_nameindex work through glibc. `ip` and `ss` are in
  the rootfs.
- [x] The NIC loops back ARP for every address the namespace has.
- Limits: no multicast notifications (`ip monitor`) or new devices.

Tests: `netlink` (C; also passes on real Linux), `ns-tools` (`ip` reads the
initial namespace, then configures uid 1000's new one and serves HTTP on
the added address).

## Part 6: /proc/net
- [x] `/proc/<pid>/net` reads that process's network namespace;
  `/proc/net` links to `self/net`.
- [x] tcp, tcp6, udp, udp6: listening, connected and bound sockets with
  state, queues, uid and inode, formatted as Linux.
- [x] unix: every socket of the namespace (listening flag, state, path).
- [x] dev, route (the IPv4 main table), if_inet6.
- [x] Counters per namespace: lo and eth0 packets and bytes (`/proc/net/dev`,
  IFLA_STATS/STATS64 for `ip -s link`); sockstat, sockstat6 and snmp (IPv4
  packets, TCP opens and CurrEstab, UDP datagrams, ping echoes) for `ss -s`
  and `nstat`. Other counters (errors, segments, retransmits) read 0.
- [x] NETLINK_SOCK_DIAG (`sockdiag.rs`) for TCP and UDP over IPv4 and
  IPv6, which `ss` reads first: SOCK_DIAG_BY_FAMILY dumps and lookups by
  address and cookie, the older TCPDIAG_GETSOCK, the bytecode filter
  (checked and run as inet_diag), INET_DIAG_REQ_PROTOCOL, the attributes
  for SHUTDOWN, TOS, TCLASS, V6ONLY, MARK, CLASS_ID, CGROUP_ID, SOCKOPT,
  MEMINFO, SKMEMINFO, INFO and CONG, sockets only bound (state 7, asked as
  bit 13), and orphans and TIME-WAIT with made-up cookies. IPv4 lookups find
  IPv6 sockets that take IPv4 too, best match first. SOCK_DESTROY closes a
  TCP socket (ECONNABORTED, a reset to its peer: `ss -K`), drops one in
  TIME-WAIT, and disconnects a UDP one. Errors as Linux: EINVAL for short
  requests, families past AF_MAX, bad bytecode and DCCPDIAG_GETSOCK, ENOENT
  for other families and protocols (MPTCP too), ESTALE for a UDP cookie that
  doesn't match. A dump is queued a datagram at a time as it is read, as
  netlink_dump, rtnetlink's too: it never fails for want of room, and
  another dump while one is unread is EBUSY. sock_diag sockets need
  CAP_NET_ADMIN for groups and hear no rtnetlink notifications.
- [x] Netlink sockets over sock_diag (netlink_diag, for `ss -A netlink`):
  dumps of one protocol or all: the kernel's own sockets, bound sockets,
  then group members (a bound member comes twice, as Linux 7.0), with
  GROUPS, MEMINFO and FLAGS (CB_RUNNING while a dump is under way); a
  protocol of 32 or more ends the dump with ENOENT, a lookup or SOCK_DESTROY
  is EOPNOTSUPP. Connecting with AF_UNSPEC disconnects without binding
  (state NETLINK_UNCONNECTED), connecting with groups needs CAP_NET_ADMIN,
  and getpeername gives the connected group, as on Linux. Limits: a
  connected group isn't sent to, and connecting to a user port is
  ECONNREFUSED.
- [x] Packet sockets over sock_diag (packet_diag, for `ss -0`): dumps with
  INFO, MCLIST (newest first), RX_RING, FANOUT, UID, MEMINFO and FILTER
  (classic programs, for CAP_NET_ADMIN); a protocol is EINVAL, a lookup or
  SOCK_DESTROY EOPNOTSUPP. There is no TX ring, so no TX_RING.
- [x] Raw sockets over sock_diag (raw_diag, for `ss -w`): IPPROTO_RAW as
  the protocol lists every raw socket of the family, whatever its state,
  with INET_DIAG_PROTOCOL; a lookup by sdiag_raw_protocol and addresses
  (no cookie check); SOCK_DESTROY (raw_abort) gives ECONNABORTED and
  disconnects it. As on Linux, a raw socket's disconnect (connect to
  AF_UNSPEC) drops its addresses and takes it out of the table for good:
  it receives nothing more, hears no ICMP errors and isn't listed. What
  it had received can still be read. IP_FREEBIND and IP_TRANSPARENT (and
  IPv6's) aren't kept on raw sockets, so their SOCKOPT bits read 0.
- [x] AF_UNIX over sock_diag (unix_diag), for `ss -x`: dumps by state
  (datagram sockets another connected to are ESTABLISHED, as Linux), lookups
  by inode and cookie (EINVAL for inode 0, ESTALE for a cookie that doesn't
  match), and NAME, VFS, PEER, ICONS, RQLEN, MEMINFO, SHUTDOWN and UID.
  Connections not yet accepted have no inode, as on Linux. SOCK_DESTROY is
  EOPNOTSUPP. With it, as Linux: a listen backlog takes one connection past
  it, capped by somaxconn; listen on an unbound socket is EINVAL; connecting
  to a datagram socket connected elsewhere is EPERM; an accepted socket is
  owned by who accepted it.
- Limits on unix_diag: reconnecting a datagram socket keeps what it had
  received (Linux drops it and resets the old peer), and fstat of a unix
  socket shows uid 0.
- [x] `-p` finds processes through the socket inodes.
- [x] Notices of destroyed TCP and UDP sockets (`ss -E`): the
  SKNLGRP_INET{,6}_{TCP,UDP}_DESTROY groups, which anyone may join
  (NL_CFG_F_NONROOT_RECV), hear each socket as Linux frees it: at close, or
  for a FIN exchange once it waits for the peer's FIN or is in TIME-WAIT.
  The message is inet_diag_handler_get_info's: state CLOSE (a connected
  UDP socket stays ESTABLISHED), no inode or uid, the protocol and TCP's
  TCP_INFO. A zero linger and a listener's connections not yet accepted are
  disconnected first (the source kept only if bound, also by the listener,
  no peer port, no options agreed, the send queue past the peer's window);
  unread data closes as it was. A socket disconnected before (connect to
  AF_UNSPEC) tells of that connection; after SOCK_DESTROY, of the whole
  connection. Handshakes not yet done tell nothing. Binding a bound netlink
  socket again to another port id is EINVAL.
- Limits on destroy notices: UDP's queue is counted in bytes, not memory
  (Linux: 960 for a short datagram); a disconnect moves the send queue
  past the peer's window now, not its largest; a FIN counts in rcv_nxt even
  if the program read the end; an orphan tells as it waits for the FIN even
  when tcp_fin_timeout is over 60 s (Linux keeps it longer), and only if
  someone was listening when it was closed; connections not yet accepted
  that were already reset tell nothing; a socket bound again after a
  disconnect tells its old source.
- Limits on SOCK_DIAG: no timers but TIME-WAIT's, cgroup id always 1,
  orphans carry no INFO or MEMINFO and their filter sees no mark, memory
  counts read 0, and the caller's credentials are checked, not the
  opener's.
- Limits: no /proc/net/netstat or snmp6. Connections waiting in a listen
  backlog are listed (task 10), with only their head.

Tests: `procnet`, `netstat`, `sockdiag`, `unixdiag`, `rawdiag`, `packetdiag`,
`nldiag`, `diagdestroy` (C; also pass on real Linux, the last six with its
diag modules), `ns-tools` (`ss -tlnp`
outside and in new namespaces).

## Part 7: time namespaces

- [x] CLONE_NEWTIME (unshare, clone, setns): offsets of CLOCK_MONOTONIC
  (_RAW, _COARSE) and CLOCK_BOOTTIME (_ALARM), set through
  `/proc/<pid>/timens_offsets` (CAP_SYS_TIME; EACCES once a process has
  entered, ERANGE below zero). unshare changes `time_for_children`; children
  enter it (not CLONE_VM ones without new namespaces, as Linux).
- [x] Offsets apply to clock_gettime/getres, absolute clock_nanosleep and
  FUTEX_WAIT_BITSET, `/proc/uptime`, sysinfo, `/proc/stat` btime and
  process start times.
- [x] nsfs ioctls: NS_GET_USERNS, NS_GET_PARENT, NS_GET_NSTYPE,
  NS_GET_OWNER_UID (`lsns`).

Tests: `timens` (C; also passes on real Linux), `ns-tools` (`unshare -T
--boottime` with `uptime`, `nsenter -T`, `lsns -t time`).
