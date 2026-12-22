"""Test suites needing generated artifacts (built by tests/build.sh)."""

import shutil


def register(test):
    test("vfs", "test=vfs", ["TEST PASS vfs"], initrd="build/vfs.cpio")
    test("icmp-validate", "test=icmp", ["TEST PASS icmp"])
    test("ip6-reasm", "test=reasm", ["TEST PASS reasm"])
    test("kcore-overlap", "test=kcore", ["kcore overlap ok", "TEST PASS kcore"])
    test("klog-ring", "test=klog", ["TEST PASS klog"])
    test("pci-config", "test=pci", ["pci config transactions ok", "TEST PASS pci"])
    test("hello", "init=/bin/hello", ["TEST PASS hello"], initrd="build/user.cpio")
    test("basic", "init=/bin/basic", ["TEST PASS basic"], initrd="build/user.cpio")
    test("dynamic", "init=/bin/sh -- /tests/dyn.sh", ["TEST PASS dynamic"], initrd="build/rootfs-base.cpio")
    test("proc", "init=/bin/sh -- /tests/proc.sh", ["TEST PASS proc"], initrd="build/rootfs-base.cpio")
    test("slabsock", "init=/tests/slabsock", [
        "open +7 udp +1", "netlink closed +6", "all closed +0", "TEST PASS slabsock",
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0"s.
    test("psitrig", "init=/tests/psitrig", [
        "mode 666",
        "untriggered poll=f",
        "first 20",
        "second -1 EBUSY",
        "triggered poll=5",
        "dup -1 EBUSY",
        "reopen poll=f",
        "reopen write 20",
        "read 5 some ",
        "rdonly -1 EBADF",
        "root:",
        "memory some: 20 poll=5",
        "memory no-nul: EINVAL",
        "memory newline: 20 poll=5",
        "memory full: 20 poll=5",
        "cpu full: 20 poll=5",
        "io some: 20 poll=5",
        "io bogus: EINVAL",
        "io zero-threshold: EINVAL",
        "io threshold-over: EINVAL",
        "io window-small: 19 poll=5",
        "io window-500ms: 19 poll=5",
        "io window-1: 9 poll=5",
        "io window-zero: EINVAL",
        "io window-100ms: 17 poll=5",
        "io window-2s: 20 poll=5",
        "io window-10s: 21 poll=5",
        "io window-big: EINVAL",
        "io one-number: EINVAL",
        "io space-first: EINVAL",
        "io upper: EINVAL",
        "io empty: EINVAL",
        "io long: 64 poll=5",
        "io negative: EINVAL",
        "user:",
        "memory some: EINVAL",
        "memory no-nul: EINVAL",
        "memory newline: EINVAL",
        "memory full: EINVAL",
        "cpu full: EINVAL",
        "io some: EINVAL",
        "io bogus: EINVAL",
        "io zero-threshold: EINVAL",
        "io threshold-over: EINVAL",
        "io window-small: EINVAL",
        "io window-500ms: EINVAL",
        "io window-1: EINVAL",
        "io window-zero: EINVAL",
        "io window-100ms: EINVAL",
        "io window-2s: 20 poll=5",
        "io window-10s: 21 poll=5",
        "io window-big: EINVAL",
        "io one-number: EINVAL",
        "io space-first: EINVAL",
        "io upper: EINVAL",
        "io empty: EINVAL",
        "io long: EINVAL",
        "io negative: EINVAL",
        "TEST PASS psitrig",
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("prockeys", "init=/tests/prockeys", [
        "SES I--Q---     1 perm 3f130000     0     0 keyring   ses1: 4",
        "K1  I--Q---     1 perm 3f010000     0     0 user      k1: 3",
        "R1  I--Q---     1 perm 3f010000     0     0 keyring   r1: 2",
        "K2  I--Q---     1 perm 3f010000     0     0 user      k2: 5",
        "K3  I--Q---     1   2m 3f010000     0     0 user      k3: 1",
        "K4  IR-Q---     1 expd 3f010000     0     0 user      k4: 0",
        "users 0: use>=n:1 n=ni:1 qn>=6:1 max 1000000 25000000",
        "user I--Q---     1 perm 3f130000  1000  1000 keyring   ses2: 1",
        "user I--Q---     1 perm 3f010000  1000  1000 user      u1: 2",
        "user sees root's 0",
        "users 1000: 2 2/2 2/2 max 200 20000",
        "user sees k5 1",
        "ns I--Q--- perm 3f010000     0     0 user      u1: 2",
        "ns I--Q--- perm 3f130000     0     0 keyring   ses2: 1",
        "ns sees k5 0",
        "ns users 0: 2 2/2 2/2 max 200 20000",
        "TEST PASS prockeys",
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("nlproc", "init=/tests/nlproc", [
        "bound header sk               Eth Pid        Groups   Rmem     Wmem     Dump  Locks    Drops    Inode",
        "bound row eth=0 pid-is-tgid=1 groups=5 rmem=0 wmem=0 dump=0 locks=2 drops=0 ino-at=83",
        "queued 1",
        "TEST PASS nlproc",
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("recvttl", "init=/tests/recvttl", [
        "recvttl default 0 len 4",
        "v4 none: n=1 flags=0 clen=0",
        "recvttl set 1",
        "v4 ttl+tos: n=1 flags=0 clen=48 [0/2 len=20 v=64] [0/1 len=17 v=0]",
        "v4 sender-ttl33: n=1 flags=0 clen=48 [0/2 len=20 v=33] [0/1 len=17 v=0]",
        "v4 pktinfo+ttl+tos: n=1 flags=0 clen=80 [0/8 len=28] [0/2 len=20 v=33] [0/1 len=17 v=0]",
        "v4 space 0: n=1 flags=8 clen=0",
        "v4 space 8: n=1 flags=8 clen=0",
        "v4 space 16: n=1 flags=8 clen=16 [0/8 len=16]",
        "v4 space 24: n=1 flags=8 clen=24 [0/8 len=24]",
        "v4 space 32: n=1 flags=8 clen=32 [0/8 len=28]",
        "v4 space 40: n=1 flags=8 clen=32 [0/8 len=28]",
        "v4 space 48: n=1 flags=8 clen=48 [0/8 len=28] [0/2 len=16 v=0]",
        "v4 space 56: n=1 flags=8 clen=56 [0/8 len=28] [0/2 len=20 v=33]",
        "v4 space 64: n=1 flags=8 clen=56 [0/8 len=28] [0/2 len=20 v=33]",
        "v4 space 20: n=1 flags=8 clen=20 [0/8 len=20]",
        "pair b peek: n=4 flags=0 clen=48 [0/2 len=20 v=22] [0/1 len=17 v=0]",
        "pair b: n=4 flags=0 clen=48 [0/2 len=20 v=22] [0/1 len=17 v=0]",
        "pair a: n=4 flags=0 clen=48 [0/2 len=20 v=11] [0/1 len=17 v=0]",
        "rebound: n=5 flags=0 clen=24 [0/2 len=20 v=20]",
        "after drop: n=4 flags=0 clen=24 [0/2 len=20 v=20]",
        "member 1: n=3 flags=0 clen=24 [0/2 len=20 v=5]",
        "member 2: n=3 flags=0 clen=24 [0/2 len=20 v=5]",
        "recvhoplimit set 1",
        "v6 hoplimit+tclass: n=1 flags=0 clen=48 [41/52 len=20 v=64] [41/67 len=20 v=0]",
        "v6 sender-hops7: n=1 flags=0 clen=48 [41/52 len=20 v=7] [41/67 len=20 v=0]",
        "v6 pktinfo+hoplimit+tclass: n=1 flags=0 clen=88 [41/50 len=36] [41/52 len=20 v=7] [41/67 len=20 v=0]",
        "dual v6-hoplimit: n=1 flags=0 clen=0",
        "dual +ip-ttl+tos: n=1 flags=0 clen=48 [0/2 len=20 v=64] [0/1 len=17 v=0]",
        "TEST PASS recvttl",
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("timerstep", "init=/tests/timerstep", [
        "overdue fired 1 overrun 0",
        "overdue next ~51s 1",
        "abs forward fired 1",
        "abs back fired 0",
        "abs back remaining ~100s 1",
        "periodic fired 1 overrun 9",
        "periodic phase kept 1",
        "rel fired early 0",
        "rel fired later 1",
        "TEST PASS timerstep",
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("origdst", "init=/tests/origdst", [
        "opt 1",
        "v4 to 127.0.0.1: n=1 flags=0 clen=32 [0/20 len=32 fam=2 127.0.0.1 port=same]",
        "v4 to 127.0.0.5: n=1 flags=0 clen=32 [0/20 len=32 fam=2 127.0.0.5 port=same]",
        "v4 with pktinfo+ttl: n=1 flags=0 clen=88 [0/8 len=28] [0/2 len=20] [0/20 len=32 fam=2 127.0.0.5 port=same]",
        "v4 space 48: n=1 flags=8 clen=48 [0/8 len=28] [0/2 len=16]",
        "v4 space 64: n=1 flags=8 clen=56 [0/8 len=28] [0/2 len=20]",
        "v4 space 80: n=1 flags=8 clen=80 [0/8 len=28] [0/2 len=20] [0/20 len=24]",
        "v4 space 96: n=1 flags=0 clen=88 [0/8 len=28] [0/2 len=20] [0/20 len=32 fam=2 127.0.0.5 port=same]",
        "concurrent sent 40 checked 40 mismatched 0",
        "v6 to ::1: n=1 flags=0 clen=48 [41/74 len=44 fam=10 ::1 port=same flow=0 scope=0]",
        "v6 with hoplimit: n=1 flags=0 clen=72 [41/52 len=20] [41/74 len=44 fam=10 ::1 port=same flow=0 scope=0]",
        "dual v4 v6-opt: n=1 flags=0 clen=0",
        "dual v4 ip-opt: n=1 flags=0 clen=32 [0/20 len=32 fam=2 127.0.0.1 port=same]",
        "TEST PASS origdst",
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("mcproc", "init=/tests/mcproc", [
        "before igmp Idx|Device    : Count Querier|Group    Users Timer|Reporter",
        "before igmp 1|lo        :     1      V3",
        "before igmp ||||010000E0     1 0:00000000||0",
        "before igmp6 1    lo              ff020000000000000000000000000001     1 0000000C 0",
        "before igmp6 1    lo              ff010000000000000000000000000001     1 00000008 0",
        "joined igmp Idx|Device    : Count Querier|Group    Users Timer|Reporter",
        "joined igmp 1|lo        :     3      V3",
        "joined igmp ||||090909EF     1 0:00000000||0",
        "joined igmp ||||030201EF     2 0:00000000||0",
        "joined igmp ||||010000E0     2 0:00000000||0",
        "joined igmp6 1    lo              ff020000000000000000000000000001     1 0000000C 0",
        "joined igmp6 1    lo              ff010000000000000000000000000001     1 00000008 0",
        "one-closed igmp Idx|Device    : Count Querier|Group    Users Timer|Reporter",
        "one-closed igmp 1|lo        :     2      V3",
        "one-closed igmp ||||030201EF     1 0:00000000||0",
        "one-closed igmp ||||010000E0     2 0:00000000||0",
        "one-closed igmp6 1    lo              ff020000000000000000000000000001     1 0000000C 0",
        "one-closed igmp6 1    lo              ff010000000000000000000000000001     1 00000008 0",
        "all-closed igmp Idx|Device    : Count Querier|Group    Users Timer|Reporter",
        "all-closed igmp 1|lo        :     1      V3",
        "all-closed igmp ||||010000E0     1 0:00000000||0",
        "all-closed igmp6 1    lo              ff020000000000000000000000000001     1 0000000C 0",
        "all-closed igmp6 1    lo              ff010000000000000000000000000001     1 00000008 0",
        "TEST PASS mcproc",
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("futexstep", "init=/tests/futexstep", [
        "realtime forward -1 Connection timed out within 1",
        "realtime back 0  within 4",
        "monotonic forward -1 Connection timed out within 2",
        "racing steps late 0",
        "TEST PASS futexstep",
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("unotify", "init=/tests/unotify", [
        "avail 0 ",
        "kid tsync-listener -1 EINVAL",
        "kid listener fd cloexec 1",
        "kid second listener -1 EBUSY",
        "pending poll 1",
        "recv dirty -1 EINVAL",
        "recv 0 ",
        "notif pid kid nr getppid arch c000003e flags 0",
        "received poll 4",
        "id valid 0 ",
        "id bogus -1 ENOENT",
        "send bad flags -1 EINVAL",
        "send continue+val -1 EINVAL",
        "send positive error 0 ",
        "send again -1 refused",
        "id after -1 ENOENT",
        "kid getppid val 1",
        "notif nr getuid",
        "send errno 0 ",
        "kid getuid err -1 EPERM",
        "send continue 0 ",
        "kid getppid continue real",
        "addfd bad flags -1 EINVAL",
        "addfd bad fd -1 EBADF",
        "kid addfd+send fd read 1",
        "addfd+send fd",
        "addfd setfd 77 ",
        "send after addfd 0 ",
        "kid addfd val 77",
        "kid no listener -1 ENOSYS",
        "kid exit 0",
        "orphan poll 10",
        "orphan recv -1 ENOENT",
        "full listener -1 errno24 filters 1",
        "after close listener fd 15 filters 2",
        "TEST PASS unotify",
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("v6route", "init=/bin/sh -- /tests/v6route.sh", [
        "ipv6_route 00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo",
        "ipv6_route 00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000002 00000000 80200001       lo",
        "ipv6_route 00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo",
        "rt6_stats 0001 0001 0000 0001 0000 0000 0000",
        "TEST PASS v6route",
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("procnetdirs", "init=/bin/sh -- /tests/procnetdirs.sh", [
        'net has 3 dirs',
        'dev_snmp6 nlink 2 mode dr-xr-xr-x',
        'netfilter nlink 2 mode dr-xr-xr-x',
        'stat nlink 2 mode dr-xr-xr-x',
        'dev_snmp6 has lo: 1',
        'netfilter: . .. nf_log ',
        'stat: . .. rt_cache arp_cache ndisc_cache ',
        'lo: ifIndex                         <T>1',
        'lo: Ip6InReceives                   <T>0',
        'lo: Ip6InHdrErrors                  <T>0',
        'lo: Ip6InTooBigErrors               <T>0',
        'lo: Ip6InNoRoutes                   <T>0',
        'lo: Ip6InAddrErrors                 <T>0',
        'lo: Ip6InUnknownProtos              <T>0',
        'lo: Ip6InTruncatedPkts              <T>0',
        'lo: Ip6InDiscards                   <T>0',
        'lo: Ip6InDelivers                   <T>0',
        'lo: Ip6OutForwDatagrams             <T>0',
        'lo: Ip6OutRequests                  <T>0',
        'lo: Ip6OutDiscards                  <T>0',
        'lo: Ip6OutNoRoutes                  <T>0',
        'lo: Ip6ReasmTimeout                 <T>0',
        'lo: Ip6ReasmReqds                   <T>0',
        'lo: Ip6ReasmOKs                     <T>0',
        'lo: Ip6ReasmFails                   <T>0',
        'lo: Ip6FragOKs                      <T>0',
        'lo: Ip6FragFails                    <T>0',
        'lo: Ip6FragCreates                  <T>0',
        'lo: Ip6InMcastPkts                  <T>0',
        'lo: Ip6OutMcastPkts                 <T>0',
        'lo: Ip6InOctets                     <T>0',
        'lo: Ip6OutOctets                    <T>0',
        'lo: Ip6InMcastOctets                <T>0',
        'lo: Ip6OutMcastOctets               <T>0',
        'lo: Ip6InBcastOctets                <T>0',
        'lo: Ip6OutBcastOctets               <T>0',
        'lo: Ip6InNoECTPkts                  <T>0',
        'lo: Ip6InECT1Pkts                   <T>0',
        'lo: Ip6InECT0Pkts                   <T>0',
        'lo: Ip6InCEPkts                     <T>0',
        'lo: Ip6OutTransmits                 <T>0',
        'lo: Icmp6InMsgs                     <T>0',
        'lo: Icmp6InErrors                   <T>0',
        'lo: Icmp6OutMsgs                    <T>0',
        'lo: Icmp6OutErrors                  <T>0',
        'lo: Icmp6InCsumErrors               <T>0',
        'lo: Icmp6InDestUnreachs             <T>0',
        'lo: Icmp6InPktTooBigs               <T>0',
        'lo: Icmp6InTimeExcds                <T>0',
        'lo: Icmp6InParmProblems             <T>0',
        'lo: Icmp6InEchos                    <T>0',
        'lo: Icmp6InEchoReplies              <T>0',
        'lo: Icmp6InGroupMembQueries         <T>0',
        'lo: Icmp6InGroupMembResponses       <T>0',
        'lo: Icmp6InGroupMembReductions      <T>0',
        'lo: Icmp6InRouterSolicits           <T>0',
        'lo: Icmp6InRouterAdvertisements     <T>0',
        'lo: Icmp6InNeighborSolicits         <T>0',
        'lo: Icmp6InNeighborAdvertisements   <T>0',
        'lo: Icmp6InRedirects                <T>0',
        'lo: Icmp6InMLDv2Reports             <T>0',
        'lo: Icmp6OutDestUnreachs            <T>0',
        'lo: Icmp6OutPktTooBigs              <T>0',
        'lo: Icmp6OutTimeExcds               <T>0',
        'lo: Icmp6OutParmProblems            <T>0',
        'lo: Icmp6OutEchos                   <T>0',
        'lo: Icmp6OutEchoReplies             <T>0',
        'lo: Icmp6OutGroupMembQueries        <T>0',
        'lo: Icmp6OutGroupMembResponses      <T>0',
        'lo: Icmp6OutGroupMembReductions     <T>0',
        'lo: Icmp6OutRouterSolicits          <T>0',
        'lo: Icmp6OutRouterAdvertisements    <T>0',
        'lo: Icmp6OutNeighborSolicits        <T>0',
        'lo: Icmp6OutNeighborAdvertisements  <T>0',
        'lo: Icmp6OutRedirects               <T>0',
        'lo: Icmp6OutMLDv2Reports            <T>0',
        'nf_log: 0 NONE ()',
        'nf_log: 1 NONE ()',
        'nf_log: 2 NONE ()',
        'nf_log: 3 NONE ()',
        'nf_log: 4 NONE ()',
        'nf_log: 5 NONE ()',
        'nf_log: 6 NONE ()',
        'nf_log: 7 NONE ()',
        'nf_log: 8 NONE ()',
        'nf_log: 9 NONE ()',
        'nf_log:10 NONE ()',
        'ndisc_cache: entries  allocs   destroys hash_grows lookups  hits     res_failed rcv_probes_mcast rcv_probes_ucast periodic_gc_runs forced_gc_runs unresolved_discards table_fulls',
        'ndisc_cache: 00000000 00000000 00000000 00000000   00000000 00000000 00000000   00000000         00000000         00000000         00000000       00000000            00000000',
        'ndisc_cache: 00000000 00000000 00000000 00000000   00000000 00000000 00000000   00000000         00000000         00000000         00000000       00000000            00000000',
        'rt_cache: entries  in_hit   in_slow_tot in_slow_mc in_no_route in_brd   in_martian_dst in_martian_src out_hit  out_slow_tot out_slow_mc gc_total gc_ignored gc_goal_miss gc_dst_overflow in_hlist_search out_hlist_search',
        'rt_cache: 00000000 00000000 00000000    00000000   00000000    00000000 00000000       00000000       00000000 00000000     00000000    00000000 00000000   00000000     00000000        00000000        00000000',
        'rt_cache: 00000000 00000000 00000000    00000000   00000000    00000000 00000000       00000000       00000000 00000000     00000000    00000000 00000000   00000000     00000000        00000000        00000000',
        'arp_cache: entries  allocs   destroys hash_grows lookups  hits     res_failed rcv_probes_mcast rcv_probes_ucast periodic_gc_runs forced_gc_runs unresolved_discards table_fulls',
        'arp_cache lines: 3',
        'TEST PASS procnetdirs',
    ], initrd="build/rootfs-base.cpio")
    # Linux 7.0's trie for these routes (fib_add_ifaddr's local routes on
    # eth0 and lo, the main table's subnet and default routes).
    test("fibtrie", "init=/bin/sh -- /tests/fibtrie.sh", [
        'fib_trie:Main:',
        'fib_trie:  +-- 0.0.0.0/1 2 0 2',
        'fib_trie:     +-- 0.0.0.0/4 2 0 2',
        'fib_trie:        |-- 0.0.0.0',
        'fib_trie:           /0 universe UNICAST',
        'fib_trie:        +-- 10.0.2.0/24 2 0 2',
        'fib_trie:           +-- 10.0.2.0/28 2 0 2',
        'fib_trie:              |-- 10.0.2.0',
        'fib_trie:                 /24 link UNICAST',
        'fib_trie:              |-- 10.0.2.15',
        'fib_trie:                 /32 host LOCAL',
        'fib_trie:           |-- 10.0.2.255',
        'fib_trie:              /32 link BROADCAST',
        'fib_trie:     +-- 127.0.0.0/8 2 0 2',
        'fib_trie:        +-- 127.0.0.0/31 1 0 0',
        'fib_trie:           |-- 127.0.0.0',
        'fib_trie:              /8 host LOCAL',
        'fib_trie:           |-- 127.0.0.1',
        'fib_trie:              /32 host LOCAL',
        'fib_trie:        |-- 127.255.255.255',
        'fib_trie:           /32 link BROADCAST',
        'fib_trie:Local:',
        'fib_triestat:Basic info: size of leaf: 48 bytes, size of tnode: 40 bytes.',
        'fib_triestat:Main:',
        'fib_triestat:<T>Aver depth:     3.00',
        'fib_triestat:<T>Max depth:      4',
        'fib_triestat:<T>Leaves:         7',
        'fib_triestat:<T>Prefixes:       7',
        'fib_triestat:<T>Internal nodes: 6',
        'fib_triestat:<T>  1: 1  2: 5',
        'fib_triestat:<T>Pointers: 22',
        'fib_triestat:Null ptrs: 10',
        'fib_triestat:Total size: 2  kB',
        'fib_triestat:',
        'fib_triestat:Counters:',
        'fib_triestat:---------',
        'fib_triestat:gets = 0',
        'fib_triestat:backtracks = 0',
        'fib_triestat:semantic match passed = 0',
        'fib_triestat:semantic match miss = 0',
        'fib_triestat:null node hit= 0',
        'fib_triestat:skipped node resize = 0',
        'fib_triestat:Local:',
        "TEST PASS fibtrie",
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("fibaddr", "init=/tests/fibaddr", [
        'add primary 0',
        'primary trie 10.9.9.0 /24 host LOCAL',
        'primary trie 10.9.9.1 /32 host LOCAL',
        'primary trie 10.9.9.255 /32 link BROADCAST',
        'primary prefixes +6 route-lines 0',
        'add secondary 0',
        'both trie 10.9.9.0 /24 host LOCAL',
        'both trie 10.9.9.1 /32 host LOCAL',
        'both trie 10.9.9.2 /32 host LOCAL',
        'both trie 10.9.9.255 /32 link BROADCAST',
        'both prefixes +8 route-lines 0',
        'del secondary 0',
        'removed trie 10.9.9.0 /24 host LOCAL',
        'removed trie 10.9.9.1 /32 host LOCAL',
        'removed trie 10.9.9.255 /32 link BROADCAST',
        'removed prefixes +6 route-lines 0',
        'TEST PASS fibaddr',
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("proctop2", "init=/bin/sh -- /tests/proctop2.sh", [
        'dma -r--r--r-- 0 1',
        'fb -r--r--r-- 0 1',
        'mdstat -r--r--r-- 0 1',
        'latency_stats -rw-r--r-- 0 1',
        'bootconfig -r--r--r-- 0 1',
        'schedstat -r--r--r-- 0 1',
        'sysrq-trigger --w------- 0 1',
        'kmsg -r-------- 0 1',
        'dma:  4: cascade',
        'mdstat: Personalities : ',
        'mdstat: unused devices: <none>',
        'latency_stats: Latency Top version : v0.1',
        'latency_stats write: 0',
        'version 17',
        'schedstat timestamp: ok',
        'schedstat cpu lines: 2',
        'schedstat: domain0 MC 3 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0',
        'schedstat: domain0 MC 3 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0',
        'sysrq write: 0',
        'sysrq read: Input/output error',
        'kmsg read: 1',
        'acpi dr-xr-xr-x 2: . .. wakeup ',
        'driver dr-xr-xr-x 2: . .. rtc ',
        'fs dr-xr-xr-x 5: . .. ext4 jbd2 nfsd ',
        'fs/ext4 dr-xr-xr-x 2: . .. ',
        'fs/jbd2 dr-xr-xr-x 2: . .. ',
        'fs/nfsd dr-xr-xr-x 2: . .. ',
        'acpi/wakeup -rw-r--r--',
        'wakeup: Device\tS-state\t  Status   Sysfs node',
        'wakeup write: 0',
        'driver/rtc -r--r--r--',
        'rtc: rtc_time\t: HH:MM:SS',
        'rtc: rtc_date\t: YYYY-MM-DD',
        'rtc: alrm_time\t: HH:MM:SS',
        'rtc: alrm_date\t: YYYY-MM-DD',
        'rtc: alarm_IRQ\t: no',
        'rtc: alrm_pending\t: no',
        'rtc: update IRQ enabled\t: no',
        'rtc: periodic IRQ enabled\t: no',
        'rtc: periodic IRQ frequency\t: 1024',
        'rtc: max user IRQ frequency\t: 64',
        'rtc: 24hr\t\t: yes',
        'rtc: periodic_IRQ\t: no',
        'rtc: update_IRQ\t: no',
        'rtc: HPET_emulated\t: yes',
        'rtc: BCD\t\t: yes',
        'rtc: DST_enable\t: no',
        'rtc: periodic_freq\t: 1024',
        'rtc: batt_status\t: okay',
        'TEST PASS proctop2',
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("rtdump", "init=/tests/rtdump", [
        'start fam=2 127.0.0.0/8 table=255 type=2 scope=254 proto=2 src=127.0.0.1 prio=0 flags=0',
        'start fam=2 127.0.0.1/32 table=255 type=2 scope=254 proto=2 src=127.0.0.1 prio=0 flags=0',
        'start fam=2 127.255.255.255/32 table=255 type=3 scope=253 proto=2 src=127.0.0.1 prio=0 flags=0',
        'start fam=10 ::1/128 table=255 type=2 scope=0 proto=2 src=- prio=0 flags=0',
        'added fam=2 10.9.9.0/24 table=255 type=2 scope=254 proto=2 src=10.9.9.1 prio=0 flags=0',
        'added fam=2 10.9.9.1/32 table=255 type=2 scope=254 proto=2 src=10.9.9.1 prio=0 flags=0',
        'added fam=2 10.9.9.255/32 table=255 type=3 scope=253 proto=2 src=10.9.9.1 prio=0 flags=0',
        'added fam=2 127.0.0.0/8 table=255 type=2 scope=254 proto=2 src=127.0.0.1 prio=0 flags=0',
        'added fam=2 127.0.0.1/32 table=255 type=2 scope=254 proto=2 src=127.0.0.1 prio=0 flags=0',
        'added fam=2 127.255.255.255/32 table=255 type=3 scope=253 proto=2 src=127.0.0.1 prio=0 flags=0',
        'removed fam=2 127.0.0.0/8 table=255 type=2 scope=254 proto=2 src=127.0.0.1 prio=0 flags=0',
        'removed fam=2 127.0.0.1/32 table=255 type=2 scope=254 proto=2 src=127.0.0.1 prio=0 flags=0',
        'removed fam=2 127.255.255.255/32 table=255 type=3 scope=253 proto=2 src=127.0.0.1 prio=0 flags=0',
        'TEST PASS rtdump',
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("iomemcred", "init=/tests/iomemcred", [
        '/proc/iomem root zeroed 0',
        '/proc/ioports root zeroed 0',
        '/proc/iomem rewound zeroed 0',
        '/proc/iomem fresh zeroed 1',
        '/proc/iomem dup zeroed 0',
        '/proc/iomem reopened zeroed 1',
        '/proc/ioports rewound zeroed 0',
        '/proc/ioports fresh zeroed 1',
        '/proc/ioports dup zeroed 0',
        '/proc/ioports reopened zeroed 1',
        'TEST PASS iomemcred',
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("procirq", "init=/tests/procirq", [
        'proc irq d_type dir 1; nlink is 2 + dirs 1',
        '/proc/irq: 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 default_smp_affinity (nlink 18)',
        '/proc/irq/default_smp_affinity 644: 3|',
        '/proc/irq/0: node spurious smp_affinity affinity_hint smp_affinity_list effective_affinity effective_affinity_list (nlink 2)',
        '/proc/irq/0/node 444: 0|',
        '/proc/irq/0/spurious 444: count N|unhandled N|last_unhandled N ms|',
        '/proc/irq/0/smp_affinity 444: 3|',
        '/proc/irq/0/affinity_hint 444: 0|',
        '/proc/irq/0/smp_affinity_list 444: 0-1|',
        '/proc/irq/1: node i8042 spurious smp_affinity affinity_hint smp_affinity_list effective_affinity effective_affinity_list (nlink 3)',
        '/proc/irq/1/node 444: 0|',
        '/proc/irq/1/spurious 444: count N|unhandled N|last_unhandled N ms|',
        '/proc/irq/1/smp_affinity 644: 3|',
        '/proc/irq/1/affinity_hint 444: 0|',
        '/proc/irq/1/smp_affinity_list 644: 0-1|',
        '/proc/irq/3: node spurious smp_affinity affinity_hint smp_affinity_list effective_affinity effective_affinity_list (nlink 2)',
        '/proc/irq/3/node 444: 0|',
        '/proc/irq/3/spurious 444: count N|unhandled N|last_unhandled N ms|',
        '/proc/irq/3/smp_affinity 644: 3|',
        '/proc/irq/3/affinity_hint 444: 0|',
        '/proc/irq/3/smp_affinity_list 644: 0-1|',
        '/proc/irq/4: node ttyS0 spurious smp_affinity affinity_hint smp_affinity_list effective_affinity effective_affinity_list (nlink 3)',
        '/proc/irq/4/node 444: 0|',
        '/proc/irq/4/spurious 444: count N|unhandled N|last_unhandled N ms|',
        '/proc/irq/4/smp_affinity 644: 3|',
        '/proc/irq/4/affinity_hint 444: 0|',
        '/proc/irq/4/smp_affinity_list 644: 0-1|',
        '/proc/irq/4/ttyS0: (nlink 2)',
        '/proc/irq/16: errno 2',
        "write /proc/irq/3/smp_affinity '1': 1 errno 0",
        '/proc/irq/3/smp_affinity 644: 1|',
        '/proc/irq/3/smp_affinity_list 644: 0|',
        "write /proc/irq/3/smp_affinity '0': -1 errno 22",
        "write /proc/irq/3/smp_affinity '4': -1 errno 75",
        "write /proc/irq/3/smp_affinity 'zz': -1 errno 22",
        "write /proc/irq/3/smp_affinity_list '1': 1 errno 0",
        '/proc/irq/3/smp_affinity 644: 2|',
        "write /proc/irq/3/smp_affinity_list '0-1': 4 errno 0",
        '/proc/irq/3/smp_affinity_list 644: 0-1|',
        "write /proc/irq/3/smp_affinity_list '5': -1 errno 34",
        "write /proc/irq/0/smp_affinity '1': -1 errno 1",
        "write /proc/irq/default_smp_affinity '2': 1 errno 0",
        '/proc/irq/default_smp_affinity 644: 2|',
        "write /proc/irq/default_smp_affinity '0': -1 errno 22",
        '/proc/irq/default_smp_affinity 644: 2|',
        "write /proc/irq/default_smp_affinity '3': 1 errno 0",
        'TEST PASS procirq',
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("procmtrr", "init=/tests/procmtrr", [
        'mode 644 size 0',
        'read one line: reg 0 count 1 uncachable ends at 4G 1 base MB 1',
        'regNN: base=NxNNNNNNNNN ( NNNNMB), size= NNNNMB, count=N: uncachable',
        "write 'x': -1 errno 22",
        "write 'disable=5': -1 errno 22",
        "write 'base=0x100000000 size=0x1000 type=bogus': -1 errno 22",
        "write 'base=0x100000123 size=0x1000 type=uncachable': -1 errno 22",
        'user open -1 errno 1',
        'user open w -1 errno 13',
        'TEST PASS procmtrr',
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("procscsi", "init=/tests/procscsi", [
        '/proc/scsi: sg/ scsi device_info',
        '/proc/scsi/sg: debug devices version allow_dio device_hdr device_strs def_reserved_size',
        '/proc/scsi/scsi 444: Attached devices:',
        '/proc/scsi/sg/allow_dio 644: 0',
        '/proc/scsi/sg/def_reserved_size 644: 32768',
        '/proc/scsi/sg/device_hdr 444: host\tchan\tid\tlun\ttype\topens\tqdepth\tbusy\tonline',
        '/proc/scsi/sg/version 444: 30536\t3.5.36 [20140603]',
        'debug 444:   def_reserved_size=32768',
        'devices 444',
        'device_strs 444',
        'device_info 444: 4803 bytes 182 lines hash 625942e2',
        "write /proc/scsi/sg/def_reserved_size '65536': 6 errno 0",
        '/proc/scsi/sg/def_reserved_size 644: 65536',
        'debug after:   def_reserved_size=65536',
        "write /proc/scsi/sg/def_reserved_size '1048577': -1 errno 34",
        "write /proc/scsi/sg/def_reserved_size '-1': -1 errno 22",
        "write /proc/scsi/sg/def_reserved_size 'x': -1 errno 22",
        "write /proc/scsi/sg/def_reserved_size '0é': -1 errno 22",
        "write /proc/scsi/sg/allow_dio '1é': -1 errno 22",
        '/proc/scsi/sg/def_reserved_size 644: 65536',
        '/proc/scsi/sg/allow_dio 644: 0',
        "write /proc/scsi/sg/def_reserved_size '32768': 5 errno 0",
        "write /proc/scsi/sg/allow_dio '1': 1 errno 0",
        '/proc/scsi/sg/allow_dio 644: 1',
        "write /proc/scsi/sg/allow_dio '7': 1 errno 0",
        '/proc/scsi/sg/allow_dio 644: 1',
        "write /proc/scsi/sg/allow_dio 'x': -1 errno 22",
        "write /proc/scsi/sg/allow_dio '0': 1 errno 0",
        "write /proc/scsi/scsi 'scsi add-single-device 9 0 0 0': -1 errno 6",
        'user write allow_dio -1 errno 13',
        'TEST PASS procscsi',
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("futexpidie", "init=/tests/futexpidie", [
        'PI owner exited during wait: r 0 errno 0 owner me 1 bits 0xc0000000',
        'PI2 owner exited during wait: r 0 errno 0 owner me 1 bits 0xc0000000',
        'TEST PASS futexpidie',
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("procbus", "init=/tests/procbus", [
        '/proc/bus 555 nlink 4: pci/ input/',
        '/proc/bus/input 555 nlink 2: devices handlers',
        '/proc/bus/pci 555 nlink 3: 00/ devices',
        'input/devices 444',
        'input/handlers 444',
        'pci/devices 444',
        'devices lines 1: well-formed 1, config ids match 1',
        'resources sized and aligned 1',
        'bus dir 555 nlink 2',
        'one file per function 1',
        'config 644 size 256',
        'root read 256',
        'root read @250 6',
        'root read @256 0',
        'pread odd 3',
        'lseek end 256',
        'lseek 300 -1 errno 22',
        'lseek 256 256',
        'write same 1',
        'write @256 0',
        'line kept 1',
        'user read root fd 256',
        'user write root fd 1',
        'user read 64',
        'user read @60 4',
        'user read @64 0',
        'user open w -1 errno 13',
        'TEST PASS procbus',
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("procddebug", "init=/tests/procddebug", [
        'dir 555 nlink 2',
        'control 644',
        'first: # filename:lineno [module]function flags format',
        "write 'module nosuchmod +p': 19 errno 0",
        "write 'file nosuch.c +p': 16 errno 0",
        "write 'func nosuchfn -p': 16 errno 0",
        'write \'format "no such" =_\': 19 errno 0',
        "write 'class NOSUCH +p': 15 errno 0",
        "write 'bogus': -1 errno 22",
        "write 'module nosuchmod +z': -1 errno 22",
        "write 'module nosuchmod': -1 errno 22",
        "write 'module +p': -1 errno 22",
        "write '+p': 2 errno 0",
        "write '': 0 errno 0",
        "write '  ': 2 errno 0",
        "write '# comment': 9 errno 0",
        "write 'module nosuchmod +p; func nosuch -p': 35 errno 0",
        "write 'module a +p|bogus|func b -p': -1 errno 22",
        "write 'line 1-2 module x =p': 20 errno 0",
        "write 'module x line 9-1 +p': -1 errno 22",
        "write 'line 5- module x +p': 19 errno 0",
        "write 'line -5 module x +p': 19 errno 0",
        "write 'line x module x +p': -1 errno 22",
        "write 'module a module b +p': -1 errno 22",
        "write 'module 'quoted name' +mflt': 26 errno 0",
        'write \'module "unclosed +p\': -1 errno 22',
        "write 'func a file b module c format d line 1 +': -1 errno 22",
        "write 'func a file b module c format d line 1 c': -1 errno 22",
        "write 'MODULE x +p': -1 errno 22",
        "write 'module x +P': -1 errno 22",
        "write 'module x =': 10 errno 0",
        "write 'module x +p # trailing': 22 errno 0",
        "write 'file nosuch.c:5 +p': 18 errno 0",
        "write 'file nosuch.c:5-9 +p': 20 errno 0",
        "write 'file nosuch.c:9-5 +p': -1 errno 22",
        "write 'file nosuch.c:5- +p': 19 errno 0",
        "write 'file nosuch.c:-5 +p': 19 errno 0",
        "write 'file nosuch.c:x +p': 18 errno 0",
        "write 'file nosuch.c: +p': 17 errno 0",
        "write 'file nosuch.c:5 line 6 +p': -1 errno 22",
        "write 'line 6 file nosuch.c:5 +p': -1 errno 22",
        "write 'file a:b:5 +p': 13 errno 0",
        "write 'file a:fn func g +p': -1 errno 22",
        "write 'file a:*x +p': 12 errno 0",
        "write 'file a:?x +p': 12 errno 0",
        "write 'func f:5 +p': 11 errno 0",
        "write 'module m:5 +p': 13 errno 0",
        "write 'line 5-5 +p': 11 errno 0",
        "write 'line 0 +p': 9 errno 0",
        "write 'line 0 line 5 +p': 16 errno 0",
        "write 'line 5 line 0 +p': -1 errno 22",
        "write 'line 4294967295 +p': 18 errno 0",
        "write 'line 4294967296 +p': -1 errno 22",
        "write 'line 1-2-3 +p': -1 errno 22",
        "write 'line - +p': 9 errno 0",
        "write 'line +5 +p': 10 errno 0",
        "write 'line 05 +p': 10 errno 0",
        "write 'line 0x5 +p': -1 errno 22",
        "write 'line -0 +p': 10 errno 0",
        "write '+p                                      ': -1 errno 7",
        "write '+p                                      ': 4095 errno 0",
        'TEST PASS procddebug',
    ], initrd="build/rootfs-base.cpio")
    test("udptos", "init=/tests/udptos", [
        'v4 default: send 0 got 0',
        'v4 IP_TOS 0x28: send 0 got 0x28',
        'v4 IP_TOS 0xb9: send 0 got 0xb9',
        'v4 cmsg IP_TOS 0x10 int: send 0 got 0x10',
        'v4 cmsg IP_TOS 0x48 byte: send 0 got 0x48',
        'v4 after cmsg: send 0 got 0xb9',
        'v4 cmsg IP_TOS 256: send -22',
        'v4 cmsg IP_TOS -1: send -22',
        'v4 IP_TOS 0: send 0 got 0',
        'v4 connected write: send 0 got 0x60',
        'v6 default: send 0 got 0',
        'v6 IPV6_TCLASS 0x48: send 0 got 0x48',
        'v6 cmsg IPV6_TCLASS 0x2e: send 0 got 0x2e',
        'v6 cmsg IPV6_TCLASS -1: send 0 got 0xff',
        'v6 cmsg IPV6_TCLASS 256: send -22',
        'v6 IPV6_TCLASS -1: send 0 got 0',
        'v6 IPV6_TCLASS after -1: 0',
        'v6 IPV6_TCLASS -2: -1 errno 22',
        'v6 IPV6_TCLASS 256: -1 errno 22',
        'v6 burst: 0 0x48 0 0x2e 0xb8 0',
        'v4 burst: 0 0x48 0 0x2e 0xb8 0',
        'mapped TCLASS only: send 0 got 0',
        'mapped IP_TOS 0x88: send 0 got 0x88',
        'add fd00::2: 0',
        'v4 same port, two sources: sent 16, matching 16, wrong 0',
        'v6 same port, two sources: sent 16, matching 16, wrong 0',
        'v4 closed with sends queued, rebound: sent 1, wrong 0, last 0x10',
        'v6 closed with sends queued, rebound: sent 1, wrong 0, last 0x10',
        'TEST PASS udptos',
    ], initrd="build/rootfs-base.cpio"),
    test("udpclose", "init=/tests/udpclose", [
        "round 0: sent 16, received 16",
        "round 1: sent 16, received 16",
        "round 2: sent 16, received 16",
        "round 3: sent 16, received 16",
        "TEST PASS udpclose",
    ], initrd="build/rootfs-base.cpio"),
    test("tcptos", "init=/tests/tcptos", [
        'v4 client set 0x29 reads 0x28',
        'v4 accepted IP_TOS 0x48',
        'v4 client SYN 0x28, segments: 0x28',
        'v4 server SYN-ACK 0x48, segments: 0x48 0x88',
        'v4 reply to an out-of-window segment: 0x88',
        'v6 client set 0x29 reads 0x28',
        'v6 accepted IP_TOS 0x48 IPV6_TCLASS 0x60',
        'v6 client SYN 0x28, segments: 0x28',
        'v6 server SYN-ACK 0x60, segments: 0x60 0x88',
        'v4 to v6 any client set 0x29 reads 0x28',
        'v4 to v6 any accepted IP_TOS 0x48 IPV6_TCLASS 0x60',
        'v4 to v6 any client SYN 0x28, segments: 0x28',
        'v4 to v6 any server SYN-ACK 0x48, segments: 0x48 0x88',
        'v4 to v6 any reply to an out-of-window segment: 0x88',
        'v6 to v6 any client set 0x29 reads 0x28',
        'v6 to v6 any accepted IP_TOS 0x48 IPV6_TCLASS 0x60',
        'v6 to v6 any client SYN 0x28, segments: 0x28',
        'v6 to v6 any server SYN-ACK 0x60, segments: 0x60 0x88',
        'TEST PASS tcptos',
    ], initrd="build/rootfs-base.cpio"),
    test("udpsendctl", "init=/tests/udpsendctl", [
        'v4 default: ttl 64 from 127.0.0.1',
        'v4 cmsg IP_TTL 7: ttl 7 from 127.0.0.1',
        'v4 after cmsg: ttl 64 from 127.0.0.1',
        'v4 cmsg IP_TTL 0: send errno 22',
        'v4 cmsg IP_TTL 256: send errno 22',
        'v4 cmsg IP_TTL -1: send errno 22',
        'v4 cmsg IP_TTL byte: send errno 22',
        'v4 IP_TTL 33: ttl 33 from 127.0.0.1',
        'v4 IP_TTL 33, cmsg 5: ttl 5 from 127.0.0.1',
        'v4 burst: ttl 3 from 127.0.0.1',
        'v4 burst: ttl 200 from 127.0.0.1',
        'v4 burst: ttl 3 from 127.0.0.1',
        'v4 burst: ttl 17 from 127.0.0.1',
        'v4 pktinfo spec_dst 127.0.0.2: ttl 33 from 127.0.0.2',
        'v4 pktinfo lo, 127.0.0.2: ttl 33 from 127.0.0.2',
        'v4 pktinfo ifindex 77: send errno 19',
        'v4 pktinfo spec_dst 192.0.2.1: send errno 101',
        'v4 pktinfo short: send errno 22',
        'v4 unknown IP cmsg 99: send errno 22',
        'v6 default: ttl 64 from ::1',
        'v6 cmsg HOPLIMIT 7: ttl 7 from ::1',
        'v6 cmsg HOPLIMIT 0: ttl 0 from ::1',
        'v6 cmsg HOPLIMIT -1: ttl 64 from ::1',
        'v6 cmsg HOPLIMIT 256: send errno 22',
        'v6 cmsg HOPLIMIT -2: send errno 22',
        'v6 HOPS 40, cmsg -1: ttl 40 from ::1',
        'v6 HOPS 40, cmsg 6: ttl 6 from ::1',
        'v6 pktinfo ::1: ttl 40 from ::1',
        'v6 pktinfo 2001:db8::1: send errno 22',
        'v6 pktinfo ifindex 77: send errno 19',
        'v6 pktinfo lo: ttl 40 from ::1',
        'v6 pktinfo short: send errno 22',
        'v6 unknown IPV6 cmsg 99: send errno 22',
        'TEST PASS udpsendctl',
    ], initrd="build/rootfs-base.cpio"),
    test("pktinfoif", "init=/tests/pktinfoif", [
        'eth0 10.9.0.1/24: 0',
        'eth0 fd09::1/64: 0',
        'to 127.0.0.1: from 127.0.0.1 on lo',
        'to 127.0.0.1 via eth0: recv errno 11',
        'to 10.9.0.1: from 10.9.0.1 on eth0',
        'to 10.9.0.1 via lo: from 10.9.0.1 on lo',
        'to 127.0.0.1 via eth0 from 127.0.0.1: send errno 22',
        'to 127.0.0.1 via lo from 10.9.0.1: from 10.9.0.1 on lo',
        '239.1.2.3, MULTICAST_IF eth0: from 10.9.0.1 on eth0',
        '239.1.2.3, MULTICAST_IF eth0, via lo: from 10.9.0.1 on lo',
        '239.1.2.3, MULTICAST_IF lo: from 10.9.0.1 on lo',
        '239.1.2.3, MULTICAST_IF lo, via eth0: from 10.9.0.1 on eth0',
        'to ::1: from ::1 on lo',
        'to ::1 via eth0: send errno 101',
        'to fd09::1: from fd09::1 on eth0',
        'to fd09::1 via lo: send errno 101',
        'to ::1 via lo from fd09::1: from fd09::1 on lo',
        'to ::1 via eth0 from ::1: send errno 22',
        'to fd09::1 via eth0 from fd09::1: from fd09::1 on eth0',
        'unbound to 127.0.0.1 via eth0: 0',
        '  then bound: yes',
        'lo only, 239.1.2.3: send -101',
        'lo only, 239.1.2.3 via lo: from 10.9.0.1 on lo',
        'TEST PASS pktinfoif',
    ], initrd="build/rootfs-base.cpio"),
    # Output as Linux 7.0's.
    test("kpage", "init=/tests/kpage", [
        '/proc/kpagecount: mode 100400 size 0',
        '/proc/kpageflags: mode 100400 size 0',
        '/proc/kpagecgroup: mode 100400 size 0',
        'read 7: -1 errno 22',
        'pread at 4: -1 errno 22',
        'pread 16: 16',
        'pread past the end: 0',
        'SEEK_END: -1 errno 22',
        'SEEK_SET 64: 64',
        'pfn 0: flags 100000000 count 0',
        'anon page: flags 400005808 count 1',
        "  its cgroup is the root's: 1",
        'after fork: flags 5808 count 2',
        'child exit 0',
        'read 4096 at 0: 4096',
        '  pfn 0 and 255 reserved: 1 1',
        'read 128 KiB at 0: 131072',
        'zero page: flags 101000000 count 0 cgroup 0',
        'as nobody: -1 errno 13',
        'TEST PASS kpage',
    ], initrd="build/rootfs-base.cpio"),
    # Output as Linux 7.0's.
    test("proctimer", "init=/tests/proctimer", [
        'timer_list: mode 100400',
        'vmallocinfo: mode 100400',
        'Timer List Version: v0.10',
        'HRTIMER_MAX_CLOCK_BASES: 8',
        'now plausible: 1',
        'line 4 blank: 1',
        'cpus listed: 1',
        'clock bases: 8 each',
        'index, resolution, offsets right: 1 1 1',
        'sleeping child listed: 1',
        'cpu 0 fields: expires_next hres_active nr_events nr_retries nr_hangs max_hang_time nohz highres last_tick tick_stopped idle_jiffies idle_calls idle_sleeps idle_entrytime idle_waketime idle_exittime idle_sleeptime iowait_sleeptime last_jiffies next_timer idle_expires ',
        'jiffies lines: 1',
        'tick devices: 1, broadcast 1, per CPU in order 1, clock event devices 1',
        'nobody timer_list: -1 errno 13',
        'nobody vmallocinfo: -1 errno 13',
        'TEST PASS proctimer',
    ], initrd="build/rootfs-base.cpio"),
    # Output as Linux 7.0's.
    test("kallsyms", "init=/tests/kallsyms", [
        'mode 100444 size 0',
        'root: over 1000 symbols 1, format 1, ascending 1, all zero 0',
        'root: _text 1 _stext 1 _etext 1 _end 1',
        'root: _text == _stext 1, _stext < _etext 1, _etext < _end 1, kernel half 1',
        'root fd zeroed 0',
        'rewound read zeroed 0',
        'dup zeroed 0',
        'fresh zeroed 1',
        'reopened zeroed 1',
        'nobody: over 1000 symbols 1, format 1, ascending 1, all zero 1',
        'nobody: _text 0 _stext 0 _etext 0 _end 0',
        'TEST PASS kallsyms',
    ], initrd="build/rootfs-base.cpio"),
    test("kcore", "init=/tests/kcore", [
        'mode 100400, size over 2^46 1',
        'ident 1 class 2 data 1 version 1 osabi 0 type 4 machine 62 entry 0 phoff 64 shoff 0 ehsize 64 phentsize 56 shnum 0',
        'first PT_NOTE 1, memsz 0 1',
        'note CORE 1 size 336',
        'note CORE 3 size 136 fname vmlinux',
        'note CORE 4',
        'note VMCOREINFO 0 release 1 pagesize 1 _stext 1',
        'loads 1, offsets consistent 1, data offset page aligned and past notes 1, flags 1',
        '_stext readable 1, stable 1, nonzero 1',
        'own page read back 1',
        'SEEK_END is size 1',
        'without CAP_SYS_RAWIO: -1 errno 1',
        'nobody: -1 errno 13',
        'TEST PASS kcore',
    ], initrd="build/rootfs-base.cpio"),
    test("cmsgsize", "init=/tests/cmsgsize", ["TEST PASS cmsgsize"], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("pktinfo", "init=/tests/pktinfo", [
        "v4 opt-before 0",
        "v4 opt-after 1",
        "v4 to 127.0.0.1 cap=256 clen=32 flags=0 [0/8/28 if=1 spec=127.0.0.1 addr=127.0.0.1]",
        "v4 to 127.0.0.2 cap=256 clen=32 flags=0 [0/8/28 if=1 spec=127.0.0.2 addr=127.0.0.2]",
        "v4 to 127.1.2.3 cap=256 clen=32 flags=0 [0/8/28 if=1 spec=127.1.2.3 addr=127.1.2.3]",
        "v4 short cap=0 clen=0 flags=0x8",
        "v4 short cap=8 clen=0 flags=0x8",
        "v4 short cap=16 clen=16 flags=0x8 [0/8/16]",
        "v4 short cap=20 clen=20 flags=0x8 [0/8/20]",
        "v4 short cap=24 clen=24 flags=0x8 [0/8/24]",
        "v4 short cap=27 clen=27 flags=0x8 [0/8/27]",
        "v4 short cap=28 clen=28 flags=0 [0/8/28 if=1 spec=127.0.0.1 addr=127.0.0.1]",
        "v4 short cap=31 clen=31 flags=0 [0/8/28 if=1 spec=127.0.0.1 addr=127.0.0.1]",
        "v4 short cap=32 clen=32 flags=0 [0/8/28 if=1 spec=127.0.0.1 addr=127.0.0.1]",
        "v4 off cap=256 clen=0 flags=0",
        "v6 opt-before 0",
        "v6 opt-after 1",
        "v6 to ::1 cap=256 clen=40 flags=0 [41/50/36 if=1 addr=::1]",
        "v6 short cap=16 clen=16 flags=0x8 [41/50/16]",
        "v6 short cap=32 clen=32 flags=0x8 [41/50/32]",
        "v6 short cap=35 clen=35 flags=0x8 [41/50/35]",
        "v6 short cap=36 clen=36 flags=0 [41/50/36 if=1 addr=::1]",
        "v6 short cap=40 clen=40 flags=0 [41/50/36 if=1 addr=::1]",
        "v6 from v4 cap=256 clen=72 flags=0 [41/50/36 if=1 addr=::ffff:127.0.0.1] [0/8/28 if=1 spec=127.0.0.1 addr=127.0.0.1]",
        "TEST PASS pktinfo",
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("peekfds", "init=/tests/peekfds", [
        "stream peek1 2 ab fd=1 peek2 2 ab fd=1 new=1 same=1 recv 2 ab fd=1 same=1 next 2 cd fd=1 same=1 empty -1 EAGAIN",
        "dgram peek1 2 ab fd=1 peek2 2 ab fd=1 new=1 same=1 recv 2 ab fd=1 same=1 next 2 cd fd=1 same=1 empty -1 EAGAIN",
        "seqpacket peek1 2 ab fd=1 peek2 2 ab fd=1 new=1 same=1 recv 2 ab fd=1 same=1 next 2 cd fd=1 same=1 empty -1 EAGAIN",
        "TEST PASS peekfds",
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's (as root).
    test("cmsgsend", "init=/tests/cmsgsend", [
        "dgram none: 1 ok flags=0",
        "dgram short-buffer: 1 ok flags=0",
        "dgram one-fd: 1 ok fds=1 flags=0",
        "dgram one-fd-unpadded: 1 ok fds=1 flags=0",
        "dgram zero-fds: 1 ok flags=0",
        "dgram odd-len: 1 ok fds=1 flags=0",
        "dgram len-below-header: -1 EINVAL",
        "dgram len-past-buffer: -1 EINVAL",
        "dgram 253-fds: 1 ok fds=253 flags=0",
        "dgram 254-fds: -1 EINVAL",
        "dgram bad-fd: -1 EBADF",
        "dgram two-rights: 1 ok fds=2 flags=0",
        "dgram unknown-type: -1 EINVAL",
        "dgram other-level: 1 ok flags=0",
        "dgram cred-self: 1 ok cred=self,0,0 flags=0",
        "dgram cred-nopass: 1 ok flags=0",
        "dgram cred-ids: 1 ok cred=self,1234,5678 flags=0",
        "dgram cred-pid1: 1 ok cred=1,0,0 flags=0",
        "dgram cred-nopid: -1 ESRCH",
        "dgram cred-short: -1 EINVAL",
        "dgram cred-uid-1: -1 EINVAL",
        "dgram cred-then-fd: 1 ok cred=self,7,8 fds=1 flags=0",
        "stream none: 1 ok flags=0",
        "stream short-buffer: 1 ok flags=0",
        "stream one-fd: 1 ok fds=1 flags=0",
        "stream one-fd-unpadded: 1 ok fds=1 flags=0",
        "stream zero-fds: 1 ok flags=0",
        "stream odd-len: 1 ok fds=1 flags=0",
        "stream len-below-header: -1 EINVAL",
        "stream len-past-buffer: -1 EINVAL",
        "stream 253-fds: 1 ok fds=253 flags=0",
        "stream 254-fds: -1 EINVAL",
        "stream bad-fd: -1 EBADF",
        "stream two-rights: 1 ok fds=2 flags=0",
        "stream unknown-type: -1 EINVAL",
        "stream other-level: 1 ok flags=0",
        "stream cred-self: 1 ok cred=self,0,0 flags=0",
        "stream cred-nopass: 1 ok flags=0",
        "stream cred-ids: 1 ok cred=self,1234,5678 flags=0",
        "stream cred-pid1: 1 ok cred=1,0,0 flags=0",
        "stream cred-nopid: -1 ESRCH",
        "stream cred-short: -1 EINVAL",
        "stream cred-uid-1: -1 EINVAL",
        "stream cred-then-fd: 1 ok cred=self,7,8 fds=1 flags=0",
        "user default: 1 ok cred=self,1000,5 flags=0",
        "user saved-uid: 1 ok cred=self,1002,6 flags=0",
        "user root-uid: -1 EPERM",
        "user root-gid: -1 EPERM",
        "user pid1: -1 EPERM",
        "user nopid: -1 EPERM",
        "user peercred self,1001,6",
        "user peercred-unconnected 0,-1,-1",
        "TEST PASS cmsgsend",
    ], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("sockts", "init=/tests/sockts", [
        "unix 0+0 opts ts=0 tsns=0 tsnew=0 tsnsnew=0",
        "unix 0+0: n=0 flags=0",
        "unix 29+0 opts ts=1 tsns=0 tsnew=0 tsnsnew=0",
        "unix 29+0: 1/29/32 in=1 before-recv=1 n=1 flags=0",
        "unix 35+0 opts ts=0 tsns=1 tsnew=0 tsnsnew=0",
        "unix 35+0: 1/35/32 in=1 before-recv=1 n=1 flags=0",
        "unix 63+0 opts ts=0 tsns=0 tsnew=1 tsnsnew=0",
        "unix 63+0: 1/63/32 in=1 before-recv=1 n=1 flags=0",
        "unix 64+0 opts ts=0 tsns=0 tsnew=1 tsnsnew=1",
        "unix 64+0: 1/64/32 in=1 before-recv=1 n=1 flags=0",
        "unix 29+35 opts ts=0 tsns=1 tsnew=0 tsnsnew=0",
        "unix 29+35: 1/35/32 in=1 before-recv=1 n=1 flags=0",
        "unix 35+29 opts ts=1 tsns=0 tsnew=0 tsnsnew=0",
        "unix 35+29: 1/29/32 in=1 before-recv=1 n=1 flags=0",
        "unix 63+29 opts ts=1 tsns=0 tsnew=0 tsnsnew=0",
        "unix 63+29: 1/29/32 in=1 before-recv=1 n=1 flags=0",
        "unix 29+63 opts ts=0 tsns=0 tsnew=1 tsnsnew=0",
        "unix 29+63: 1/63/32 in=1 before-recv=1 n=1 flags=0",
        "unix 64+35 opts ts=0 tsns=1 tsnew=0 tsnsnew=0",
        "unix 64+35: 1/35/32 in=1 before-recv=1 n=1 flags=0",
        "unix ns-then-off opts ts=0 tsns=0 tsnew=0 tsnsnew=0",
        "unix ns-then-off: n=0 flags=0",
        "udp 0+0 opts ts=0 tsns=0 tsnew=0 tsnsnew=0",
        "udp 0+0: n=0 flags=0",
        "udp 29+0 opts ts=1 tsns=0 tsnew=0 tsnsnew=0",
        "udp 29+0: 1/29/32 in=1 before-recv=1 n=1 flags=0",
        "udp 35+0 opts ts=0 tsns=1 tsnew=0 tsnsnew=0",
        "udp 35+0: 1/35/32 in=1 before-recv=1 n=1 flags=0",
        "udp 63+0 opts ts=0 tsns=0 tsnew=1 tsnsnew=0",
        "udp 63+0: 1/63/32 in=1 before-recv=1 n=1 flags=0",
        "udp 64+0 opts ts=0 tsns=0 tsnew=1 tsnsnew=1",
        "udp 64+0: 1/64/32 in=1 before-recv=1 n=1 flags=0",
        "udp 29+35 opts ts=0 tsns=1 tsnew=0 tsnsnew=0",
        "udp 29+35: 1/35/32 in=1 before-recv=1 n=1 flags=0",
        "udp 35+29 opts ts=1 tsns=0 tsnew=0 tsnsnew=0",
        "udp 35+29: 1/29/32 in=1 before-recv=1 n=1 flags=0",
        "udp 63+29 opts ts=1 tsns=0 tsnew=0 tsnsnew=0",
        "udp 63+29: 1/29/32 in=1 before-recv=1 n=1 flags=0",
        "udp 29+63 opts ts=0 tsns=0 tsnew=1 tsnsnew=0",
        "udp 29+63: 1/63/32 in=1 before-recv=1 n=1 flags=0",
        "udp 64+35 opts ts=0 tsns=1 tsnew=0 tsnsnew=0",
        "udp 64+35: 1/35/32 in=1 before-recv=1 n=1 flags=0",
        "udp ns-then-off opts ts=0 tsns=0 tsnew=0 tsnsnew=0",
        "udp ns-then-off: n=0 flags=0",
        "tcp 0+0 opts ts=0 tsns=0 tsnew=0 tsnsnew=0",
        "tcp 0+0: n=0 flags=0",
        "tcp 29+0 opts ts=1 tsns=0 tsnew=0 tsnsnew=0",
        "tcp 29+0: 1/29/32 in=1 before-recv=1 n=1 flags=0",
        "tcp 35+0 opts ts=0 tsns=1 tsnew=0 tsnsnew=0",
        "tcp 35+0: 1/35/32 in=1 before-recv=1 n=1 flags=0",
        "tcp 63+0 opts ts=0 tsns=0 tsnew=1 tsnsnew=0",
        "tcp 63+0: 1/63/32 in=1 before-recv=1 n=1 flags=0",
        "tcp 64+0 opts ts=0 tsns=0 tsnew=1 tsnsnew=1",
        "tcp 64+0: 1/64/32 in=1 before-recv=1 n=1 flags=0",
        "tcp 29+35 opts ts=0 tsns=1 tsnew=0 tsnsnew=0",
        "tcp 29+35: 1/35/32 in=1 before-recv=1 n=1 flags=0",
        "tcp 35+29 opts ts=1 tsns=0 tsnew=0 tsnsnew=0",
        "tcp 35+29: 1/29/32 in=1 before-recv=1 n=1 flags=0",
        "tcp 63+29 opts ts=1 tsns=0 tsnew=0 tsnsnew=0",
        "tcp 63+29: 1/29/32 in=1 before-recv=1 n=1 flags=0",
        "tcp 29+63 opts ts=0 tsns=0 tsnew=1 tsnsnew=0",
        "tcp 29+63: 1/63/32 in=1 before-recv=1 n=1 flags=0",
        "tcp 64+35 opts ts=0 tsns=1 tsnew=0 tsnsnew=0",
        "tcp 64+35: 1/35/32 in=1 before-recv=1 n=1 flags=0",
        "tcp ns-then-off opts ts=0 tsns=0 tsnew=0 tsnsnew=0",
        "tcp ns-then-off: n=0 flags=0",
        "TEST PASS sockts",
    ], initrd="build/rootfs-base.cpio")
    test("unix", "init=/tests/unix", ["TEST PASS unix"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio")
    test("pty", "init=/tests/pty", ["TEST PASS pty"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("xattrat", "init=/tests/xattrat", ["TEST PASS xattrat"], initrd="build/rootfs-base.cpio")
    test("xattr", "init=/tests/xattr -- /tmp", ["TEST PASS xattr"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio")
    test("timer", "init=/tests/timer", ["TEST PASS timer"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("badargs", "init=/tests/badargs", ["behavior done", "all -1: 0 differ", "all 0: 0 differ", "TEST PASS badargs"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=120)
    test("cputimers", "init=/tests/cputimers", ["virtual ok", "prof ok", "process clock ok", "thread clock ok", "rlimit ok", "cpu nanosleep ok", "TEST PASS cputimers"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=120)
    test("epoll", "init=/tests/epoll", ["TEST PASS epoll"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("inotify", "init=/tests/inotify", ["TEST PASS inotify"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("procfd", "init=/tests/procfd", ["TEST PASS procfd"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("dirents", "init=/tests/dirents", ["TEST PASS dirents"], initrd="build/rootfs-base.cpio")
    test("perm", "init=/tests/perm", ["TEST PASS perm"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("ns", "init=/tests/ns", ["TEST PASS ns"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("userns", "init=/tests/userns", ["TEST PASS userns"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("pidns", "init=/tests/pidns", ["TEST PASS pidns"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("netns", "init=/tests/netns", ["TEST PASS netns"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("netsysctl", "init=/tests/netsysctl", ["TEST PASS netsysctl"], initrd="build/rootfs-base.cpio", timeout=60)
    test("ping", "init=/tests/ping", ["TEST PASS ping"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("socktimeo", "init=/tests/socktimeo", ["timeouts ok", "timed recv ok", "TEST PASS socktimeo"],
         initrd="build/rootfs-base.cpio", timeout=30)
    test("netlink", "init=/tests/netlink", ["TEST PASS netlink"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("procnet", "init=/tests/procnet", ["TEST PASS procnet"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("netstat", "init=/tests/netstat", ["TEST PASS netstat"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("tcpidle", "init=/tests/tcpidle", ["connected", "idle ok", "TEST PASS tcpidle"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=200)
    test("sysvipc", "init=/tests/sysvipc", ["shm ok", "sem ok", "msg ok", "TEST PASS sysvipc"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("timens", "init=/tests/timens", ["offsets ok", "child ok", "exec ok", "TEST PASS timens"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("klog", "init=/tests/klog", ["TEST PASS klog"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("oom", "init=/tests/oom", ["adj ok", "memcg ok", "populate ok", "global ok", "TEST PASS oom"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=120)
    test("mountapi", "init=/tests/mountapi", ["fsmount ok", "setattr ok", "open_tree ok", "fspick ok", "held ok", "params ok", "detached ro ok", "pivot ro ok", "sb owner ok", "no leak ok", "TEST PASS mountapi"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("tmpfslim", "init=/tests/tmpfslim", ["mount default: 0", "default: bsize 4096 blocks half free=all 1 files half used 1", "mount nr_inodes=10: 0", "ni10: bsize 4096 blocks half free=all 1 files 10 used 1", "  create 9: ENOSPC", "created 9", "ni10 full: bsize 4096 blocks half free=all 1 files 10 used 10", "mkdir full: -1 ENOSPC", "symlink full: -1 ENOSPC", "mkdir after unlink: 0", "remount nr_inodes=5: -1 EINVAL", "remount nr_inodes=20: 0", "ni20: bsize 4096 blocks half free=all 1 files 20 used 10", "remount nr_inodes=0: 0", "ni0: bsize 4096 blocks half free=all 1 files 0 used 0", "remount nr_inodes=30: -1 EINVAL", "remount size=8k: 0", "b size 8k: bsize 4096 blocks 2 free=all 1 files 0 used 0", "w1: 4096", "w2: 4096", "w3: -1 ENOSPC", "remount size=4k: -1 EINVAL", "remount size=1m: 0", "remount mode=0700: 0", "b mode 1777", "remount uid=5: 0", "b uid 0", "remount bogus: -1 EINVAL", "mount size=0: 0", "c unlimited: bsize 4096 blocks 0 free=all 1 files half used 1", "remount c size=1m: -1 EINVAL", "remount c size=0: 0", "fspick size 1m: 0", "fspick nr_inodes 100: 0", "fspick mode: 0", "fspick uid: 0", "fspick reconfigure: 0", "a after: bsize 4096 blocks 256 free=all 1 files 100 used 1", "a mode 1777 uid 0", "fspick size 4k: 0", "fspick nr_inodes 1: 0", "fspick reconfigure 2: 0", "nr_inodes 1k: 0", "nr_inodes x: -1 EINVAL", "nr_inodes -1: -1 EINVAL", "  log: e tmpfs: Bad value for 'nr_inodes'", "  log: e tmpfs: Bad value for 'nr_inodes'", "tmpfslim done"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("devpts", "init=/tests/devpts", ["instances ok", "options ok", "ptmx ok", "reconfigure ok", "TEST PASS devpts"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("umountbusy", "init=/tests/umountbusy", ["files ok", "cwd and mappings ok", "other processes ok", "mounts ok", "TEST PASS umountbusy"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("cgroup", "init=/tests/cgroup", ["membership ok", "pids ok", "limits ok", "cpu ok", "TEST PASS cgroup"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("timerfd", "init=/tests/timerfd", ["timerfd ok", "misc ok", "TEST PASS timerfd"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("siginfo", "init=/tests/siginfo", ["sender ok", "queue ok", "wait ok", "sigqueueinfo ok", "limit ok", "TEST PASS siginfo"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("coredump", "init=/tests/coredump", ["core ok", "limits ok", "TEST PASS coredump"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("xsave", "init=/tests/xsave", ["switch ok", "signal ok", "ptrace ok", "TEST PASS xsave"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    # RAM above 4 GiB (q35 with 8G: 2G low, 6G above 4G).
    test("highmem", "init=/tests/highmem -- 7000 4096", ["meminfo ok", "fill ok", "fork ok", "TEST PASS highmem"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=120, mem="8G")
    test("altstack", "init=/tests/altstack", ["fits ok", "overflow ok", "TEST PASS altstack"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("sysfs-ro", "init=/tests/sysfs", ["TEST PASS sysfs-ro"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("ptrace", "init=/tests/ptrace", ["TEST PASS ptrace"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("execargs", "init=/tests/execargs", ["bytes and empty argv ok", "string and vector limits ok",
         "shared stack budget ok", "TEST PASS execargs"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("schedparam", "init=/tests/schedparam", ["intervals ok", "priorities ok", "TEST PASS schedparam"],
         initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("nsids", "init=/tests/nsids", ["init ids ok", "new ids ok", "listns ok", "listns live ok", "mnt info ok", "pid translation ok", "TEST PASS nsids"],
         initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("exitleak", "init=/tests/exitleak", ["no leak ok", "TEST PASS exitleak"],
         initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=120)
    test("execmt", "init=/tests/execmt", ["execmt ok", "TEST PASS execmt"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("pivot", "init=/tests/pivot", ["pivot ok", "dotdot ok", "move ok", "cwd ok", "TEST PASS pivot"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("clock", "init=/tests/clock", ["settime ok", "adjtimex ok", "steps ok", "rtc ok", "TEST PASS clock"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("mqueue", "init=/tests/mqueue", ["open ok", "order ok", "block ok", "notify ok", "fs ok", "ns ok", "TEST PASS mqueue"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("seccomp", "init=/tests/seccomp", ["validate ok", "actions ok", "modes ok", "TEST PASS seccomp"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("pipetee", "init=/tests/pipetee", ["TEST PASS pipetee"], initrd="build/rootfs-base.cpio")
    test("kcmp", "init=/tests/kcmp", ["self ok", "epoll ok", "tasks ok", "TEST PASS kcmp"], initrd="build/rootfs-base.cpio")
    test("exitmm", "init=/tests/exitmm", ["child ok", "traced ok", "TEST PASS exitmm"], initrd="build/rootfs-base.cpio")
    test("futex", "init=/tests/futex", ["args ok", "wakeop ok", "requeue ok", "restart ok", "TEST PASS futex"], initrd="build/rootfs-base.cpio")
    test("futex2", "init=/tests/futex2", ["wake ok", "wait ok", "waitv ok", "requeue ok", "TEST PASS futex2"], initrd="build/rootfs-base.cpio")
    test("futexpi", "init=/tests/futexpi", ["uncontended ok", "handoff ok", "owner death ok", "timeout ok", "requeue ok", "TEST PASS futexpi"], initrd="build/rootfs-base.cpio")
    test("splice", "init=/tests/splice", ["pipes ok", "files ok", "capacity ok", "sockets ok", "TEST PASS splice"], initrd="build/rootfs-base.cpio")
    test("vmsplice", "init=/tests/vmsplice", ["args ok", "data ok", "blocking ok", "TEST PASS vmsplice"], initrd="build/rootfs-base.cpio")
    test("miscsys", "init=/tests/miscsys", ["lsm ok", "cachestat ok", "mrelease ok", "TEST PASS miscsys"], initrd="build/rootfs-base.cpio")
    test("mempolicy", "init=/tests/mempolicy", ["get ok", "set ok", "mbind ok", "home_node ok", "TEST PASS mempolicy"], initrd="build/rootfs-base.cpio")
    test("mseal", "init=/tests/mseal", ["mseal ok", "mprotect ok", "TEST PASS mseal"], initrd="build/rootfs-base.cpio")
    # Output as Linux 7.0's.
    test("shmseal", "init=/tests/shmseal", [
        'mseal all: 0',
        'shmdt: 0 errno 0',
        'still mapped: 1, nattch 1, dtime set 0',
        'mseal first page: 0',
        'shmdt half sealed: 0 errno 0',
        'nattch 2, first page mapped 1, second 0, dtime set 1',
        'shmdt again: 0 errno 0, nattch 2',
        'TEST PASS shmseal',
    ], initrd="build/rootfs-base.cpio"),
    # Output as Linux 7.0's.
    test("stickycreate", "init=/tests/stickycreate", [
        "regular 0, other's file: ok",
        "fifo 0, other's fifo: ok",
        "regular 1, other's file: Permission denied",
        "regular 1, other's file, read only: Permission denied",
        'regular 1, without O_CREAT: ok',
        'regular 1, O_CREAT|O_EXCL: File exists',
        "regular 1, dir owner's file: ok",
        'regular 1, new file: ok',
        "fifo 1, other's fifo: Permission denied",
        'regular 1, not sticky: ok',
        'regular 1, own file (fsuid): ok',
        'regular 1, group-writable sticky: ok',
        'regular 2, group-writable sticky: Permission denied',
        'fifo 2, group-writable sticky: Permission denied',
        'regular 2, not writable by others: ok',
        'TEST PASS stickycreate',
    ], initrd="build/rootfs-base.cpio"),
    test("threadsmax", "init=/tests/threadsmax", [
        'write 0: -22',
        'write -1: -22',
        'write 1073741824: -22',
        'write 1: 1',
        'write 19: 2',
        'write 1073741823: 10',
        'now 1073741823',
        'fork at limit: -1 errno 11',
        'pthread_create at limit: 11',
        'fork after restore: 1',
        'TEST PASS threadsmax',
    ], initrd="build/rootfs-base.cpio"),
    # Output as Linux 7.0's.
    test("nslastpid", "init=/tests/nslastpid", [
        'in ns: pid 1, ns_last_pid 1',
        'after a fork: child 2, ns_last_pid 2',
        'write 100: 0, now 100',
        'next child 101',
        'held 102; write held-1: 0',
        'next child skips the held number: 1',
        'write -1: -22',
        'child exited 0',
        'TEST PASS nslastpid',
    ], initrd="build/rootfs-base.cpio"),
    # Output as Linux 7.0's.
    test("ptsreconf", "init=/tests/ptsreconf", [
        'default: mode 600 gid 0',
        'reconfigure mode=0640,gid=5: 0 0 0 errno 0',
        'after: mode 640 gid 5',
        'remount mode=0600: 0 errno 0',
        'after remount: mode 600 gid 0',
        'TEST PASS ptsreconf',
    ], initrd="build/rootfs-base.cpio"),
    # Output as Linux 7.0's.
    test("fdinfox", "init=/tests/fdinfox", [
        '-- uffd before API',
        'pending:\t0',
        'total:\t0',
        'API:\taa:0:IOCTLS',
        'API aa features 80000100 ioctls cover API|REGISTER: 1',
        '-- uffd registered',
        'pending:\t0',
        'total:\t0',
        'API:\taa:80000100:IOCTLS',
        '-- uffd fault queued',
        'pending:\t1',
        'total:\t1',
        'API:\taa:80000100:IOCTLS',
        '-- uffd fault read',
        'pending:\t0',
        'total:\t1',
        'API:\taa:80000100:IOCTLS',
        'thread read 7',
        '-- uffd fault resolved',
        'pending:\t0',
        'total:\t0',
        'API:\taa:80000100:IOCTLS',
        '-- uffd second fault queued',
        'pending:\t1',
        'total:\t1',
        'API:\taa:80000100:IOCTLS',
        'thread read 0',
        '-- uffd resolved before read',
        'pending:\t0',
        'total:\t0',
        'API:\taa:80000100:IOCTLS',
        'poll after join: 0',
        'read after join: -1 errno 11',
        '-- fanotify no marks',
        'fanotify flags:3 event-flags:8000|',
        '-- fanotify marks',
        'fanotify flags:3 event-flags:8000|',
        'fanotify sdev:DEV0 mflags:0 mask:10 ignored_mask:0|',
        'fanotify mnt_id:MNT0 mflags:0 mask:20 ignored_mask:0|',
        'fanotify ino:INO1 sdev:DEV0 mflags:40 mask:48000020 ignored_mask:1 fhandle-bytes:c fhandle-type:1 f_handle:FH1|',
        'fanotify ino:INO0 sdev:DEV0 mflags:0 mask:a ignored_mask:0 fhandle-bytes:c fhandle-type:1 f_handle:FH0|',
        '-- fanotify after add and remove',
        'fanotify flags:3 event-flags:8000|',
        'fanotify sdev:DEV0 mflags:0 mask:10 ignored_mask:0|',
        'fanotify ino:INO1 sdev:DEV0 mflags:40 mask:48000020 ignored_mask:1 fhandle-bytes:c fhandle-type:1 f_handle:FH1|',
        'fanotify ino:INO0 sdev:DEV0 mflags:0 mask:b ignored_mask:0 fhandle-bytes:c fhandle-type:1 f_handle:FH0|',
        '-- fanotify content group',
        'fanotify flags:14 event-flags:8402|',
        'TEST PASS fdinfox',
    ], initrd="build/rootfs-base.cpio"),
    # Output as Linux 7.0's.
    test("acceptsnap", "init=/tests/acceptsnap", [
        'listener: rcvtimeo 7 sndtimeo 7 linger 0/3 keepalive 0 nodelay 0 timestamp 0',
        'first: rcvtimeo 3 sndtimeo 3 linger 1/3 keepalive 1 nodelay 1 timestamp 1',
        'second: rcvtimeo 7 sndtimeo 7 linger 0/3 keepalive 0 nodelay 0 timestamp 0',
        'third: rcvtimeo 9 sndtimeo 9 linger 1/9 keepalive 1 nodelay 1 timestamp 1',
        'TEST PASS acceptsnap',
    ], initrd="build/rootfs-base.cpio"),
    # Output as Linux 7.0's.
    test("mntuniq", "init=/tests/mntuniq", [
        'listed above the offset: 1, ascending: 1',
        'statx unique mask 4000, is the first listed: 1',
        "statmount: mnt_id is it 1, parent above the offset 1, old id is statx's 1",
        'handle unique id is it: 1',
        'statmount unknown: -1 errno 2',
        'statmount offset: -1 errno 22',
        'statmount small: -1 errno 22',
        'listmount unknown: -1 errno 2',
        'listmount small: -1 errno 22',
        'listmount after first: all but one 1, starts at the second 1',
        'listmount after a gap: 1 errno 0',
        'listmount past the last: 0 errno 0',
        'reverse below past the last: all 1, descending from the last 1',
        'listmount small param: -1 errno 22',
        'listmount offset param: -1 errno 22',
        'TEST PASS mntuniq',
    ], initrd="build/rootfs-base.cpio"),
    # Output as Linux 7.0's.
    test("mntnsid", "init=/tests/mntnsid", [
        'own by id: 1; other by id: one more mount 1',
        'other by fd: one more mount 1',
        'statmount newest by id: 0 /tmp/mx tmpfs ns named',
        'statmount newest by fd: 0 /tmp/mx tmpfs ns named',
        'statmount it in own namespace: -2',
        'statmount own mount in other: -2',
        'listmount bad id: -1 errno 2',
        'listmount fd and id: -1 errno 22',
        'listmount non-ns fd: -1 errno 22',
        'statmount bad id: -2',
        'statmount by fd, other ns id: -1 errno 22',
        'statmount by fd, own ns id: -22',
        'unprivileged listmount other: -1 errno 2',
        'unprivileged listmount other by fd: one more mount 1',
        'unprivileged statmount other: -1',
        'unprivileged statmount other by fd: 0 /tmp/mx tmpfs ns named',
        'unprivileged listmount own: 1',
        'TEST PASS mntnsid',
    ], initrd="build/rootfs-base.cpio"),
    # Output as Linux 7.0's.
    test("aioresfd", "init=/tests/aioresfd", [
        'submit: 1',
        'eventfd before: -1 errno 11, ring events 0',
        'eventfd after write: poll 1, read 8 value 1',
        'ring events 1, data 42 res 41',
        'getevents: 1',
        'submit again: 1',
        'own write: poll 1, read 8 value 1, ring events 1 res 41',
        'racing writer: missed 0 of 1000',
        'TEST PASS aioresfd',
    ], initrd="build/rootfs-base.cpio"),
    # Output as Linux 7.0's.
    test("reqkeyneg", "init=/tests/reqkeyneg", [
        'no callout: -1 errno 126',
        'session after: 0 keys',
        'callout: -1 errno 2',
        'session after callout: 1 keys [user;0;0;3f010000;nokey]',
        '/proc/keys nokey: flags I--Q-N- timeout about 1m perm 3f010000 type user nokey',
        'again, no callout: -1 errno 126',
        'again, callout: -1 errno 126',
        'session now: 1 keys [user;0;0;3f010000;nokey]',
        'search: -1 errno 126',
        'callout into dest: -1 errno 2',
        'dest: 1 keys [user;0;0;3f010000;other]',
        'keyring type with callout: -1 errno 1',
        'read negative: -1 errno 126',
        'add_key over it: same key 1',
        'request after add_key: same key 1 errno 0',
        'read: 4 data',
        '/proc/keys other: flags I--Q--- timeout perm perm 3f010000 type user other: 4',
        'callout upd: -1 errno 2',
        'update negative: -1 errno 126',
        'request after update: same key 0',
        'read: -1 ',
        '/proc/keys upd: flags I--Q-N- timeout about 1m perm 3f010000 type user upd',
        'TEST PASS reqkeyneg',
    ], initrd="build/rootfs-base.cpio"),
    # Output as Linux 7.0's.
    test("statxbtime", "init=/tests/statxbtime", [
        'tmpfs root: btime 1, unasked 0',
        'file btime within creation: 1',
        'file: btime 1, unasked 0',
        'after write, chmod, utimes, link, rename: same 1',
        'by fd: same 1',
        'dir: btime 1, unasked 0',
        'symlink: btime 1, unasked 0',
        'fifo: btime 1, unasked 0',
        'dir later than file: 1',
        'recreated: later 1',
        'procfs: btime 0, unasked 0',
        'pipe: btime 0',
        'TEST PASS statxbtime',
    ], initrd="build/rootfs-base.cpio"),
    # Output as Linux 7.0's (tools/linux-ref.sh with LYNUX_REF_DISK set to
    # a mkfs.ext4 image).
    test("fhconn", "init=/tests/fhconn", [
        'plain file: 0 errno 0 bytes 8 type 0x1 ino 1',
        'connectable file, 8 bytes: -1 errno 75 bytes 16 type 0xff',
        'connectable file: 0 errno 0 bytes 16 type 0x10002 ino 1 parent 1',
        'connectable dir: 0 errno 0 bytes 8 type 0x30001 ino 1',
        'connectable file in root: 0 errno 0 bytes 16 type 0x10002 ino 1 parent 1',
        'connectable root: 0 errno 0 bytes 8 type 0x30001 ino 1',
        'connectable, empty path: -1 errno 22 bytes 128 type 0',
        'connectable with fid: -1 errno 22 bytes 128 type 0',
        'connectable symlink: 0 errno 0 bytes 16 type 0x10002 ino 1 parent 1',
        'connectable, followed: 0 errno 0 bytes 16 type 0x10002 ino 0 parent 0',
        "followed names target 1, target's dir 1",
        'tmpfs connectable: -1 errno 95 bytes 128 type 0',
        'tmpfs connectable dir: -1 errno 95 bytes 128 type 0',
        'proc connectable: -1 errno 95 bytes 128 type 0',
        'open connectable file: opened file',
        'open connectable dir: opened dir',
        'open connectable file in root: opened file',
        'open without flags: opened file',
        'open file marked dir: failed errno 116',
        'open dir unmarked: opened dir',
        'open unknown flag: failed errno 22',
        'open dir flag only: opened dir',
        'open as plain type 2: opened file',
        'open invalid type: failed errno 116',
        'open plain invalid type: failed errno 116',
        'open type 0x102: failed errno 116',
        'open connectable, 8 bytes: opened file',
        'open after move: opened file',
        'open after parent removed: opened file',
        'TEST PASS fhconn',
    ], initrd="build/rootfs-base.cpio", disks=[(32, "mkfs.ext4 -q -F $IMG", "e2fsck -fn $IMG")]),
    # Output as Linux 7.0's.
    test("vmstk", "init=/tests/vmstk", [
        'start: VmStk 132 kB, VmLck 0 kB',
        'after 1 MiB of stack: grown to about 1 MiB 1',
        'mlock 3 pages: VmLck 12 kB',
        'munlock: VmLck 0 kB',
        'TEST PASS vmstk',
    ], initrd="build/rootfs-base.cpio"),
    # Output as Linux 7.0's.
    test("mqthread", "init=/tests/mqthread", [
        'register: 0 errno 0',
        'before a message: nothing',
        'message: 32 bytes, cookie 1, last byte 1, from family 16 pid 0 groups 0 len 12',
        'once only: nothing',
        'register again: 0 errno 0',
        'busy: -1 errno 16',
        'remove: 0 errno 0',
        'removed: 32 bytes, cookie 1, last byte 2, from family 16 pid 0 groups 0 len 12',
        'register for close: 0 errno 0',
        'closed a descriptor: 32 bytes, cookie 1, last byte 2, from family 16 pid 0 groups 0 len 12',
        'bad fd: -1 errno 9',
        'pipe: -1 errno 88',
        'udp socket: -1 errno 22',
        'bad cookie: -1 errno 14',
        'bad cookie, bad fd: -1 errno 14',
        'bad queue: -1 errno 9',
        'after errors: nothing',
        'dgram netlink: 0 errno 0',
        'after its socket closed: 0 errno 0',
        'glibc mq_notify: 0 errno 0',
        'glibc thread ran 1 value 77',
        'full: blocked after over 100 removals 1, errno 4',
        'after reading one: 0',
        'blocked registration: still waiting 1',
        'after another thread reads one: resumed 1, result 0',
        'drained: all 1, removed cookies 1',
        'register after draining: 0',
        'TEST PASS mqthread',
    ], initrd="build/rootfs-base.cpio"),
    # Output as Linux 7.0's.
    test("mqsysctl", "init=/tests/mqsysctl", [
        'defaults: msg_max=10 msgsize_max=8192 queues_max=256 msg_default=10 msgsize_default=8192',
        'msg_max writable 1',
        'msgsize_max writable 1',
        'queues_max writable 1',
        'msg_default writable 1',
        'msgsize_default writable 1',
        'write msg_max=0: -22',
        'write msg_max=65537: -22',
        'write msg_max=65536: 6',
        'write msgsize_max=127: -22',
        'write msgsize_max=16777217: -22',
        'write msg_default=0: -22',
        'write msg_default=65537: -22',
        'write msgsize_default=127: -22',
        'write msgsize_default=16777217: -22',
        'write queues_max=-1: 3',
        'write queues_max=abc: -22',
        'after range checks: msg_max=65536 msgsize_max=8192 queues_max=-1 msg_default=10 msgsize_default=8192',
        'write msg_max=5: 2',
        'write msgsize_max=300: 4',
        'write msg_default=3: 2',
        'write msgsize_default=200: 4',
        'default attrs: maxmsg 3 msgsize 200',
        'write msg_default=8: 2',
        'write msgsize_default=400: 4',
        'defaults over the maxima: maxmsg 5 msgsize 300',
        'root over the maxima: maxmsg 7 msgsize 500',
        'user at the maxima: maxmsg 5 msgsize 300',
        'user over msg_max: errno 22',
        'user over msgsize_max: errno 22',
        'write queues_max=1: 2',
        'user first queue: 1',
        'user second queue: 0 errno 28',
        'root second queue: 1',
        'write queues_max=-1: 3',
        'user with queues_max -1: 1 1',
        'write queues_max=1: 2',
        'new ipc namespace: msg_max=10 msgsize_max=8192 queues_max=256 msg_default=10 msgsize_default=8192',
        'write msg_max=7: 2',
        'this namespace: msg_max=5 msgsize_max=300 queues_max=1 msg_default=8 msgsize_default=400',
        'old fd after unshare: 5, fresh open: 10',
        'write through old fd: 2 errno 0',
        'new namespace after it: 10',
        "this namespace after the old fd's write: 6",
        'write msg_max=10: 3',
        'write msgsize_max=8192: 5',
        'write queues_max=256: 4',
        'write msg_default=10: 3',
        'write msgsize_default=8192: 5',
        'restored: msg_max=10 msgsize_max=8192 queues_max=256 msg_default=10 msgsize_default=8192',
        'TEST PASS mqsysctl',
    ], initrd="build/rootfs-base.cpio"),
    # Output as Linux 7.0's.
    test("ctlpwrite", "init=/tests/ctlpwrite", [
        '/proc/sys/fs/mqueue/msg_max: pread 1 errno 0, pwrite at 0 2 errno 0 [7], at 1 2 errno 0 [7], position 0',
        '/proc/sys/fs/pipe-max-size: pread 1 errno 0, pwrite at 0 8 errno 0 [1048576], at 1 8 errno 0 [1048576], position 0',
        '/proc/sys/fs/lease-break-time: pread 1 errno 0, pwrite at 0 3 errno 0 [45], at 1 3 errno 0 [45], position 0',
        '/proc/sys/kernel/perf_event_paranoid: pread 1 errno 0, pwrite at 0 2 errno 0 [3], at 1 2 errno 0 [3], position 0',
        '/proc/sys/vm/swappiness: pread 1 errno 0, pwrite at 0 3 errno 0 [61], at 1 3 errno 0 [61], position 0',
        '/proc/sys/kernel/hostname: pread 1 errno 0, pwrite at 0 3 errno 0 [hh], at 1 3 errno 0 [hzz], position 0',
        '/proc/self/oom_score_adj: pread 1 errno 0, pwrite at 0 2 errno 0 [5], at 1 2 errno 0 [7], position 0',
        '/proc/self/comm: pread 1 errno 0, pwrite at 0 -1 errno 29, at 1 -1 errno 29, position 0',
        '/proc/self/timens_offsets: pread 1 errno 0, pwrite at 0 -1 errno 29, at 1 -1 errno 29, position 0',
        '/proc/self/setgroups: pread 1 errno 0, pwrite at 0 -1 errno 29, at 1 -1 errno 29, position 0',
        '/proc/self/uid_map: pread 1 errno 0, pwrite at 0 -1 errno 29, at 1 -1 errno 29, position 0',
        'hostname 123: 4 [123], zz at 1: 3 [1zz], ab at 3 (the end): 3 [1zzab], cd at 9 (past it): 3 errno 0 [1zzab]',
        'TEST PASS ctlpwrite',
    ], initrd="build/rootfs-base.cpio"),
    # Output as Linux 7.0's (tools/linux-ref.sh with LYNUX_REF_NIC=1).
    test("ipfwd", "init=/tests/ipfwd", [
        'start: ip_forward 0 v4 all 0 default 0 lo 0 eth0 0 | v6 all 0 default 0 lo 0 eth0 0',
        'ip_forward=1: ip_forward 1 v4 all 1 default 1 lo 1 eth0 1 | v6 all 0 default 0 lo 0 eth0 0',
        'v4 eth0=0: ip_forward 1 v4 all 1 default 1 lo 1 eth0 0 | v6 all 0 default 0 lo 0 eth0 0',
        'v4 all=0: ip_forward 0 v4 all 0 default 0 lo 0 eth0 0 | v6 all 0 default 0 lo 0 eth0 0',
        'v4 default=1: ip_forward 0 v4 all 0 default 1 lo 0 eth0 0 | v6 all 0 default 0 lo 0 eth0 0',
        'v4 lo=1: ip_forward 0 v4 all 0 default 1 lo 1 eth0 0 | v6 all 0 default 0 lo 0 eth0 0',
        'v4 all=1: ip_forward 1 v4 all 1 default 1 lo 1 eth0 1 | v6 all 0 default 0 lo 0 eth0 0',
        'ip_forward=0: ip_forward 0 v4 all 0 default 0 lo 0 eth0 0 | v6 all 0 default 0 lo 0 eth0 0',
        'v6 all=1: ip_forward 0 v4 all 0 default 0 lo 0 eth0 0 | v6 all 1 default 1 lo 1 eth0 1',
        'v6 eth0=0: ip_forward 0 v4 all 0 default 0 lo 0 eth0 0 | v6 all 1 default 1 lo 1 eth0 0',
        'v6 default=0: ip_forward 0 v4 all 0 default 0 lo 0 eth0 0 | v6 all 1 default 0 lo 1 eth0 0',
        'v6 all=0: ip_forward 0 v4 all 0 default 0 lo 0 eth0 0 | v6 all 0 default 0 lo 0 eth0 0',
        'v6 default=1: ip_forward 0 v4 all 0 default 0 lo 0 eth0 0 | v6 all 0 default 1 lo 0 eth0 0',
        'v4 on, eth0 and default off: ip_forward 1 v4 all 1 default 0 lo 1 eth0 0 | v6 all 0 default 0 lo 0 eth0 0',
        'ip_forward=1 again: ip_forward 1 v4 all 1 default 0 lo 1 eth0 0 | v6 all 0 default 0 lo 0 eth0 0',
        'v4 all=1 again: ip_forward 1 v4 all 1 default 0 lo 1 eth0 0 | v6 all 0 default 0 lo 0 eth0 0',
        'v4 off, lo on: ip_forward 0 v4 all 0 default 0 lo 1 eth0 0 | v6 all 0 default 0 lo 0 eth0 0',
        'ip_forward=0 again: ip_forward 0 v4 all 0 default 0 lo 1 eth0 0 | v6 all 0 default 0 lo 0 eth0 0',
        'v4 all=0 again: ip_forward 0 v4 all 0 default 0 lo 1 eth0 0 | v6 all 0 default 0 lo 0 eth0 0',
        'v6 on, eth0 and default off: ip_forward 0 v4 all 0 default 0 lo 0 eth0 0 | v6 all 1 default 0 lo 1 eth0 0',
        'v6 all=1 again: ip_forward 0 v4 all 0 default 0 lo 0 eth0 0 | v6 all 1 default 1 lo 1 eth0 1',
        'v6 off, lo on: ip_forward 0 v4 all 0 default 0 lo 0 eth0 0 | v6 all 0 default 0 lo 1 eth0 0',
        'v6 all=0 again: ip_forward 0 v4 all 0 default 0 lo 0 eth0 0 | v6 all 0 default 0 lo 0 eth0 0',
        'TEST PASS ipfwd',
    ], initrd="build/rootfs-base.cpio"),
    # Output as Linux 7.0's (its dev/cdrom, for the reference VM's drive, skipped).
    test("sysdirs", "init=/tests/sysdirs", [
        '/proc/sys: abi debug dev fs kernel net user vm',
        '/proc/sys/abi/vsyscall32 644 [1]',
        '/proc/sys/debug/exception-trace 644 [1]',
        '/proc/sys/debug/kprobes-optimization 644 [1]',
        '/proc/sys/dev/hpet/ 555',
        '/proc/sys/dev/hpet/max-user-freq 644 [64]',
        '/proc/sys/dev/raid/ 555',
        '/proc/sys/dev/raid/speed_limit_max 644 [200000]',
        '/proc/sys/dev/raid/speed_limit_min 644 [1000]',
        '/proc/sys/dev/raid/sync_io_depth 644 [32]',
        '/proc/sys/dev/scsi/ 555',
        '/proc/sys/dev/scsi/logging_level 644 [0]',
        '/proc/sys/dev/tty/ 555',
        '/proc/sys/dev/tty/ldisc_autoload 644 [0]',
        '/proc/sys/dev/tty/legacy_tiocsti 644 [0]',
        'vsyscall32 <- 2: -1 errno 22, now 1',
        'vsyscall32 <- -1: -1 errno 22, now 1',
        'vsyscall32 <- 0: 2 errno 0, now 0',
        'exception-trace <- 2: 2 errno 0, now 2',
        'exception-trace <- -1: 3 errno 0, now -1',
        'exception-trace <- 0: 2 errno 0, now 0',
        'kprobes-optimization <- 2: -1 errno 22, now 1',
        'kprobes-optimization <- -1: -1 errno 22, now 1',
        'kprobes-optimization <- 0: 2 errno 0, now 0',
        'max-user-freq <- 2: 2 errno 0, now 2',
        'max-user-freq <- -1: 3 errno 0, now -1',
        'max-user-freq <- 0: 2 errno 0, now 0',
        'speed_limit_min <- 2: 2 errno 0, now 2',
        'speed_limit_min <- -1: 3 errno 0, now -1',
        'speed_limit_min <- 0: 2 errno 0, now 0',
        'sync_io_depth <- 2: 2 errno 0, now 2',
        'sync_io_depth <- -1: 3 errno 0, now -1',
        'sync_io_depth <- 0: 2 errno 0, now 0',
        'logging_level <- 2: 2 errno 0, now 2',
        'logging_level <- -1: -1 errno 22, now 0',
        'logging_level <- 0: 2 errno 0, now 0',
        'ldisc_autoload <- 2: -1 errno 22, now 0',
        'ldisc_autoload <- -1: -1 errno 22, now 0',
        'ldisc_autoload <- 0: 2 errno 0, now 0',
        'legacy_tiocsti <- 2: 2 errno 0, now 1',
        'legacy_tiocsti <- -1: 3 errno 0, now 1',
        'legacy_tiocsti <- 0: 2 errno 0, now 0',
        'TEST PASS sysdirs',
    ], initrd="build/rootfs-base.cpio"),
    # Output as Linux 7.0's.
    test("sysint", "init=/tests/sysint", [
        'exception-trace <- [007|]: 4 errno 0, now [7]',
        'exception-trace <- [+5|]: -1 errno 22, now [7]',
        'exception-trace <- [-0|]: 3 errno 0, now [0]',
        'exception-trace <- [2147483647|]: 11 errno 0, now [2147483647]',
        'exception-trace <- [2147483648|]: -1 errno 22, now [2147483647]',
        'exception-trace <- [-2147483648|]: 12 errno 0, now [-2147483648]',
        'exception-trace <- [-2147483649|]: -1 errno 22, now [-2147483648]',
        'exception-trace <- [99999999999999999999|]: -1 errno 22, now [-2147483648]',
        'exception-trace <- [0x10|]: 5 errno 0, now [16]',
        'exception-trace <- [  12  |]: 7 errno 0, now [12]',
        'exception-trace <- [5 6|]: 2 errno 0, now [5]',
        'exception-trace <- [5|6|]: 2 errno 0, now [5]',
        'exception-trace <- [1a|]: -1 errno 22, now [5]',
        'exception-trace <- []: 0 errno 0, now [5]',
        'exception-trace <- [|]: -1 errno 22, now [5]',
        'exception-trace <- [-|]: -1 errno 22, now [5]',
        'exception-trace <- [4294967295|]: -1 errno 22, now [5]',
        'exception-trace <- [010|]: 4 errno 0, now [8]',
        'exception-trace <- [08|]: -1 errno 22, now [8]',
        'exception-trace <- [0X1f|]: 5 errno 0, now [31]',
        'exception-trace <- [-0x10|]: 6 errno 0, now [-16]',
        'exception-trace <- [1]: 1 errno 0, now [1]',
        'printk <- [1 2|]: 4 errno 0, now [1\t2\t1\t7]',
        'printk <- [01 02 03 04|]: 12 errno 0, now [1\t2\t3\t4]',
        'printk <- [1 2 3 4 5|]: 8 errno 0, now [1\t2\t3\t4]',
        'printk <- [4 4 1 7|]: 8 errno 0, now [4\t4\t1\t7]',
        'abi/vsyscall32: 0..1',
        'debug/exception-trace: -2147483648..2147483647',
        'debug/kprobes-optimization: 0..1',
        'dev/hpet/max-user-freq: -2147483648..2147483647',
        'dev/raid/speed_limit_max: -2147483648..2147483647',
        'dev/raid/speed_limit_min: -2147483648..2147483647',
        'dev/raid/sync_io_depth: -2147483648..2147483647',
        'dev/scsi/logging_level: 0..2147483647',
        'dev/tty/ldisc_autoload: 0..1',
        'fs/aio-max-nr: 0..18446744073709551615',
        'fs/dentry-negative: 0..1',
        'fs/file-max: 0..9223372036854775807',
        'fs/mount-max: 1..2147483647',
        'fs/overflowgid: 0..65535',
        'fs/overflowuid: 0..65535',
        'fs/suid_dumpable: 0..2',
        'fs/epoll/max_user_watches: 0..9223372036854775807',
        'fs/inotify/max_queued_events: 0..2147483647',
        'fs/inotify/max_user_instances: 0..2147483647',
        'fs/inotify/max_user_watches: 0..2147483647',
        'fs/fanotify/max_queued_events: 0..2147483647',
        'fs/fanotify/max_user_groups: 0..2147483647',
        'fs/fanotify/max_user_marks: 0..2147483647',
        'fs/fanotify/watchdog_timeout: 0..2147483647',
        'fs/verity/require_signatures: 0..1',
        'kernel/acpi_video_flags: 0..18446744073709551615',
        'kernel/auto_msgmni: 0..1',
        'kernel/bpf_stats_enabled: 0..1',
        'kernel/core_file_note_size_limit: 4194304..16777216',
        'kernel/core_pipe_limit: 0..2147483647',
        'kernel/core_sort_vma: 0..1',
        'kernel/ctrl-alt-del: -2147483648..2147483647',
        'kernel/dmesg_restrict: 0..1',
        'kernel/firmware_config/force_sysfs_fallback: 0..1',
        'kernel/firmware_config/ignore_sysfs_fallback: 0..1',
        'kernel/ftrace_enabled: -2147483648..2147483647',
        'kernel/hardlockup_all_cpu_backtrace: 0..1',
        'kernel/hardlockup_panic: 0..1',
        'kernel/hung_task_all_cpu_backtrace: 0..1',
        'kernel/hung_task_check_count: 0..2147483647',
        'kernel/hung_task_check_interval_secs: 0..9223372036854775',
        'kernel/hung_task_panic: 0..2147483647',
        'kernel/hung_task_timeout_secs: 0..9223372036854775',
        'kernel/hung_task_warnings: -1..2147483647',
        'kernel/io_delay_type: -2147483648..2147483647',
        'kernel/io_uring_disabled: 0..2',
        'kernel/io_uring_group: -2147483648..2147483647',
        'kernel/kexec_load_limit_panic: current rejected',
        'kernel/kexec_load_limit_reboot: current rejected',
        'kernel/kptr_restrict: 0..2',
        'kernel/latencytop: -2147483648..2147483647',
        'kernel/max_lock_depth: -2147483648..2147483647',
        'kernel/max_rcu_stall_to_panic: current rejected',
        'kernel/nmi_watchdog: 0..1',
        'kernel/numa_balancing: 0..4',
        'kernel/oops_all_cpu_backtrace: 0..1',
        'kernel/oops_limit: 0..4294967295',
        'kernel/overflowgid: 0..65535',
        'kernel/overflowuid: 0..65535',
        'kernel/panic: -2147483648..2147483647',
        'kernel/panic_on_io_nmi: -2147483648..2147483647',
        'kernel/panic_on_oops: -2147483648..2147483647',
        'kernel/panic_on_rcu_stall: 0..1',
        'kernel/panic_on_unrecovered_nmi: -2147483648..2147483647',
        'kernel/panic_on_warn: 0..1',
        'kernel/panic_print: 0..18446744073709551615',
        'kernel/print-fatal-signals: -2147483648..2147483647',
        'kernel/printk: -2147483648..2147483647',
        'kernel/printk_delay: 0..10000',
        'kernel/printk_ratelimit: -2147483..2147483',
        'kernel/printk_ratelimit_burst: -2147483648..2147483647',
        'kernel/sched_autogroup_enabled: 0..1',
        'kernel/sched_cfs_bandwidth_slice_us: 1..2147483647',
        'kernel/sched_schedstats: 0..1',
        'kernel/sched_util_clamp_min: 0..1024',
        'kernel/sched_util_clamp_min_rt_default: 0..1024',
        'kernel/soft_watchdog: 0..1',
        'kernel/softlockup_all_cpu_backtrace: 0..1',
        'kernel/softlockup_panic: 0..2147483647',
        'kernel/split_lock_mitigate: 0..1',
        'kernel/stack_tracer_enabled: -2147483648..2147483647',
        'kernel/sysctl_writes_strict: -1..1',
        'kernel/sysrq: -2147483648..2147483647',
        'kernel/task_delayacct: 0..1',
        'kernel/timer_migration: 0..1',
        'kernel/traceoff_on_warning: -2147483648..2147483647',
        'kernel/unknown_nmi_panic: -2147483648..2147483647',
        'kernel/unprivileged_userns_clone: -2147483648..2147483647',
        'kernel/user_events_max: 0..4294967295',
        'kernel/warn_limit: 0..4294967295',
        'kernel/watchdog: 0..1',
        'kernel/watchdog_thresh: 0..60',
        'kernel/keys/gc_delay: 0..2147483647',
        'kernel/keys/maxbytes: 1..2147483647',
        'kernel/keys/maxkeys: 1..2147483647',
        'kernel/keys/persistent_keyring_expiry: 0..2147483647',
        'kernel/keys/root_maxbytes: 1..2147483647',
        'kernel/keys/root_maxkeys: 1..2147483647',
        'kernel/pty/max: 0..2147483647',
        'kernel/pty/reserve: 0..2147483647',
        'user/max_cgroup_namespaces: 0..2147483647',
        'user/max_fanotify_groups: 0..2147483647',
        'user/max_fanotify_marks: 0..2147483647',
        'user/max_inotify_instances: 0..2147483647',
        'user/max_inotify_watches: 0..2147483647',
        'user/max_ipc_namespaces: 0..2147483647',
        'user/max_mnt_namespaces: 0..2147483647',
        'user/max_net_namespaces: 0..2147483647',
        'user/max_pid_namespaces: 0..2147483647',
        'user/max_time_namespaces: 0..2147483647',
        'user/max_user_namespaces: 0..2147483647',
        'user/max_uts_namespaces: 0..2147483647',
        'kernel/modules_disabled: current rejected',
        'kernel/kexec_load_disabled: current rejected',
        'TEST PASS sysint',
    ], initrd="build/rootfs-base.cpio"),
    test("procmaps", "init=/tests/procmaps", ["TEST PASS procmaps"], initrd="build/rootfs-base.cpio")
    test("procsmaps", "init=/tests/procsmaps", ["smaps ok", "rollup ok", "numa_maps ok", "TEST PASS procsmaps"], initrd="build/rootfs-base.cpio")
    test("vdsouser", "init=/tests/vdsouser", ['symbols 1', 'clock 0 ordered 1', 'clock 1 ordered 1', 'clock 4 ordered 1', 'clock 7 ordered 1', 'clock 11 ordered 1', 'coarse not ahead 1', 'getres 0: vdso 0 1 sys 0 1', 'getres 1: vdso 0 1 sys 0 1', 'getres 2: vdso 0 1 sys 0 1', 'getres 3: vdso 0 1 sys 0 1', 'getres 4: vdso 0 1 sys 0 1', 'getres 5: vdso 0 1000000 sys 0 1000000', 'getres 6: vdso 0 1000000 sys 0 1000000', 'getres 7: vdso 0 1 sys 0 1', 'getres 8: vdso 0 1 sys 0 1', 'getres 9: vdso 0 1 sys 0 1', 'getres 10: vdso -EINVAL -1 sys -1 -1', 'getres 11: vdso 0 1 sys 0 1', 'getcpu, lsl 0x7b, rdtscp agree on every cpu 1', 'seccomp clock_gettime 0: 0', 'seccomp clock_gettime 1: 0', 'seccomp clock_gettime 2: -EPERM', 'seccomp clock_gettime 3: -EPERM', 'seccomp clock_gettime 4: 0', 'seccomp clock_gettime 5: 0', 'seccomp clock_gettime 6: 0', 'seccomp clock_gettime 7: 0', 'seccomp clock_gettime 8: -EPERM', 'seccomp clock_gettime 9: -EPERM', 'seccomp clock_gettime 11: 0', 'seccomp gettimeofday: 0', 'seccomp gettimeofday tz: 0 minuteswest 0 dst 0', 'seccomp time: 1', 'seccomp getcpu: 0', 'seccomp getres 1: 0 getres 2: -EPERM', 'seccomp libc clock_gettime: 0', 'settime: 0', 'vdso after step: +100000s 1', 'settimeofday tz: 0', 'vdso tz: -60 0', 'offsets: 1', 'own ns unchanged 1', 'child mono +1000s 1 boot +2000s 1 syscall agrees 1', 'grandchild mono +1000s 1', 'TEST PASS vdsouser'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("vdso", "init=/tests/vdso", ["maps ok", "calls ok", "TEST PASS vdso"], initrd="build/rootfs-base.cpio")
    test("ioperm", "init=/tests/ioperm", ["args ok", "ioperm ok", "iopl ok", "TEST PASS ioperm"], initrd="build/rootfs-base.cpio")
    test("aio", "init=/tests/aio", ["setup ok", "rw ok", "poll ok", "pgetevents ok", "TEST PASS aio"], initrd="build/rootfs-base.cpio")
    test("mmsys", "init=/tests/mmsys", ["process_madvise ok", "memfd_secret ok", "remap_file_pages ok", "shadow_stack ok", "TEST PASS mmsys"], initrd="build/rootfs-base.cpio")
    test("mmedge", "init=/tests/mmedge", ["collapse ok", "hugetlb ok", "sigbus ok", "mremap ok", "mount data ok", "TEST PASS mmedge"], initrd="build/rootfs-base.cpio")
    test("fhandle", "init=/tests/fhandle", ["encode ok", "errors ok", "open ok", "stale ok", "TEST PASS fhandle"], initrd="build/rootfs-base.cpio")
    test("sysadmin", "init=/tests/sysadmin", ["root ok", "user ok", "proc ok", "TEST PASS sysadmin"], initrd="build/rootfs-base.cpio")
    test("rseq", "init=/tests/rseq", ["reg ok", "abort ok", "cpu ok", "TEST PASS rseq"], initrd="build/rootfs-base.cpio")
    test("fsnsquota", "init=/tests/fsnsquota", ["open_tree_attr ok", "file_attr ok", "listns ok", "quota ok", "TEST PASS fsnsquota"], initrd="build/rootfs-base.cpio")
    test("statmount", "init=/tests/statmount", ["listmount ok", "statmount ok", "TEST PASS statmount"], initrd="build/rootfs-base.cpio")
    test("uffd", "init=/tests/uffd", ["api ok", "faults ok", "sigbus ok", "TEST PASS uffd"], initrd="build/rootfs-base.cpio")
    test("keyrings", "init=/tests/keyrings", ["rings ok", "keys ok", "search ok", "lifecycle ok", "perm ok", "TEST PASS keyrings"], initrd="build/rootfs-base.cpio")
    test("fanotify", "init=/tests/fanotify", ["args ok", "inode ok", "mount ok", "validation ok", "TEST PASS fanotify"], initrd="build/rootfs-base.cpio")
    test("ldt", "init=/tests/ldt", ["write ok", "fork ok", "semantics ok", "gs ok", "thread ok", "stale ok", "fork gs ok", "TEST PASS ldt"], initrd="build/rootfs-base.cpio")
    test("copyrange", "init=/tests/copyrange", ["TEST PASS copyrange"], initrd="build/rootfs-base.cpio")
    test("fileadvice", "init=/tests/fileadvice", ["TEST PASS fileadvice"], initrd="build/rootfs-base.cpio")
    test("pseudofsync", "init=/tests/pseudofsync", ["TEST PASS pseudofsync"], initrd="build/rootfs-base.cpio")
    test("robust", "init=/tests/robust", ["TEST PASS robust"], initrd="build/rootfs-base.cpio")
    test("smp", "init=/tests/smp -- 4", ["cpus ok", "spread ok", "affinity ok", "contention ok", "shootdown ok", "forks ok", "remote affinity ok", "corerace ok", "pollwake ok", "unixpoll ok", "futexfifo ok", "TEST PASS smp"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=120, cpus=4)
    # xAPIC (MMIO ICR) IPIs instead of x2APIC.
    test("smp-xapic", "nox2apic init=/tests/smp -- 4", ["TEST PASS smp"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=120, cpus=4)
    test("smp2", "init=/tests/smp -- 2", ["TEST PASS smp"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=120, cpus=2)
    test("debug", "init=/tests/debug", ["TEST PASS debug"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("perfring", "init=/tests/perfring", ['open: ok', 'map 1 page: ok', 'map 2 pages: ok', 'map 3 pages: ok', 'map 4 pages: EINVAL', 'map 5 pages: ok', 'map private: EINVAL', 'map offset: EINVAL', 'map exec: EPERM', 'map keep: ok', 'second same size: ok', 'second other size: EINVAL', 'second read-only: ok', 'version 0 compat 0 data_offset 4096 data_size 8192 head 0 tail 0', 'cap bit0 0 deprecated 1 rdpmc 0 time 0 time_zero 0 time_short 0 index 0 pmc_width 48', 'size 96 lock even 1 offset 0 time_shift 0 time_mult 0 time_offset 0 time_zero 0 time_cycles 0 time_mask 0', 'aux 0 0 0 0', 'poll idle: 0 revents 0', 'poll before: 0 revents 0', 'poll after: 1 revents 1', 'faults: samples>=64 1 in_range 64 ip 1 pid 1 cpu 1 period1 1 id 1 user 1 bad 0 lost 0 other 0', 'count matches samples 1', 'time enabled 1 running 1 lock even 1 offset<=count 1 index 0', 'watermark 8: 0 revents 0', 'watermark 108: 1 revents 1', 'full ring: head<=size 1 head>size-32 1', 'full ring: samples 170 lost_recs 0 bad 0 lost read>0 1', 'after consume: first type 2 lost 1 samples 8', 'overwrite: head>size 1 lost 0', 'cpu-clock: samples 100..300 1 pid 1 ip 1 bad 0', 'backward: head -64 records 4 newest first 1 sizes 1 last 1', 'set_output: ok', 'map redirected, same size: EBUSY', 'map redirected, other size: EINVAL', 'shared ring: samples 6 with an event id 6', 'after close: grew by second 1', 'map after the ring is gone: ok', 'root 1+1024 pages: ok', 'user open: ok', 'user 1+64 pages, mlock_kb 516: ok', 'user 1+1024 pages, mlock_kb 516: EPERM', 'user open: ok', 'user 1+64 pages, mlock_kb 8192: ok', 'user 1+1024 pages, mlock_kb 8192: ok', 'group members 681 then E2BIG', 'poll no ring: 1 revents 10', 'one page: mapped yes head 0', 'set_output backward->forward: EINVAL', 'mremap grow: EFAULT', 'mremap grow maymove: EFAULT', 'TEST PASS perfring'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("perf", "init=/tests/perf", ["checks ok", "counting ok", "groups ok", "inherit ok", "cpu ok", "TEST PASS perf"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("fdinfo", "init=/tests/fdinfo", ["epoll eventfd target == fstat", "inotify watch == stat, name_to_handle_at", "pidfd Pid == child", "statx / mnt_id == mountinfo: 1", "TEST PASS fdinfo"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("procthread", "init=/tests/procthread", ["Tgid == Pid == getpid: 1", "statm: size 1 resident 1 shared 1 text 1 lib 0 data 1 dt 0", "thread stat: pid == tid 1 comm (worker) state S flags 4194368 wchan 1 exit_signal -1", "thread children has child: 1", "TEST PASS procthread"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("procent", "init=/tests/procent", ["sched header ok: 1", "notify: signal/tid.SELF", "/proc/self/personality (9): 00040000", "owner uid 1000 1000", "put /proc/1/timerslack_ns <- '9': -1 errno 1", "/proc/self/coredump_filter (9): 0000000a", "TEST PASS procent"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("prctl", "init=/tests/prctl", ["subreaper 1", "rdtsc segv code 0x80", "child rdtsc segv code 0x80", "mprotect rw->rx: 13", "no-inherit grandchild mdwe 0", "dispatched: ret 110 code 2 nr 110 selector 0", "child not dispatched: 1", "timer_create id 7: 0 id 7", "auxv AT_PAGESZ ok 1", "thread-parent pdeathsig exit 42", "orphan adopted by subreaper 1", "reaped 2 (orphan status 7: 1)", "TEST PASS prctl"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("vmaflags", "init=/tests/vmaflags", ["VmLck 12", "madvise wipeonfork shared 22", " +4-+5 rw-p rss 0 lck 0: rd wr mr mw me lo lf ac sd", " +d-+e rw-p rss 0 lck 0: rd wr mr mw me ac sd mg", "child wipe page 0 first 1", "child touching dontfork page: signal 11", "VmLck>0 1", "user mlock 2 pages 12", "user mlock rlimit 0 1", "mlockall user 1", "restored: +8-+10/rw-p", "mlock: +4-+8/rw-p +8-+9/rw-p +9-+a/rw-p +a-+10/rw-p +10-+14/r--p +14-+18/rw-s +18-+1c/rw-s", "TEST PASS vmaflags"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("vmaname", "init=/tests/vmaname", ["name 3-4 same 0", "file 9", "bad backslash 22", "len80 0", "len81 22", "partly unmapped 12", "bad ptr 14", "  +1-+4 rw-p [anon:foo]", "  +6-+7 rw-p [anon:]", "  +a-+c rw-s [anon_shmem:shm]", "  +1e-+20 rw-p [anon:foo]", "smaps: [anon:]", "TEST PASS vmaname"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("corefilter", "init=/tests/corefilter", ["filter 33 core 1: +0:2 +3:0 +5:1 +7:0 +9:0 +b:0 +d:1 +f:0 +11:0 +13:0", "filter 0 core 1: +0:0 +3:0 +5:0 +7:0 +9:0 +b:0 +d:0 +f:0 +11:0 +13:0", "filter 4 core 1: +0:0 +3:0 +5:0 +7:0 +9:1 +b:1 +d:1 +f:1 +11:0 +13:1", "filter 10 core 1: +0:0 +3:0 +5:0 +7:1 +9:0 +b:0 +d:0 +f:0 +11:1 +13:0", "filter 3f core 1: +0:2 +3:0 +5:1 +7:1 +9:1 +b:0 +d:1 +f:0 +11:0 +13:0", "filter 3f dontdump core 1: +0:0 +3:0 +5:1 +7:0 +9:1 +b:0 +d:1 +f:0 +11:0 +13:0", "TEST PASS corefilter"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("brkrange", "init=/tests/brkrange", ["grow 1", "bad 0 unchanged 1", "bad 1 unchanged 1", "bad 2 unchanged 1", "bad 3 unchanged 1", "bad 4 unchanged 1", "heap kept 1", "malloc ok 1", "TEST PASS brkrange"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("setmm", "init=/tests/setmm", ["cmdline hello|world|", "env_start 0 env_end 22", "brk below start 22", "auxv len 32", "map 0", "cmdline hello|", "exe_file same 16", "exe_file dir 13", "user arg_start 1", "user map 0", "get_auxv size 448", "cmdline title helloXworld!", "cmdline title env helloXworld!MORE|", "TEST PASS setmm"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("fcaps", "init=/tests/fcaps", ["set all 0 get 10", "clear locked 1", "sb-exec: Inh=0 Prm=1ffffffffff Eff=1ffffffffff Bnd=1ffffffffff Amb=0 uid=0 euid=0 sb=20", "user-amb: Inh=2000 Prm=2000 Eff=2000 Bnd=1ffffffffff Amb=2000 uid=1000 euid=1000 sb=0", "nofixup setuid: Inh=2000 Prm=1ffffffffff Eff=1ffffffffff Bnd=1ffffffffff Amb=2000 uid=1000 euid=1000 sb=44", "noroot: Inh=0 Prm=0 Eff=0 Bnd=1ffffffffff Amb=0 uid=0 euid=0 sb=1", "getxattr v3 20 magic 2000001", "user-fcap: Inh=0 Prm=2000 Eff=2000 Bnd=1ffffffffff Amb=0 uid=1000 euid=1000 sb=0", "user exec fcap missing: -1", "nnp-fcap: Inh=0 Prm=0 Eff=0 Bnd=1ffffffffff Amb=0 uid=1000 euid=1000 sb=0", "chown other 0 xattr -1", "user write mode 777", "user truncate nogx mode 2767", "TEST PASS fcaps"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("unixperm", "init=/tests/unixperm", ["socket mode 755", "umask socket mode 700", "connect 755 13", "connect closed dir 13", "sendto 755 13", "bind ro dir 13", "bind existing 98", "connect missing 2", "connect regular 13", "TEST PASS unixperm"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("acl", "init=/tests/acl", ["  /tmp/a/f access mode 640: 1:6:-1 2:4:1000 4:0:-1 10:4:-1 20:0:-1", "user 1000 read 0 write 13; 1001 read 13", "user 1000 read after mask --- 13", "no mask 22", "  /tmp/a/f access mode 644: err 61", "unsorted 22", "default on file 13", "bad version 95", "list 24 system.posix_acl_access", "non-owner set 1", "  /tmp/a/d/f access mode 660: 1:6:-1 2:5:1000 4:5:-1 10:6:-1 20:0:-1", "  /tmp/a/d/sub default mode 770: 1:7:-1 2:5:1000 4:5:-1 10:7:-1 20:0:-1", "  /tmp/a/d/h access mode 644: err 61", "TEST PASS acl"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("tmpfile", "init=/tests/tmpfile", ["tmp: mode 100644 nlink 0 uid 0 gid 0 size 0", "  link /tmp/t/#N (deleted)", "with creat 22", "after link2: mode 100644 nlink 2 uid 0 gid 0 size 5", "excl linkat 2", "user: mode 100640 nlink 0 uid 1000 gid 1000 size 0", "user linkat proc 0", "un mode 100640 uid 1000", "sgid dir: mode 102755 nlink 0 uid 0 gid 1234 size 0", "  link /tmp/t/del (deleted)", "TEST PASS tmpfile"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("procio", "init=/tests/procio", ["io has rchar 1", "io has wchar 1", "io has syscr 1", "io has syscw 1", "io has read_bytes 1", "io has write_bytes 1", "io has cancelled_write_bytes 1", "delta wchar 1156 syscw 9 syscr 3", "delta rchar minus io read 1", "io mode 400", "child syscall nr 230 words 9", "child wchan hrtimer_nanosleep", "child stack ok 1 first [<0>", "self syscall 0 0x3 0x", "self wchan 0", "syscall mode 400", "stack mode 400", "wchan mode 444", "stopped wchan do_signal_stop", "pipe wchan anon_pipe_read", "pipe syscall 0 ", "pause wchan __do_sys_pause", "wait wchan do_wait", "user io of 1: -13", "user syscall of 1: -13", "user wchan of 1: 1 0", "user stack self: -13", "TEST PASS procio"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("wchan", "init=/tests/wchan", ["futex wchan futex_do_wait nr 202 stack [<0>] futex_do_wait", "sigsuspend wchan sigsuspend.isra.0 nr 130 stack [<0>] sigsuspend.isra.0", "select wchan poll_schedule_timeout.constprop.0 nr 270 stack [<0>] poll_schedule_timeout.constprop.0", "poll wchan poll_schedule_timeout.constprop.0 nr 7 stack [<0>] poll_schedule_timeout.constprop.0", "epoll wchan ep_poll nr 232 stack [<0>] ep_poll", "sigwait wchan do_sigtimedwait.isra.0 nr 128 stack [<0>] do_sigtimedwait.isra.0", "unix stream read wchan unix_stream_read_generic nr 0 stack [<0>] unix_stream_read_generic", "unix dgram read wchan __skb_wait_for_more_packets nr 0 stack [<0>] __skb_wait_for_more_packets", "unix seqpacket recv wchan __skb_wait_for_more_packets nr 45 stack [<0>] __skb_wait_for_more_packets", "unix accept wchan __skb_wait_for_more_packets nr 43 stack [<0>] __skb_wait_for_more_packets", "tcp accept wchan inet_csk_accept nr 43 stack [<0>] inet_csk_accept", "udp recv wchan __skb_wait_for_more_packets nr 45 stack [<0>] __skb_wait_for_more_packets", "eventfd wchan do_wait_intr_irq nr 0 stack [<0>] do_wait_intr_irq", "inotify wchan wait_woken nr 0 stack [<0>] wait_woken", "signalfd wchan signalfd_dequeue nr 0 stack [<0>] signalfd_dequeue", "timerfd wchan do_wait_intr_irq nr 0 stack [<0>] do_wait_intr_irq", "msgrcv wchan do_msgrcv nr 70 stack [<0>] do_msgrcv", "semop wchan __do_semtimedop nr 220 stack [<0>] __do_semtimedop", "flock wchan locks_lock_inode_wait nr 73 stack [<0>] locks_lock_inode_wait", "posix lock wchan fcntl_setlk nr 72 stack [<0>] fcntl_setlk", "pipe write wchan anon_pipe_write nr 1 stack [<0>] anon_pipe_write", "fifo open wchan wait_for_partner nr 257 stack [<0>] wait_for_partner", "vfork parent wchan kernel_clone nr 58 stack [<0>] kernel_clone", "ptrace stop wchan ptrace_stop nr 234 stack [<0>] ptrace_stop", "tty read wchan wait_woken nr 0 stack [<0>] wait_woken", "busy wchan 0 nr running", " stack [<0>] irqentry_exit", "abs nanosleep wchan hrtimer_nanosleep nr 230 stack [<0>] hrtimer_nanosleep", "waitid wchan do_wait nr 247 stack [<0>] do_wait", "TEST PASS wchan"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("locks", "init=/tests/locks", ["flock bad op 22", "flock bad op2 22", "flock mand 0", "flock opath 9", "flock sh 0", "flock sh other ofd 0", "flock ex other ofd 11", "-- two shared", "  FLOCK ADVISORY READ self A 0 EOF", "flock convert ex blocked 0", "-- after failed convert", "  FLOCK ADVISORY WRITE self A 0 EOF", "unlock a2 0", "flock convert ex 0", "dup ofd ex again 0", "child same ofd 0", "child new ofd 11", "after close dup 11", "-- flock ex held", "  FLOCK ADVISORY WRITE self A 0 EOF", "-- with waiter", "  FLOCK ADVISORY WRITE self A 0 EOF", "  -> FLOCK ADVISORY READ other A 0 EOF", "still held after close one dup", "child blocked flock got 0", "posix with flock held 0", "bad type -22", "bad whence -22", "neg start -22", "neg len past 0 -22", "wr on rdonly -9", "rd on wronly -9", "unlck on wronly 0", "overflow -75", "rd 0-99 0", "wr 50-59 0", "rd 200 neg len 0", "wr cur 0", "wr end 0", "wr adj merge 0", "-- ranges", "  POSIX ADVISORY WRITE self A 990 EOF", "  POSIX ADVISORY WRITE self A 310 319", "  POSIX ADVISORY READ self A 200 209", "  POSIX ADVISORY READ self A 0 49", "  POSIX ADVISORY WRITE self A 50 59", "  POSIX ADVISORY READ self A 60 99", "child getlk wr 0: r 0 errno 0 type 0 whence 0 start 0 len 50 pidkind parent", "child getlk rd 0: r 0 errno 0 type 2 whence 0 start 0 len 1 pidkind 0", "child getlk rd 55: r 0 errno 0 type 1 whence 0 start 50 len 10 pidkind parent", "child getlk wr 100-199: r 0 errno 0 type 2 whence 0 start 100 len 100 pidkind 0", "child getlk wr all: r 0 errno 0 type 0 whence 0 start 0 len 50 pidkind parent", "child getlk unlck: r -1 errno 22 type 2 whence 0 start 0 len 0 pidkind 0", "child ofd getlk: r 0 errno 0 type 1 whence 0 start 310 len 10 pidkind parent", "child setlk conflict -11", "child setlk free 0", "-- child holds 120", "  POSIX ADVISORY WRITE self A 120 129", "  POSIX ADVISORY WRITE other A 990 EOF", "  POSIX ADVISORY WRITE other A 310 319", "  POSIX ADVISORY READ other A 200 209", "  POSIX ADVISORY READ other A 0 49", "  POSIX ADVISORY WRITE other A 50 59", "  POSIX ADVISORY READ other A 60 99", "-- child gone", "  POSIX ADVISORY WRITE self A 990 EOF", "  POSIX ADVISORY WRITE self A 310 319", "  POSIX ADVISORY READ self A 200 209", "  POSIX ADVISORY READ self A 0 49", "  POSIX ADVISORY WRITE self A 50 59", "  POSIX ADVISORY READ self A 60 99", "unlock middle 0", "-- punched", "  POSIX ADVISORY READ self A 0 19", "  POSIX ADVISORY WRITE self A 990 EOF", "  POSIX ADVISORY WRITE self A 310 319", "  POSIX ADVISORY READ self A 200 209", "  POSIX ADVISORY READ self A 30 49", "  POSIX ADVISORY WRITE self A 50 59", "  POSIX ADVISORY READ self A 60 99", "-- after close other fd", "ofd pid nonzero 22", "ofd wr 0", "ofd same ofd again 0", "ofd other ofd -11", "posix vs ofd same proc -11", "posix free range 0", "ofd getlk: r 0 errno 0 type 1 whence 0 start 0 len 5 pidkind -1", "posix getlk vs ofd: r 0 errno 0 type 1 whence 0 start 0 len 5 pidkind -1", "-- ofd", "  POSIX ADVISORY READ self B 100 100", "  OFDLCK ADVISORY READ -1 B 5 14", "  OFDLCK ADVISORY WRITE -1 B 0 4", "fdinfo o1 lock: OFDLCK ADVISORY  WRITE -1", "fdinfo o1 lock: OFDLCK ADVISORY  READ -1 ", "fdinfo a lock lines 0", "ofd after close 0", "-- before deadlock", "  POSIX ADVISORY WRITE other A 1 1", "  POSIX ADVISORY WRITE self A 0 0", "  -> POSIX ADVISORY WRITE other A 0 0", "  OFDLCK ADVISORY WRITE -1 B 0 9", "deadlock -35", "child waited r 0", "child intr -4", "TEST PASS locks"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("pipesz", "init=/tests/pipesz", ["default 65536", "set 0 4096", "set 1 4096", "set 4097 8192", "set 1M+1 2097152", "set 2^31+1 -22", "set 2^32+4096 4096", "get rd end 4096", "get file 9", "set file -9", "pipe-max-size: 1048576", "pipe-user-pages-soft: 16384", "pipe-user-pages-hard: 0", "1slot w1 -11 w4095 4095 w1 1", "size 0 fionread 4096", "full pollout 0", "r1 1 w1 -11", "shrink busy? set 4096 4096", "drain 4095", "w4097 4096", "drain 4096", "2slot w4096 4096 w4096 4096", "shrink to 4096 -16", "r4096 4096 shrink -16 get 8192", "fill 1000s: 64 writes 64000 bytes last -11", "fill 3000s: 16 writes 48000 bytes last -11", "fill 5000s: 11 writes 54096 bytes last -11", "read across bufs 20", "pipe2 O_DIRECT 0", "packet reads -11 2 3", "packet big 904 4096", "getfl odirect 1", "pipe2 bad flag 22", "pipe2 notification 0", "write pipe-max-size 5000: 4", "pipe-max-size: 8192", "write pipe-max-size 3000000000: -22", "pipe-max-size: 8192", "write pipe-max-size abc: -22", "user pipe under small max 8192", "write pipe-max-size 65536: -9", "write pipe-max-size 1048576: 7", "write pipe-user-pages-soft 16384: 5", "tee 4106", "tee again -11", "after tee w1 into dst -11", "splice 5 5", "merge after splice 1", "splice rest -1", "dst bytes 6", "notify pipe2 0", "notify getsz 65536", "notify setsz 16", "notify write 18", "notify read 11", "notify set_size ioctl 0", "notify set_size again 16", "notify getsz after 4096", "notify set_size on normal pipe 19", "notify filter null 0", "notify splice to it 18", "user set 2M -1", "user set 1M 1048576", "user set 64k 65536", "pipe 0 size 65536", "pipe 1023 size 8192", "user grow past soft -1", "TEST PASS pipesz"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("seals", "init=/tests/seals", ["name 249: 0", "plain: mode 100777 nlink 0 size 0 seals 0x1 link /memfd:plain (deleted)", "noexec: mode 100600 nlink 0 size 0 seals 0x24 link /memfd:noexec (deleted)", "grow write across eof: 2", "write seal with ro mapping: -1 EBUSY", "write seal with ro-fd mapping: 0", "mprotect rw: -1 EACCES", "future old mapping wrote: f", "future: mode 100777 nlink 0 size 8192 seals 0x18 link /memfd:future (deleted)", "sexec: mode 100777 nlink 0 size 0 seals 0x3e link /memfd:sexec (deleted)", "tmpfs get: 1", "pipe get: -1 EINVAL", "fa punch|zero: -1 EOPNOTSUPP", "fa efbig: -1 EFBIG", "after punch: 104 0 0 108 111", "after page punch: 104 0 0 0 0", "fa pipe: -1 ESPIPE", "fa chardev: -1 ENODEV", "ns2 exec: -1 EACCES", "memfd_noexec := 3: -1 EINVAL", "TEST PASS seals"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("sigio", "init=/tests/sigio", ["getown default: 0", "getsig default: 0", "getown_ex default: type 0 pid 0", "setown self: 0", "getown: self", "getown_ex: type 1 pid self", "setown -pgrp: 0", "getown pgrp: -pgrp", "getown_ex pgrp: type 2 pid self", "setown missing: -1 ESRCH", "setown int_min: -1 EINVAL", "getown after errors: -pgrp", "setown_ex bad type: -1 EINVAL", "setown_ex missing: -1 ESRCH", "setown_ex tid: 0", "getown tid: self", "getown_ex tid: type 0 pid self", "setown_ex fault: -1 EFAULT", "getown_ex fault: -1 EFAULT", "setown 0: 0", "getown cleared: 0", "getown_ex cleared: type 1 pid 0", "setsig 65: -1 EINVAL", "setsig -1: -1 EINVAL", "setsig 64: 0", "getsig: 64", "dup shares owner: self", "getfl async: 1", "no event yet: (0)", "pipe write: [SIGIO kernel] (1)", "pipe write rt: [RT code 1 band 0x41 fd set] (1)", "two more writes: [RT code 1 band 0x41 fd set] [RT code 1 band 0x41 fd set] (2)", "read (reader): (0)", "pipe full: [RT code 1 band 0x41 fd set] [RT code 1 band 0x41 fd set] (2)", "read frees space: [RT code 2 band 0x304 fd set] (1)", "read rest: [RT code 2 band 0x304 fd set] (1)", "read empty: -1 EAGAIN", "read eagain: [RT code 2 band 0x304 fd set] (1)", "write 0: 0", "zero write: (0)", "read 0: 0", "zero read: (0)", "writer closed: [RT code 1 band 0x41 fd set] (1)", "async cleared: (0)", "pgrp owner: [RT code 1 band 0x41 fd set] (1)", "socket send: [RT code 1 band 0x41 fd set] (1)", "socket recv: (0)", "socket shutdown: [RT code 1 band 0x41 fd set] (1)", "socket peer closed: [RT code 6 band 0x18 fd set] (1)", "dgram sends: [RT code 1 band 0x41 fd set] [RT code 1 band 0x41 fd set] (2)", "inotify create: [RT code 1 band 0x41 fd set] (1)", "ptmx open: 0", "pty slave write: [RT code 1 band 0x41 fd set] (1)", "pty partial line: [RT code 1 band 0x41 fd set] (1)", "pty line: [RT code 1 band 0x41 fd set] [RT code 1 band 0x41 fd set] (2)", "pty raw switch: (0)", "pty raw input: [RT code 1 band 0x41 fd set] (1)", "pty slave closed: (0)", "signalfd read: 128", "ssi code 1 band 0x41 fd match pid 0 uid 0 int 0", "udp datagram: [RT code 1 band 0x41 fd set] (1)", "tcp connection: [RT code 1 band 0x41 fd set] (1)", "tcp data: [RT code 1 band 0x41 fd set] (1)", "tcp peer closed: [RT code 1 band 0x41 fd set] [RT code 1 band 0x41 fd set] (2)", "regular setfl async: 0", "regular getfl async: 0", "regular write: (0)", "setown child: 0", "getown reaped child: 0", "created new: 1", "dupfd_query dup: 1", "created existing: 0", "dupfd_query other: 0", "dupfd_query bad: -1 EBADF", "dupfd_query self: 1", "setfl direct file: 0", "file flags: 0x4000", "setfl noatime file: 0", "file flags: 0x40c00", "setfl direct pipe: 0", "pipe flags: 0x4000", "setfl noatime pipe: 0", "pipe flags: 0x40000", "setfl direct socket: -1 EINVAL", "socket flags: 0", "get hint: 0", "hint: 0", "set hint 3: 0", "hint via other open: 3", "set hint 6: -1 EINVAL", "set hint fault: -1 EFAULT", "get hint fault: -1 EFAULT", "get file hint: -1 EINVAL", "set hint pipe: 0", "set hint not owner: -1 EPERM", "get hint not owner: 0", "setfl noatime not owner: -1 EPERM", "setfl append not owner: 0", "TEST PASS sigio"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("sockfilter", "init=/tests/sockfilter", ["detach none: -1 ENOENT", "detach short: -1 EINVAL", "attach short: -1 EINVAL", "attach long: -1 EINVAL", "attach empty: -1 EINVAL", "attach null: -1 EINVAL", "attach fault: -1 EFAULT", "get none: 0 ", "len 0", "attach: 0 ", "get count: 0 ", "len 3", "get small: -1 EINVAL", "get: 0 ", "len 3 code 0 k 7 code 16", "lock 0 len 4", "lock: 0 ", "attach locked: -1 EPERM", "detach locked: -1 EPERM", "unlock: -1 EPERM", "relock: 0 ", "lock 1", "detach: 0 ", "detach again: -1 ENOENT", "attach bpf bad fd: -1 EBADF", "attach bpf non-bpf fd: -1 EINVAL", "bad code: -1 EINVAL", "div 0: -1 EINVAL", "mod 0: -1 EINVAL", "shift 32: -1 EINVAL", "jump out: -1 EINVAL", "ja out: -1 EINVAL", "no ret: -1 EINVAL", "mem unset: -1 EINVAL", "mem 16: -1 EINVAL", "mem ok: 0 ", "bad ancillary: -1 EINVAL", "ind ancillary: 0 ", "4096: 0 ", "4097: -1 EINVAL", "type 2 trunc: sent 5 got 3", "type 2 drop: sent 5 got -1 EAGAIN", "type 2 match: 2 k2", "type 2 ifindex: -1", "type 2 protocol+1: 1", "type 2 oob: -1", "type 2 len-2: 4", "type 5 trunc: sent 5 got 3", "type 5 drop: sent 5 got -1 EAGAIN", "type 5 match: 2 k2", "type 5 ifindex: -1", "type 5 protocol+1: 1", "type 5 oob: -1", "type 5 len-2: 4", "type 1 trunc: sent 5 got 5", "type 1 drop: sent 5 got 5 ", "type 1 match: 4 x1k2", "type 1 ifindex: 1", "type 1 protocol+1: 5", "type 1 oob: 1", "type 1 len-2: 6", "udp attach: 0 ", "udp: 4 four", "udp next: -1 EAGAIN", "udp anc attach: 0 ", "udp anc: 36", "udp trunc to 3 (cap 8): 0", "udp drop: -1 EAGAIN", "netlink dump through drop filter: 0", "netlink error reply through drop filter: -1 EAGAIN", "netlink error reply unfiltered: 52", "TEST PASS sockfilter"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("iouring", "init=/tests/iouring", ["setup 0: -1 EINVAL", "setup 40000: -1 EINVAL", "clamp: 1 sq 32768 cq 65536", "bad flag: -1 EINVAL", "resv set: -1 EINVAL", "cqsize: sq 8 cq 128", "setup 5: 1 sq 8 cq 16 flags 0 features 3ffff", "sq_off: head 0 tail 4 mask 16 entries 24 flags 36 dropped 32 array 320", "cq_off: head 8 tail 12 mask 20 entries 28 overflow 44 cqes 64 flags 40", "link: anon_inode:[io_uring]", "mmap: 1 1 1", "mmap bad offset: 0", "mmap too big: 0", "same ring: 1", "masks: sq 7 cq 15", "enter nop: 1", "nop: data 1 res 0 flags 0", "enter write+read: 2", "rw: data 2 res 10 flags 0", "rw: data 3 res 4 flags 0", "read back: ring", "enter readv+fsync: 2", "readv: data 4 res 10 flags 0", "readv: data 5 res 0 flags 0", "iov: hel|lo ring", "cur pos: data 6 res 5 flags 0", "offset now: 5", "openat: data 7 res 5 flags 0", "statx+close: data 9 res 0 flags 0", "statx+close: data 8 res 0 flags 0", "statx size 10, closed fd valid 0", "enter bad: 2", "bad: data 10 res -EBADF flags 0", "bad: data 11 res -EINVAL flags 0", "enter timeout: 1", "timeout: data 12 res -ETIME flags 0", "enter poll: 1", "enter wait: 0", "poll: data 13 res 1 flags 0", "register probe: 0", "probe: last_op 64 ops_len 65 nop 1 read 1", "enter non-ring fd: -1 EOPNOTSUPP", "enter bad flags: -1 EINVAL", "TEST PASS iouring"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("iouring2", "init=/tests/iouring2", ["enter link: 3", "link: 1 0 f0", "link: 2 -EBADF f0", "link: 3 -ECANCELED f0", "hardlink: 4 -EBADF f0", "hardlink: 5 0 f0", "skip: 7 0 f0", "enter pipe read: 1", "early: 0", "wait: 0", "pipe read: 10 4 f0", "got: data", "link timeout: 12 -ETIME f0", "link timeout: 11 -ECANCELED f0", "link timeout beaten: 13 1 f0", "link timeout beaten: 14 -ECANCELED f0", "cancel: 16 0 f0", "cancel: 17 -ENOENT f0", "cancel: 15 -ECANCELED f0", "count timeout: 21 0 f0", "count timeout: 22 0 f0", "count timeout: 20 0 f0", "timeout remove: 24 0 f0", "timeout remove: 23 -ECANCELED f0", "multishot: 30 1 f2", "multishot again: 30 1 f2", "poll remove: 31 0 f0", "poll remove: 30 -ECANCELED f0", "register files: 0", "register files again: -1 EBUSY", "register buffers: 0", "fixed: 41 -EFAULT f0", "fixed: 42 -EBADF f0", "fixed: 40 4 f0", "fixed got: 3456", "unregister files: 0", "unregister files again: -1 ENXIO", "register eventfd: 0", "eventfd nop: 50 0 f0", "eventfd nop: 51 0 f0", "eventfd count: 1", "sock: 61 4 f0", "sock: 60 4 f0", "dontwait: 62 -EAGAIN f0", "msg_ring: 70 0 f0", "msg_ring target: 7777 77 f0", "ext_arg timeout: -1 ETIME", "ext_arg bad size: -1 EINVAL", "epoll empty: 0", "epoll ready: 1", "epoll: 80 0 f0", "overflow flag: 1", "ovf: 100 0 f0", "ovf: 101 0 f0", "ovf: 102 0 f0", "ovf: 103 0 f0", "ovf: 104 0 f0", "ovf: 105 0 f0", "ovf: 106 0 f0", "ovf: 107 0 f0", "flush: 0", "ovf2: 108 0 f0", "ovf2: 109 0 f0", "ovf2: 110 0 f0", "ovf2: 111 0 f0", "overflow total 12 flag 0", "TEST PASS iouring2"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("leases", "init=/tests/leases", ["getlease none: 2", "setlease bad: -1 EINVAL", "setlease pipe: -1 EINVAL", "getlease pipe: 2", "setlease dir: -1 EINVAL", "setlease opath: -1 EBADF", "rdlease on wronly: -1 EAGAIN", "wrlease on wronly with reader: -1 EAGAIN", "rdlease with writer: -1 EAGAIN", "rdlease on rdwr: -1 EAGAIN", "unlck no lease: -1 EAGAIN", "setlease rd: 0", "getlease rd: 0", "getown after lease: 1", "setlease rd again: 0", "wrlease upgrade: 0", "getlease after upgrade: 1", "downgrade: 0", "-- read lease", "  LEASE ACTIVE READ self 0 EOF", "  raw [1: LEASE  ACTIVE    READ PID DEV 0 EOF", "second reader no break: 1", "second lease: 0", "-- two leases", "  LEASE ACTIVE READ self 0 EOF", "  raw [1: LEASE  ACTIVE    READ PID DEV 0 EOF", "  LEASE ACTIVE READ self 0 EOF", "  raw [2: LEASE  ACTIVE    READ PID DEV 0 EOF", "dup getlease: 0", "-- after close one dup", "  LEASE ACTIVE READ self 0 EOF", "  raw [1: LEASE  ACTIVE    READ PID DEV 0 EOF", "  LEASE ACTIVE READ self 0 EOF", "  raw [2: LEASE  ACTIVE    READ PID DEV 0 EOF", "-- after close second", "  LEASE ACTIVE READ self 0 EOF", "  raw [1: LEASE  ACTIVE    READ PID DEV 0 EOF", "no signal yet: (0)", "child wr nonblock: -1 EAGAIN", "break signal: [SIGIO code 128 band 0 fd -] (1)", "getlease breaking: 2", "-- breaking", "  LEASE BREAKING UNLCK self 0 EOF", "  raw [1: LEASE  BREAKING  UNLCK PID DEV 0 EOF", "setlease rd while breaking: 0", "release: 0", "getlease released: 2", "-- released", "setlease rd 2: 0", "rt break signal: [RT code 3 band 0x441 fd match] (1)", "release 2: 0", "child blocking open: 1 waited 1", "setlease rd 3: 0", "child rd nonblock: 0", "reader no signal: (0)", "truncate signal: [SIGIO code 128 band 0 fd -] (1)", "release 3: 0", "child truncate: 0", "setlease wr: 0", "getlease wr: 1", "-- write lease", "  LEASE ACTIVE WRITE self 0 EOF", "  raw [1: LEASE  ACTIVE    WRITE PID DEV 0 EOF", "child rd vs wrlease: -1 EAGAIN", "wr break by reader: [SIGIO code 128 band 0 fd -] (1)", "getlease downgrade target: 0", "-- write lease breaking", "  LEASE BREAKING READ self 0 EOF", "  raw [1: LEASE  BREAKING  READ PID DEV 0 EOF", "downgrade 2: -1 EAGAIN", "getlease after downgrade: 0", "-- downgraded", "  LEASE BREAKING READ self 0 EOF", "  raw [1: LEASE  BREAKING  READ PID DEV 0 EOF", "release 4: 0", "/proc/sys/fs/lease-break-time: 1", "setlease wr 2: 0", "timeout break signal: [SIGIO code 128 band 0 fd -] (1)", "child open after timeout: 1 waited 1", "getlease after timeout: 0", "-- after timeout", "  LEASE ACTIVE READ self 0 EOF", "  raw [1: LEASE  ACTIVE    READ PID DEV 0 EOF", "/proc/sys/fs/lease-break-time: 2", "setlease wr 3: 0", "-- after close", "non-owner lease: -1 EACCES", "non-owner unlock: -1 EACCES", "non-owner dir lease: -1 EINVAL", "owner lease: 0", "/proc/sys/fs/leases-enable: 1", "leases disabled: -1 EINVAL", "getlease disabled: 2", "/proc/sys/fs/leases-enable: 1", "pipe unlock: -1 EINVAL", "pipe lease: -1 EINVAL", "/proc/sys/fs/dir-notify-enable: 1", "/proc/sys/fs/lease-break-time: 2", "/proc/sys/fs/leases-enable: -1 EINVAL", "lease-break-time read: -1", "/proc/sys/fs/lease-break-time: 2", "/proc/sys/fs/dir-notify-enable: 1", "notify on file: -1 ENOTDIR", "notify create: 0", "create a: [SIGIO code 128 band 0 fd -] (1)", "create b oneshot: (0)", "notify create multi: 0", "create c and e: [SIGIO code 128 band 0 fd -] (1)", "create in subdir: (0)", "unlink no delete mask: (0)", "notify all: 0", "modify: [SIGIO code 128 band 0 fd -] (1)", "access: [SIGIO code 128 band 0 fd -] (1)", "attrib: [SIGIO code 128 band 0 fd -] (1)", "close: (0)", "delete: [SIGIO code 128 band 0 fd -] (1)", "rename within: [SIGIO code 128 band 0 fd -] (1)", "rename out: [SIGIO code 128 band 0 fd -] (1)", "rename in: [SIGIO code 128 band 0 fd -] (1)", "chmod dir itself: [SIGIO code 128 band 0 fd -] (1)", "subdir create: (0)", "rt create: [RT code 3 band 0x441 fd match] (1)", "notify second fd delete: 0", "delete both fds: [SIGIO code 128 band 0 fd -] [RT code 3 band 0x441 fd match] (2)", "notify off: 0", "after off: (0)", "second fd still: [SIGIO code 128 band 0 fd -] (1)", "after close: (0)", "notify opath: -1 EBADF", "notify bad bits: 0", "/proc/sys/fs/dir-notify-enable: 1", "notify disabled: -1 EINVAL", "/proc/sys/fs/dir-notify-enable: 1", "TEST PASS leases"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("peercred", "init=/tests/peercred", ["peercred failures 0 wrong 0", "TEST PASS peercred"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("procmem", "init=/tests/procmem", ["open pagemap: 1", "read 4 bytes: -1 EINVAL", "pread odd offset: -1 EINVAL", "pread 0 bytes: 0", "pread past top: 0", "pread far: 0", "write pagemap: -1 EBADF", "pagemap mode 400", "clear_refs mode 200", "map_files mode 500", "anon untouched: present 0 swap 0 file 0 excl 0 sd 1 pfn 0", "anon read: present 1 swap 0 file 0 excl 0 sd 1 pfn 1", "anon written: present 1 swap 0 file 0 excl 1 sd 1 pfn 1", "prot none: present 0 swap 0 file 0 excl 0 sd 1 pfn 0", "unmapped: present 0 swap 0 file 0 excl 0 sd 0 pfn 0", "shared anon: present 1 swap 0 file 1 excl 1 sd 1 pfn 1", "file private read: present 1 swap 0 file 1 excl 1 sd 1 pfn 1", "file private written: present 1 swap 0 file 0 excl 1 sd 1 pfn 1", "file shared read: present 1 swap 0 file 1 excl 0 sd 1 pfn 1", "file private read again: present 1 swap 0 file 1 excl 0 sd 1 pfn 1", "anon written after fork: present 1 swap 0 file 0 excl 0 sd 1 pfn 1", "anon rewritten after fork: present 1 swap 0 file 0 excl 1 sd 1 pfn 1", "clear_refs 4: 1", "after clear anon written: present 1 swap 0 file 0 excl 1 sd 0 pfn 1", "after clear untouched: present 0 swap 0 file 0 excl 0 sd 0 pfn 0", "rewritten after clear: present 1 swap 0 file 0 excl 1 sd 1 pfn 1", "read after clear: present 1 swap 0 file 0 excl 0 sd 0 pfn 1", "new mapping: present 0 swap 0 file 0 excl 0 sd 1 pfn 0", "smaps sd: cleared 0 new 1", "brk grown: present 0 swap 0 file 0 excl 0 sd 1 pfn 0", "clear_refs 4: 1", "mremap moved: 1", "mremap kept page: present 1 swap 0 file 0 excl 1 sd 1 pfn 1", "mremap new part: present 0 swap 0 file 0 excl 0 sd 0 pfn 0", "smaps sd: mremapped 0", "clear_refs 1: 1", "clear_refs 2: 1", "clear_refs 3: 1", "clear_refs 0: -1 EINVAL", "clear_refs 6: -1 EINVAL", "clear_refs x: -1 EINVAL", "clear_refs 4", ": 2", "clear_refs 5: 1", "hwm reset: 1", "user open own pagemap undumpable: -1 EACCES", "user open own pagemap: 1", "user anon written: present 1 swap 0 file 0 excl 1 sd 1 pfn 0", "user open parent pagemap: -1 EACCES", "user clear_refs: 1", "map_files has shared file entry: type 10", "shared anon link: 1 /dev/zero...", "readlink: /t/x", "link mode 120600", "target size 8192", "read via link: xxx", "anon entry: -1 ENOENT", "wrong range: -1 ENOENT", "bad name: -1 ENOENT", "readlink deleted: /t/x (deleted)", "user readlink: 1", "user opendir own: 0", "user own entries > 2: 1", "user readlink own: 14", "user open own via link: -1 EPERM", "user readlink parent: -1 EACCES", "TEST PASS procmem"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("dirorder", "init=/tests/dirorder", ["proc root: bus irq net sys mtrr scsi stat iomem locks swaps mounts uptime vmstat cgroups cmdline cpuinfo ioports loadavg meminfo modules sysvipc version pressure softirqs zoneinfo buddyinfo diskstats interrupts partitions filesystems pagetypeinfo dynamic_debug self thread-self <pids>", "proc self: task fd map_files fdinfo ns net environ auxv status personality limits sched autogroup timens_offsets comm syscall cmdline stat statm maps numa_maps mem cwd root exe mounts mountinfo mountstats clear_refs smaps smaps_rollup pagemap attr wchan stack schedstat latency cgroup cpu_resctrl_groups oom_score oom_adj oom_score_adj loginuid sessionid coredump_filter io uid_map gid_map projid_map setgroups timers timerslack_ns patch_state arch_status ksm_merging_pages ksm_stat", "proc task: fd fdinfo ns net environ auxv status personality limits sched comm syscall cmdline stat statm maps children numa_maps mem cwd root exe mounts mountinfo clear_refs smaps smaps_rollup pagemap attr wchan stack schedstat latency cgroup cpu_resctrl_groups oom_score oom_adj oom_score_adj loginuid sessionid io uid_map gid_map projid_map setgroups patch_state arch_status ksm_merging_pages ksm_stat", "proc fd: . .. 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15", "proc ns: net uts ipc pid pid_for_children user mnt cgroup time time_for_children", "proc net: dev tcp udp snmp tcp6 udp6 unix route if_inet6 sockstat sockstat6", "proc sys kernel: acct cap_last_cap core_pattern core_uses_pid domainname hostname msgmax msgmnb msgmni ngroups_max osrelease ostype perf_cpu_time_max_percent perf_event_max_contexts_per_stack perf_event_max_sample_rate perf_event_max_stack perf_event_mlock_kb perf_event_paranoid pid_max random sem shm_rmid_forced shmall shmmax shmmni", "proc sys fs: dir-notify-enable lease-break-time leases-enable mqueue pipe-max-size pipe-user-pages-hard pipe-user-pages-soft protected_fifos protected_hardlinks protected_regular protected_symlinks", "sys: kernel power class devices dev fs bus firmware module", "sys class: net block", "sys cpu: possible offline present online kernel_max cpu0", "sys kernel:", "tmpfs: . .. dir m zz b a c", "tmpfs renamed: . .. b2 a2 dir m zz c", "tell: a2 again a2", "small: . .. m zz a c (0)", "rm: . .. m zz b a c rmdir 0", "fd: . .. 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15", "TEST PASS dirorder"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("layout", "init=/tests/layout", ["== start", "low r--p file", "low r-xp file", "low r--p file", "low r--p file", "low rw-p file", "low rw-p ", "low rw-p [heap]", "7ffff7ff7000-7ffff7ffb000 r--p 00000000 [vvar]", "7ffff7ffb000-7ffff7ffd000 r--p 00000000 [vvar_vclock]", "7ffff7ffd000-7ffff7fff000 r-xp 00000000 [vdso]", "7ffffffde000-7ffffffff000 rw-p 00000000 [stack]", "ffffffffff600000-ffffffffff601000 --xp 00000000 [vsyscall]", "a 0x7ffff7ff6000 b 0x7ffff7ff5000 c 0x7ffff7ff2000", "big 0x7ffff7ef1010", "== after", "low r--p file", "low r-xp file", "low r--p file", "low r--p file", "low rw-p file", "low rw-p ", "low rw-p [heap]", "7ffff7ef1000-7ffff7ff2000 rw-p 00000000 ", "7ffff7ff2000-7ffff7ff5000 r--p 00000000 ", "7ffff7ff5000-7ffff7ff7000 rw-p 00000000 ", "7ffff7ff7000-7ffff7ffb000 r--p 00000000 [vvar]", "7ffff7ffb000-7ffff7ffd000 r--p 00000000 [vvar_vclock]", "7ffff7ffd000-7ffff7fff000 r-xp 00000000 [vdso]", "7ffffffde000-7ffffffff000 rw-p 00000000 [stack]", "ffffffffff600000-ffffffffff601000 --xp 00000000 [vsyscall]", "sub p 0x7fffdfef6000 q 0x7fffdfdf6000", "== sub", "low r--p file", "low r-xp file", "low r--p file", "low r--p file", "low rw-p file", "low rw-p ", "low rw-p [heap]", "7fffdfdf6000-7fffdfef7000 r--p 00000000 ", "7fffdfef7000-7fffdfefb000 r--p 00000000 [vvar]", "7fffdfefb000-7fffdfefd000 r--p 00000000 [vvar_vclock]", "7fffdfefd000-7fffdfeff000 r-xp 00000000 [vdso]", "7ffffffde000-7ffffffff000 rw-p 00000000 [stack]", "ffffffffff600000-ffffffffff601000 --xp 00000000 [vsyscall]", "sub p 0x15555554d000 q 0x15555544d000", "== sub", "low r--p file", "low r-xp file", "low r--p file", "low r--p file", "low rw-p file", "low rw-p ", "low rw-p [heap]", "15555544d000-15555554e000 r--p 00000000 ", "15555554e000-155555552000 r--p 00000000 [vvar]", "155555552000-155555554000 r--p 00000000 [vvar_vclock]", "155555554000-155555556000 r-xp 00000000 [vdso]", "7ffffffde000-7ffffffff000 rw-p 00000000 [stack]", "ffffffffff600000-ffffffffff601000 --xp 00000000 [vsyscall]", "TEST PASS layout"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("vsyscall", "init=/tests/vsyscall", ["vtime: ok 1 same 1", "vgettimeofday: 0 sane 1", "vgetcpu: 0 cpu 1 node 0", "read: sig 11 code 1 addr 0xffffffffff600000", "write: sig 11 code 1 addr 0xffffffffff600000", "call middle: sig 11 code 128 addr (nil)", "bad pointer: sig 11 code 128 addr (nil)", "smaps:", "ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0                  [vsyscall]", "Size:                  4 kB", "KernelPageSize:        4 kB", "MMUPageSize:           4 kB", "Rss:                   0 kB", "Pss:                   0 kB", "Pss_Dirty:             0 kB", "Shared_Clean:          0 kB", "Shared_Dirty:          0 kB", "Private_Clean:         0 kB", "Private_Dirty:         0 kB", "Referenced:            0 kB", "Anonymous:             0 kB", "KSM:                   0 kB", "LazyFree:              0 kB", "AnonHugePages:         0 kB", "ShmemPmdMapped:        0 kB", "FilePmdMapped:         0 kB", "Shared_Hugetlb:        0 kB", "Private_Hugetlb:       0 kB", "Swap:                  0 kB", "SwapPss:               0 kB", "Locked:                0 kB", "THPeligible:           0", "VmFlags: ex ", "TEST PASS vsyscall"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("aslr", "init=/tests/aslr", ["randomize_va_space: 2", "full: vary stack 1 mmap 1 brk 1 vdso 1 at_random 1; ranges stack 1 mmap 1 brk 1; brk beyond 32M 1", "no randomize: vary stack 0 mmap 0 brk 0 vdso 0 at_random 1; ranges stack 1 mmap 1 brk 1; brk beyond 32M 0", "set 1: 1", "conservative: vary stack 1 mmap 1 brk 0 vdso 1 at_random 1; ranges stack 1 mmap 1 brk 1; brk beyond 32M 0", "set 0: 1", "off: vary stack 0 mmap 0 brk 0 vdso 0 at_random 1; ranges stack 1 mmap 1 brk 1; brk beyond 32M 0", "set 3: 1", "set 2: 1", "TEST PASS aslr"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("staticpie", "init=/tests/staticpie", ["sub main above-brk brk dyn-base base 0", "sub main above-brk brk dyn-base base 0", "order: [heap]:rw-p [vvar]:r--p [vvar_vclock]:r--p [vdso]:r-xp file:r--p file:r-xp file:r--p file:r--p file:rw-p anon:rw-p [stack]:rw-p [vsyscall]:--xp", "image ends at mmap base: 1", "vdso right below image: 1", "heap at dyn base + page: 1", "sub main above-brk brk dyn-base base 0", "TEST PASS staticpie"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("bpfmap", "init=/tests/bpfmap", ['create bad type: -1 EINVAL', 'create key 0: -1 EINVAL', 'create value 0: -1 EINVAL', 'create max 0: -1 EINVAL', 'create array key 8: -1 EINVAL', 'create bad flags: -1 EINVAL', 'create array no_prealloc: -1 EINVAL', 'create nonzero tail: -1 E2BIG', 'create zero tail: 0 ', 'bad cmd: -1 EINVAL', 'bad attr ptr: -1 EFAULT', 'array fd ok 1', 'array update: 0 ', 'array update noexist: -1 EEXIST', 'array update exist: 0 ', 'array update bad flag: -1 EINVAL', 'array update oob: -1 E2BIG', 'array lookup oob: -1 ENOENT', 'array lookup: 0 ', 'value 1111', 'unset value 0', 'array delete: -1 EINVAL', 'array next null: 0 ', 'next 0', 'next of 2: 3', 'array next last: -1 ENOENT', 'array next oob: 0 ', 'next of 50: 0', 'lookup bad key ptr: -1 EFAULT', 'lookup not a map: -1 EINVAL', 'lookup bad fd: -1 EBADF', 'fdinfo map_type:\t2', 'fdinfo key_size:\t4', 'fdinfo value_size:\t8', 'fdinfo max_entries:\t4', 'fdinfo map_flags:\t0x0', 'fdinfo frozen:\t0', 'link anon_inode:bpf-map', 'info: 0 ', 'info len 104 type 2 id>0 1 key 4 value 8 max 4 flags 0 name probe_map', 'info short len 8 key 0', 'freeze: 0 ', 'freeze again: -1 EPERM', 'update frozen: -1 EPERM', 'lookup frozen: 0 ', 'fdinfo map_type:\t2', 'fdinfo key_size:\t4', 'fdinfo value_size:\t8', 'fdinfo max_entries:\t4', 'fdinfo map_flags:\t0x0', 'fdinfo frozen:\t1', 'link anon_inode:bpf-map', 'hash insert 10: 0 ', 'hash insert 11: 0 ', 'hash insert 12: 0 ', 'hash insert 13: -1 E2BIG', 'hash noexist present: -1 EEXIST', 'hash exist present: 0 ', 'hash exist absent: -1 ENOENT', 'hash lookup absent: -1 ENOENT', 'hash delete absent: -1 ENOENT', 'iter end ENOENT', 'hash keys 3: 10 11 12', 'hash next of absent: 0 ', 'hash 10 = 7', 'hash lookup_and_delete: 0 ', 'got 7', 'hash lookup deleted: -1 ENOENT', 'hash delete: 0 ', 'hash insert after delete: 0 ', 'queue key 4: -1 EINVAL', 'push 1: 0 ', 'push 2: 0 ', 'push 3: -1 E2BIG', 'push exist: 0 ', 'queue push overwrite: 0 ', 'peek: 0 ', 'peek 30', 'queue pop 0  30', 'stack pop 0  2', 'queue pop 0  3', 'stack pop 0  1', 'queue pop -1 ENOENT 0', 'stack pop -1 ENOENT 0', 'queue delete: -1 EINVAL', 'queue next key: -1 EINVAL', 'mmap ok 1', 'via syscall 0', 'via map 0', 'mmap not mmapable: -1 EINVAL', 'mmap too big: 0 ', 'mmap private: -1 EINVAL', 'freeze mapped writable: -1 EBUSY', 'next_id end ENOENT found 1 live>=5 1', 'ro lookup: 0 ', 'ro value 1111', 'ro update: -1 EPERM', 'wo lookup: -1 EPERM', 'both flags: -1 EINVAL', 'absent id: -1 ENOENT', 'rdonly map update: -1 EPERM', 'rdonly|wronly create: -1 EINVAL', 'bad name: -1 EINVAL', 'freeze extra field: -1 EINVAL', 'unprivileged_bpf_disabled 2', 'write 3: -1 EINVAL', 'write 0: 1 ', 'write 2: 1 ', 'write 1: 1 ', 'write 0: -1 EPERM', 'unprivileged create: -1 EPERM', 'TEST PASS bpfmap'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("bpfprog", "init=/tests/bpfprog", ['empty ret: retval 7 (0x7)', 'no exit: load EINVAL', 'r0 unset: load EACCES', 'uninit read: load EACCES', 'jump out: load EINVAL', 'jump into ld64: load EINVAL', 'infinite loop: load EINVAL', 'unreachable: load EINVAL', 'bad opcode: load EINVAL', 'bad reg: load EINVAL', 'write r10: load EACCES', 'stack oob: load EACCES', 'stack above fp: load EACCES', 'stack unaligned ok: load EACCES', 'stack uninit read: load ok', 'ret pointer: load ok', 'stack read: retval 42 (0x2a)', 'deref scalar: load EACCES', 'unknown helper: load EINVAL', 'helper not for socket filter: load EINVAL', 'r1-r5 clobbered: load EACCES', 'ctx write len: load EACCES', 'ctx bad offset: load EACCES', 'ctx data: load EACCES', 'ld_imm64 bad src: load EINVAL', 'ld_imm64 bad map fd: load EINVAL', 'ptr arith ok: retval 9 (0x9)', 'ptr mul: load EACCES', 'bounded loop: retval 30 (0x1e)', 'div by zero: retval 0 (0)', 'mod by zero: retval 100 (0x64)', 'div imm zero: load EINVAL', 'alu32 zext: retval 5 (0x5)', 'arsh: retval 65532 (0xfffc)', 'arsh32: retval 4294967292 (0xfffffffc)', 'neg: retval 65531 (0xfffb)', 'be16: retval 13330 (0x3412)', 'be32: retval 2018915346 (0x78563412)', 'le16 truncates: retval 22136 (0x5678)', 'bswap64: retval 134678021 (0x8070605)', 'sdiv: retval 65522 (0xfff2)', 'smod: retval 65534 (0xfffe)', 'sdiv min/-1: retval 2147483648 (0x80000000)', 'movsx8: retval 65408 (0xff80)', 'ldsx: retval 65534 (0xfffe)', 'shift 64: load EINVAL', 'shift 63: retval 8 (0x8)', 'jset: retval 1 (0x1)', 'jslt: retval 1 (0x1)', 'jmp32: retval 1 (0x1)', 'gotol: retval 3 (0x3)', 'gotol skips: load EINVAL', 'atomic add: retval 8 (0x8)', 'atomic fetch_add: retval 5 (0x5)', 'atomic xchg: retval 53 (0x35)', 'atomic cmpxchg: retval 89 (0x59)', 'subprog: retval 41 (0x29)', 'ld_abs ethertype: load EACCES', 'ld_abs word: load EACCES', 'ld_abs byte: load EACCES', 'ld_abs past end: load EACCES', 'ld_ind: load EINVAL', 'ld_abs r6 unset: load EACCES', 'ld_abs r6 ctx: retval 6683 (0x1a1b)', 'ld_abs r6 ctx word: retval 1157627954 (0x45000032)', 'ld_abs r6 past end: retval 0 (0)', 'ld_ind r6 ctx: retval 26 (0x1a)', 'ld_ind negative: retval 0 (0)', 'ld_abs needs ctx r6: load EINVAL', 'ld_abs r6 is ctx: retval 28 (0x1c)', 'ld_abs clobbers r1: load EACCES', 'skb_load_bytes: retval 488381210 (0x1d1c1b1a)', 'skb_load_bytes oob: retval 65522 (0xfff2)', 'skb_load_bytes bad len: load EINVAL', 'ctx len: retval 50 (0x32)', 'ctx protocol: retval 8 (0x8)', 'ctx pkt_type: retval 2 (0x2)', 'ctx ifindex: retval 1 (0x1)', 'ctx cb rw: retval 33 (0x21)', 'ctx cb init 0: retval 0 (0)', 'ctx mark: retval 0 (0)', 'ctx dw read: load EACCES', 'ctx byte read len: retval 50 (0x32)', 'ctx past end: load EACCES', 'ctx modified ptr: load EACCES', 'prandom: retval 3 (0x3)', 'ktime: retval 1 (0x1)', 'smp id: retval 1 (0x1)', 'socket uid: retval 0 (0)', 'socket cookie: retval 1 (0x1)', 'gpl helper non-gpl: -1 EINVAL', 'gpl helper dual: 1', 'bad type: load EINVAL', 'cnt 0: load E2BIG', 'cnt huge: load E2BIG', 'no license: load EFAULT', 'bad license ptr: load EFAULT', 'log level no buf: load EINVAL', 'log tiny buffer ok: ENOSPC', 'bad insns ptr: load EFAULT', 'map value no null check: load EACCES', 'map value oob: load EACCES', 'map key uninit: retval 0 (0)', 'count load 1', 'count run 0 -> 1', 'count run 1 -> 2', 'count run 2 -> 3', 'map says 3', 'update prog 1', 'update ret 0', 'hash[50] 0 1a1b', 'hash[26] 0 1a1b', 'prog info 0 type 1 id>0 1 name probe nr_map_ids 1 xlated>0 1 tag 28781cb73d17c9c5', 'fdinfo prog_type:\t1', 'fdinfo prog_tag:\t28781cb73d17c9c5', 'link anon_inode:bpf-prog', 'attach bpf: 0', 'attach map fd: -1 EINVAL', 'recv 4 abcd', 'recv 5 hello', 'recv -1 EAGAIN', 'recv -1 EAGAIN', 'so_get_filter with bpf: -1 EACCES len 4', 'detach: 0', 'TEST PASS bpfprog'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("bpfverify", "init=/tests/bpfverify", ['var off unbounded: load EINVAL', 'var off bounded: retval 0 (0)', 'var off bound off by one: load EACCES', 'var off and mask: retval 0 (0)', 'var off and mask too big: load EACCES', 'negative var off: load EACCES', 'copy null check: retval 0 (0)', 'null check wrong reg: retval 0 (0)', 'spill fill ptr: retval 0 (0)', 'spill partial overwrite: load EACCES', 'unknown loop: load E2BIG', 'loop 1000: retval 2000 (0x7d0)', 'loop no progress: load EINVAL', 'jmp32 bound: load EINVAL', 'signed bound only: load EINVAL', 'subprog stack ptr arg: retval 11 (0xb)', 'subprog returns its fp: load EINVAL', 'subprog r6 kept: retval 9 (0x9)', 'subprog recursion: load E2BIG', 'ld_abs in subprog: load EINVAL', 'map value direct: retval 77 (0x4d)', 'map value direct oob: load EACCES', 'map value direct bad off: load EINVAL', 'atomic on ctx: load EACCES', 'atomic bad op: load EINVAL', 'atomic byte: load EINVAL', 'store ptr to ctx cb: retval 0 (0)', 'ld_imm64 last: load EINVAL', 'ja into exit: retval 3 (0x3)', 'alu reserved: load EINVAL', 'jmp reserved: load EINVAL', 'exit reserved: load EINVAL', 'ldx reserved: load EINVAL', 'helper key not ptr: load EACCES', 'helper map not map: load EACCES', 'helper key oob: load EINVAL', 'load_bytes size 0: load EACCES', 'load_bytes size unknown: load EACCES', 'load_bytes into map value: load EACCES', 'queue lookup: load EINVAL', 'pkt big frame: retval 1010646591 (0x3c3d3e3f)', 'jmp32 signed refine: load EINVAL', 'alu32 shift masked: load EACCES', 'alu32 shift masked ok: retval 0 (0)', 'ctx cb dw is 64 bits: load EACCES', 'jmp32 null check: load EACCES', 'jmp64 null check: retval 0 (0)', 'TEST PASS bpfverify'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("filteropts", "init=/tests/filteropts", ['bpf optlen 8: -1 EINVAL', 'bpf optlen 3: -1 EINVAL', 'bpf bad fd: -1 EBADF', 'bpf non-bpf fd: -1 EINVAL', 'reuseport ebpf optlen 8: -1 EINVAL', 'reuseport ebpf bad fd: -1 EBADF', 'get filter none: 0 ', 'optlen 0 buf0 5a', 'lock: 0 ', 'bpf locked bad fd: -1 EPERM', 'bpf locked optlen 8: -1 EINVAL', 'bpf locked non-bpf: -1 EPERM', 'reuseport ebpf locked bad fd: -1 EPERM', 'cbpf locked: -1 EPERM', 'detach locked: -1 EPERM', 'TEST PASS filteropts'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("rawip", "init=/tests/rawip", ['proto 0: -1 EPROTONOSUPPORT', 'icmp: 0 ', 'type 3 protocol 1', 'name 0.0.0.0 port 1 len 16', 'hdrincl 0', 'send echo: 12 ', 'icmp 1: len 32 namelen 16 from 127.0.0.1 port 0 | v/ihl 45 totlen 32 ttl 64 proto 1 csum-ok 1 src 127.0.0.1 dst 127.0.0.1 | l4 08 00', 'icmp 2: len 32 namelen 16 from 127.0.0.1 port 0 | v/ihl 45 totlen 32 ttl 64 proto 1 csum-ok 1 src 127.0.0.1 dst 127.0.0.1 | l4 00 00', 'icmp 3: none EAGAIN', 'send no addr: -1 EDESTADDRREQ', 'send short addr: -1 EINVAL', 'send v6 addr: -1 EAFNOSUPPORT', 'send too big: -1 EMSGSIZE', 'filter: 0 ', 'get filter: 0 ', 'filter 100 len 4', 'filtered 1: len 32 namelen 16 from 127.0.0.1 port 0 | v/ihl 45 totlen 32 ttl 64 proto 1 csum-ok 1 src 127.0.0.1 dst 127.0.0.1 | l4 00 00', 'filtered 2: none EAGAIN', 'icmp filter on udp: -1 ENOPROTOOPT', 'connect: 0 ', 'send connected: 12 ', 'udp copy: len 33 namelen 16 from 127.0.0.1 port 0 | v/ihl 45 totlen 33 ttl 64 proto 17 csum-ok 1 src 127.0.0.1 dst 127.0.0.1 | l4 9c 40', 'udp still delivered 5', 'set hdrincl: 0 ', 'send hdrincl: 32 ', 'hdrincl copy: len 32 namelen 16 from 127.0.0.1 port 0 | v/ihl 45 totlen 32 ttl 64 proto 17 csum-ok 1 src 127.0.0.1 dst 127.0.0.1 | l4 30 39', 'udp from hdrincl 4 incl', 'send hdrincl short: -1 EINVAL', 'raw hdrincl 1', 'send raw: 32 ', 'udp from raw 4 incl', 'raw recv: -1 EAGAIN', 'bind: 0 ', 'bound name 127.0.0.2 port 253', 'bind nonlocal: -1 EADDRNOTAVAIL', 'send 253 to .1: 1 ', 'bound .2 gets .1: none EAGAIN', 'unbound gets: len 21 namelen 16 from 127.0.0.1 port 0 | v/ihl 45 totlen 21 ttl 64 proto 253 csum-ok 1 src 127.0.0.1 dst 127.0.0.1 | l4 78 00', 'icmp6: 0 ', 'send echo6: 12 ', 'icmp6 0: len 12 namelen 28 from ::1 port 0 type 128 code 0', 'icmp6 1: len 12 namelen 28 from ::1 port 0 type 129 code 0', 'icmp6 2: none EAGAIN', 'get ipv6 checksum: 0 ', 'ipv6 checksum 2', '253 checksum -1', 'set checksum 2: 0 ', 'set checksum odd: -1 EINVAL', 'set icmp6 checksum: -1 EINVAL', 'icmp6 hdrincl: 0 ', 'unprivileged: -1 EPERM', 'unprivileged v6: -1 EPERM', 'TEST PASS rawip'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("packet", "init=/tests/packet", ["lo index 1", "stream: -1 ESOCKTNOSUPPORT", "seqpacket: -1 ESOCKTNOSUPPORT", "raw: 0 ", "bind short: -1 EINVAL", "bind no dev: -1 ENODEV", "bind family: -1 EINVAL", "bind lo: 0 ", "name: len 18 family 17 proto 0003 ifindex 1 hatype 772 pkttype 0 halen 6 addr 000000000000", "bind dgram: 0 ", "raw 1: len 49 namelen 20 family 17 proto 0800 ifindex 1 hatype 772 pkttype OUTGOING halen 6 addr 000000000000 first 00", "raw 2: len 49 namelen 20 family 17 proto 0800 ifindex 1 hatype 772 pkttype HOST halen 6 addr 000000000000 first 00", "raw 3: none EAGAIN", "dgram 1: len 35 namelen 20 family 17 proto 0800 ifindex 1 hatype 772 pkttype HOST halen 6 addr 000000000000 first 45", "dgram 2: none EAGAIN", "proto 0: none EAGAIN", "udp got 7", "trunc: 49", "short: 10", "send raw: 46 ", "udp from raw frame: -1 ", "raw sent 1: len 46 namelen 20 family 17 proto 0800 ifindex 1 hatype 772 pkttype HOST halen 6 addr 000000000000 first 00", "raw sent 2: none EAGAIN", "send dgram: 32 ", "udp from dgram: -1 ", "send no addr unbound: -1 ENXIO", "send bad dev: -1 ENXIO", "send short addr: -1 EINVAL", "send runt: -1 EINVAL", "send big: 1600 ", "send raw v6: 66 ", "udp6 from raw frame: 4 six!", "raw v6 1: len 66 namelen 20 family 17 proto 86dd ifindex 1 hatype 772 pkttype HOST halen 6 addr 000000000000 first 00", "raw v6 2: none EAGAIN", "filter: 0 ", "filtered: none EAGAIN", "snap 20: len 20 namelen 20 family 17 proto 0800 ifindex 1 hatype 772 pkttype OUTGOING halen 6 addr 000000000000 first 00", "auxdata: 0 ", "aux recv 35", "cmsg level 263 type 8 len 36 status 9 len 35 snap 35 mac 0 net 0", "stats: 0 ", "packets>0 1 drops 0 len 8", "after reset packets 0", "promisc: 0 ", "drop promisc: 0 ", "get version: 0 ", "version 0", "bad level opt: -1 ENOPROTOOPT", "so_type 2", "so_protocol 0000", "so_domain 17", "unprivileged: -1 EPERM", "TEST PASS packet"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("tpacket", "init=/tests/tpacket", ['block not page: -1 EINVAL', 'frame not aligned: -1 EINVAL', 'frame_nr mismatch: -1 EINVAL', 'frame too small: -1 EINVAL', 'frame > block: -1 EINVAL', 'all zero: 0 ', 'short optlen: -1 EINVAL', 'version 3: -1 EINVAL', 'ring: 0 ', 'mmap wrong size: -1 EINVAL', 'mmap offset: -1 EINVAL', 'ring replace unmapped: -1 EBUSY', 'ring free: 0 ', 'mmap no ring: -1 EINVAL', 'hdrlen bad version: -1 EINVAL', 'hdrlen: 0 ', 'v1 raw hdrlen 32', 'ring: 0 ', 'mmap ok 1', 'poll empty 0', 'poll ready 1 revents 0', 'v1 raw frame 0: status 9 len 47 snap 47 mac 66 net 80', 'v1 sll: family 17 proto 0800 ifindex 1 hatype 772 pkttype 4 halen 6', 'v1 data[mac] 00 data[net] 45', 'v1 raw frame 1: status 9 len 47 snap 47 mac 66 net 80', 'v1 sll: family 17 proto 0800 ifindex 1 hatype 772 pkttype 0 halen 6', 'v1 data[mac] 00 data[net] 45', 'v1 raw frame 2: status 0 len 0 snap 0 mac 0 net 0', 'recv on ring: -1 EAGAIN', 'full: used 8 packets 14 drops 4', 'ring again mapped: -1 EBUSY', 'version while ring: -1 EBUSY', 'ring free after munmap: 0 ', 'ring after free: 0 ', 'hdrlen: 0 ', 'v2 raw hdrlen 32', 'ring: 0 ', 'mmap ok 1', 'poll empty 0', 'poll ready 1 revents 0', 'v2 raw frame 0: status 9 len 47 snap 47 mac 66 net 80 vlan 0 ts>0 1', 'v2 sll: family 17 proto 0800 ifindex 1 hatype 772 pkttype 4 halen 6', 'v2 data[mac] 00 data[net] 45', 'v2 raw frame 1: status 9 len 47 snap 47 mac 66 net 80 vlan 0 ts>0 1', 'v2 sll: family 17 proto 0800 ifindex 1 hatype 772 pkttype 0 halen 6', 'v2 data[mac] 00 data[net] 45', 'v2 raw frame 2: status 0 len 0 snap 0 mac 0 net 0 vlan 0 ts>0 0', 'recv on ring: -1 EAGAIN', 'full: used 8 packets 14 drops 4', 'ring again mapped: -1 EBUSY', 'version while ring: -1 EBUSY', 'ring free after munmap: 0 ', 'ring after free: 0 ', 'hdrlen: 0 ', 'v2 dgram hdrlen 32', 'ring: 0 ', 'mmap ok 1', 'poll empty 0', 'poll ready 1 revents 0', 'v2 dgram frame 0: status 9 len 33 snap 33 mac 80 net 80 vlan 0 ts>0 1', 'v2 sll: family 17 proto 0800 ifindex 1 hatype 772 pkttype 4 halen 6', 'v2 data[mac] 45 data[net] 45', 'v2 dgram frame 1: status 9 len 33 snap 33 mac 80 net 80 vlan 0 ts>0 1', 'v2 sll: family 17 proto 0800 ifindex 1 hatype 772 pkttype 0 halen 6', 'v2 data[mac] 45 data[net] 45', 'v2 dgram frame 2: status 0 len 0 snap 0 mac 0 net 0 vlan 0 ts>0 0', 'recv on ring: -1 EAGAIN', 'full: used 8 packets 14 drops 4', 'ring again mapped: -1 EBUSY', 'version while ring: -1 EBUSY', 'ring free after munmap: 0 ', 'ring after free: 0 ', 'v3 hdrlen 48', 'v3 priv 3960: 0 ', 'v3 priv 3968: 0 ', 'v3 priv 3976: 0 ', 'v3 priv 3984: -1 EINVAL', 'v3 priv 3992: -1 EINVAL', 'v3 priv 4000: -1 EINVAL', 'v3 priv 4008: -1 EINVAL', 'v3 priv 4016: -1 EINVAL', 'v3 priv 4024: -1 EINVAL', 'v3 priv 4032: -1 EINVAL', 'v3 priv 4040: -1 EINVAL', 'v3 short req: -1 EINVAL', 'v3 ring: 0 ', 'v3 block 0 before: version 2 priv 48 status 0 pkts 0 first 64', 'v3 status right away 0', 'v3 poll 1', 'v3 block 0: version 2 priv 48 status 21 pkts 4 first 64 len 576 seq 1', 'v3 pkt 0: next 128 snap 45 len 45 status 9 mac 82 net 96 data[mac+12] 08', 'v3 sll: family 17 proto 0800 ifindex 1 hatype 772 pkttype 4 halen 6', 'v3 pkt 1: next 128 snap 45 len 45 status 9 mac 82 net 96 data[mac+12] 08', 'v3 sll: family 17 proto 0800 ifindex 1 hatype 772 pkttype 0 halen 6', 'v3 pkt 2: next 128 snap 45 len 45 status 9 mac 82 net 96 data[mac+12] 08', 'v3 sll: family 17 proto 0800 ifindex 1 hatype 772 pkttype 4 halen 6', 'v3 pkt 3: next 0 snap 45 len 45 status 9 mac 82 net 96 data[mac+12] 08', 'v3 sll: family 17 proto 0800 ifindex 1 hatype 772 pkttype 0 halen 6', 'v3 block 0 refilled 1 pkts 23; block 1 status 1 pkts 23 seq 2', 'v3 stats len 12 drops>0 1 freeze 1', 'TEST PASS tpacket'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("ethtool", "init=/tests/ethtool", ['ts_info: 0  so_ts 1a phc -1 tx 0 rx 0 res 0 0', 'drvinfo: -1 EOPNOTSUPP driver [ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ] ver [ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ] fw [ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ] bus [ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ] nstats 1515870810 testinfo 1515870810 eedump 1515870810 regdump 1515870810 privflags 1515870810', 'glink: 0  data 1', 'gtso: 0  data 1', 'gufo: -1 EOPNOTSUPP data 5a5a', 'ggso: 0  data 1', 'ggro: 0  data 1', 'gflags: 0  data 0', 'gsg: 0  data 1', 'gtxcsum: 0  data 1', 'grxcsum: 0  data 1', 'gmsglvl: -1 EOPNOTSUPP data 5a5a', 'unknown 0x99: -1 EOPNOTSUPP data 5a5a', 'stso (set): 0  data 5a5a', 'no dev: -1 ENODEV', 'bad ptr: -1 EFAULT', 'gset: -1 EOPNOTSUPP', 'TEST PASS ethtool'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("procpkt", "init=/tests/procpkt", ['-- four sockets', 'sk               RefCnt Type Proto  Iface R Rmem   User   Inode', 'layout ok', 'raw-all sklen 16 ref 3 type 3 proto 0003 if 0 run 1 rmem>0 0 user 0', 'layout ok', 'dgram-0 sklen 16 ref 2 type 2 proto 0000 if 0 run 0 rmem>0 0 user 0', 'layout ok', 'raw-ip-lo sklen 16 ref 3 type 3 proto 0800 if 1 run 1 rmem>0 0 user 0', 'layout ok', 'dgram-arp sklen 16 ref 3 type 2 proto 0806 if 0 run 1 rmem>0 0 user 0', '-- after a packet', 'sk               RefCnt Type Proto  Iface R Rmem   User   Inode', 'layout ok', 'raw-all sklen 16 ref 3 type 3 proto 0003 if 0 run 1 rmem>0 1 user 0', 'layout ok', 'dgram-0 sklen 16 ref 2 type 2 proto 0000 if 0 run 0 rmem>0 0 user 0', 'layout ok', 'raw-ip-lo sklen 16 ref 3 type 3 proto 0800 if 1 run 1 rmem>0 1 user 0', 'layout ok', 'dgram-arp sklen 16 ref 3 type 2 proto 0806 if 0 run 1 rmem>0 0 user 0', '-- unbound, closed', 'sk               RefCnt Type Proto  Iface R Rmem   User   Inode', 'layout ok', 'raw-all sklen 16 ref 3 type 3 proto 0003 if 0 run 1 rmem>0 1 user 0', 'layout ok', 'dgram-0 sklen 16 ref 2 type 2 proto 0000 if 0 run 0 rmem>0 0 user 0', 'layout ok', 'raw-ip-lo sklen 16 ref 3 type 3 proto 0800 if 1 run 1 rmem>0 1 user 0', 'user socket EPERM', 'user sees 4 lines', 'mode 444', 'TEST PASS procpkt'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("procraw", "init=/tests/procraw", ['-- /proc/net/raw start', '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops', 'layout ok', 'udp-conn sl<256 1 local 0100007F:0011 rem 0100007F:0000 st 01 tx 0 rx>0 0 uid 0 ref 2 ptrlen 16 drops 0', 'layout ok', 'icmp sl<256 1 local 00000000:0001 rem 00000000:0000 st 07 tx 0 rx>0 0 uid 0 ref 2 ptrlen 16 drops 0', 'layout ok', 'raw255 sl<256 1 local 00000000:00FF rem 00000000:0000 st 07 tx 0 rx>0 0 uid 0 ref 2 ptrlen 16 drops 0', '-- /proc/net/raw6 start', '  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops', 'layout ok', 'icmp6 sl<256 1 local 00000000000000000000000000000000:003A rem 00000000000000000000000000000000:0000 st 07 tx 0 rx>0 0 uid 0 ref 2 ptrlen 16 drops 0', 'layout ok', 'p253-6 sl<256 1 local 00000000000000000000000001000000:00FD rem 00000000000000000000000000000000:0000 st 07 tx 0 rx>0 0 uid 0 ref 2 ptrlen 16 drops 0', '-- /proc/net/raw after traffic', '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops', 'layout ok', 'udp-conn sl<256 1 local 0100007F:0011 rem 0100007F:0000 st 01 tx 0 rx>0 1 uid 0 ref 2 ptrlen 16 drops 0', 'layout ok', 'icmp sl<256 1 local 00000000:0001 rem 00000000:0000 st 07 tx 0 rx>0 1 uid 0 ref 2 ptrlen 16 drops 0', 'layout ok', 'raw255 sl<256 1 local 00000000:00FF rem 00000000:0000 st 07 tx 0 rx>0 0 uid 0 ref 2 ptrlen 16 drops 0', '-- /proc/net/raw closed raw255', '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops', 'layout ok', 'udp-conn sl<256 1 local 0100007F:0011 rem 0100007F:0000 st 01 tx 0 rx>0 1 uid 0 ref 2 ptrlen 16 drops 0', 'layout ok', 'icmp sl<256 1 local 00000000:0001 rem 00000000:0000 st 07 tx 0 rx>0 1 uid 0 ref 2 ptrlen 16 drops 0', 'mode 444', 'TEST PASS procraw'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("cgroupseq", "init=/tests/cgroupseq", ['continued read: lines 1', 'read at 0: lines 3', 'after lseek 0: lines 3', 'rmdir: 0', 'TEST PASS cgroupseq'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("ttlopt", "init=/tests/ttlopt", ['udp default ttl 64', 'udp ttl 7: 7', 'udp ttl reset: 64', 'v6 IP_TTL 9: 0', 'v6 udp hop limit: 64', 'tcp syn ttl 9: 9', 'accepted: ttl 33 keepalive 1', 'accepted: defer_accept 0', 'accepted data ttl: 33', 'keepalive probe: seen within 3 s: 1', 'keepalive off: quiet', 'TEST PASS ttlopt'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("rstclose", "init=/tests/rstclose", ['plain close: peer read 0', 'linger 0: peer ECONNRESET', 'linger 0: again read 0', 'refused: connect ECONNREFUSED, then ENOTCONN', 'unread data: peer ECONNRESET', 'all read: peer read 0', 'reset poll: err 1 hup 1', 'reset SO_ERROR: ECONNRESET', 'reset SO_ERROR again: 0', 'reset poll after: err 0 hup 1', 'write after: EPIPE sigpipe 1', 'write first: ECONNRESET sigpipe 1', 'write second: EPIPE sigpipe 2', 'nonblock refused: connect EINPROGRESS, read ECONNREFUSED, again 0', 'after time-wait: read 0', 'TEST PASS rstclose'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("v6hops", "init=/tests/v6hops", ['default: 64', 'set 5: ok now 5', 'set 256: EINVAL now 5', 'set -2: EINVAL now 5', 'udp hops 5: 5', 'set -1: ok now 64', 'udp hops reset: 64', 'v4 socket set: ENOPROTOOPT', 'v4 socket get: -95', 'tcp syn hops 7: 7', 'accepted get: 40', 'accepted data hops: 40', 'mapped udp default: 64', 'mapped syn: 21', 'mapped synack: 42', 'mapped accepted: 42', 'TEST PASS v6hops'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("tcpopts", "init=/tests/tcpopts", ['fresh SO_TYPE: 1 (len 4)', 'fresh SO_PROTOCOL: 6 (len 4)', 'fresh SO_DOMAIN: 2 (len 4)', 'fresh SO_ACCEPTCONN: 0 (len 4)', 'fresh SO_REUSEADDR: 0 (len 4)', 'fresh SO_REUSEPORT: 0 (len 4)', 'fresh SO_KEEPALIVE: 0 (len 4)', 'fresh SO_OOBINLINE: 0 (len 4)', 'fresh SO_DONTROUTE: 0 (len 4)', 'fresh SO_BROADCAST: 0 (len 4)', 'fresh SO_RCVLOWAT: 1 (len 4)', 'fresh SO_SNDLOWAT: 1 (len 4)', 'fresh SO_PRIORITY: 0 (len 4)', 'fresh SO_MARK: 0 (len 4)', 'fresh SO_TIMESTAMP: 0 (len 4)', 'fresh SO_PASSCRED: EOPNOTSUPP', 'fresh SO_ZEROCOPY: 0 (len 4)', 'fresh SO_INCOMING_CPU: -1 (len 4)', 'fresh SO_BUSY_POLL: 0 (len 4)', 'fresh TCP_NODELAY: 0 (len 4)', 'fresh TCP_MAXSEG: 536 (len 4)', 'fresh TCP_CORK: 0 (len 4)', 'fresh TCP_KEEPIDLE: 7200 (len 4)', 'fresh TCP_KEEPINTVL: 75 (len 4)', 'fresh TCP_KEEPCNT: 9 (len 4)', 'fresh TCP_SYNCNT: 6 (len 4)', 'fresh TCP_LINGER2: 60 (len 4)', 'fresh TCP_DEFER_ACCEPT: 0 (len 4)', 'fresh TCP_WINDOW_CLAMP: 0 (len 4)', 'fresh TCP_QUICKACK: 1 (len 4)', 'fresh TCP_USER_TIMEOUT: 0 (len 4)', 'fresh TCP_NOTSENT_LOWAT: 0 (len 4)', 'fresh TCP_FASTOPEN: 0 (len 4)', 'fresh TCP_THIN_LINEAR_TIMEOUTS: 0 (len 4)', 'fresh TCP_TX_DELAY: 0 (len 4)', 'fresh IP_TOS: 0 (len 4)', 'fresh IP_TTL: 64 (len 4)', 'fresh IP_MTU_DISCOVER: 1 (len 4)', 'fresh IP_MTU: ENOTCONN', 'fresh IP_RECVERR: 0 (len 4)', 'fresh IP_FREEBIND: 0 (len 4)', 'fresh IP_TRANSPARENT: 0 (len 4)', 'fresh IP_BIND_ADDRESS_NO_PORT: 0 (len 4)', 'fresh TCP_CONGESTION: ok cubic', 'fresh SO_LINGER: 0 0 len 8', 'listen SO_TYPE: 1 (len 4)', 'listen SO_PROTOCOL: 6 (len 4)', 'listen SO_DOMAIN: 2 (len 4)', 'listen SO_ACCEPTCONN: 1 (len 4)', 'listen SO_REUSEADDR: 0 (len 4)', 'listen SO_REUSEPORT: 0 (len 4)', 'listen SO_KEEPALIVE: 0 (len 4)', 'listen SO_OOBINLINE: 0 (len 4)', 'listen SO_DONTROUTE: 0 (len 4)', 'listen SO_BROADCAST: 0 (len 4)', 'listen SO_RCVLOWAT: 1 (len 4)', 'listen SO_SNDLOWAT: 1 (len 4)', 'listen SO_PRIORITY: 0 (len 4)', 'listen SO_MARK: 0 (len 4)', 'listen SO_TIMESTAMP: 0 (len 4)', 'listen SO_PASSCRED: EOPNOTSUPP', 'listen SO_ZEROCOPY: 0 (len 4)', 'listen SO_INCOMING_CPU: -1 (len 4)', 'listen SO_BUSY_POLL: 0 (len 4)', 'listen TCP_NODELAY: 0 (len 4)', 'listen TCP_MAXSEG: 536 (len 4)', 'listen TCP_CORK: 0 (len 4)', 'listen TCP_KEEPIDLE: 7200 (len 4)', 'listen TCP_KEEPINTVL: 75 (len 4)', 'listen TCP_KEEPCNT: 9 (len 4)', 'listen TCP_SYNCNT: 6 (len 4)', 'listen TCP_LINGER2: 60 (len 4)', 'listen TCP_DEFER_ACCEPT: 0 (len 4)', 'listen TCP_WINDOW_CLAMP: 0 (len 4)', 'listen TCP_QUICKACK: 1 (len 4)', 'listen TCP_USER_TIMEOUT: 0 (len 4)', 'listen TCP_NOTSENT_LOWAT: 0 (len 4)', 'listen TCP_FASTOPEN: 0 (len 4)', 'listen TCP_THIN_LINEAR_TIMEOUTS: 0 (len 4)', 'listen TCP_TX_DELAY: 0 (len 4)', 'listen IP_TOS: 0 (len 4)', 'listen IP_TTL: 64 (len 4)', 'listen IP_MTU_DISCOVER: 1 (len 4)', 'listen IP_MTU: ENOTCONN', 'listen IP_RECVERR: 0 (len 4)', 'listen IP_FREEBIND: 0 (len 4)', 'listen IP_TRANSPARENT: 0 (len 4)', 'listen IP_BIND_ADDRESS_NO_PORT: 0 (len 4)', 'listen TCP_CONGESTION: ok cubic', 'listen SO_LINGER: 0 0 len 8', 'conn SO_TYPE: 1 (len 4)', 'conn SO_PROTOCOL: 6 (len 4)', 'conn SO_DOMAIN: 2 (len 4)', 'conn SO_ACCEPTCONN: 0 (len 4)', 'conn SO_REUSEADDR: 0 (len 4)', 'conn SO_REUSEPORT: 0 (len 4)', 'conn SO_KEEPALIVE: 0 (len 4)', 'conn SO_OOBINLINE: 0 (len 4)', 'conn SO_DONTROUTE: 0 (len 4)', 'conn SO_BROADCAST: 0 (len 4)', 'conn SO_RCVLOWAT: 1 (len 4)', 'conn SO_SNDLOWAT: 1 (len 4)', 'conn SO_PRIORITY: 0 (len 4)', 'conn SO_MARK: 0 (len 4)', 'conn SO_TIMESTAMP: 0 (len 4)', 'conn SO_PASSCRED: EOPNOTSUPP', 'conn SO_ZEROCOPY: 0 (len 4)', 'conn SO_INCOMING_CPU: 0 (len 4)', 'conn SO_BUSY_POLL: 0 (len 4)', 'conn TCP_NODELAY: 0 (len 4)', 'conn TCP_MAXSEG: sane 1', 'conn TCP_CORK: 0 (len 4)', 'conn TCP_KEEPIDLE: 7200 (len 4)', 'conn TCP_KEEPINTVL: 75 (len 4)', 'conn TCP_KEEPCNT: 9 (len 4)', 'conn TCP_SYNCNT: 6 (len 4)', 'conn TCP_LINGER2: 60 (len 4)', 'conn TCP_DEFER_ACCEPT: 0 (len 4)', 'conn TCP_WINDOW_CLAMP: sane 1', 'conn TCP_QUICKACK: 1 (len 4)', 'conn TCP_USER_TIMEOUT: 0 (len 4)', 'conn TCP_NOTSENT_LOWAT: 0 (len 4)', 'conn TCP_FASTOPEN: 0 (len 4)', 'conn TCP_THIN_LINEAR_TIMEOUTS: 0 (len 4)', 'conn TCP_TX_DELAY: 0 (len 4)', 'conn IP_TOS: 0 (len 4)', 'conn IP_TTL: 64 (len 4)', 'conn IP_MTU_DISCOVER: 1 (len 4)', 'conn IP_MTU: 65535 (len 4)', 'conn IP_RECVERR: 0 (len 4)', 'conn IP_FREEBIND: 0 (len 4)', 'conn IP_TRANSPARENT: 0 (len 4)', 'conn IP_BIND_ADDRESS_NO_PORT: 0 (len 4)', 'conn TCP_CONGESTION: ok cubic', 'conn SO_LINGER: 0 0 len 8', 'set TCP_KEEPIDLE 30: ok, now 30', 'set TCP_KEEPIDLE 0: EINVAL, now 30', 'set TCP_KEEPIDLE 32768: EINVAL, now 30', 'set TCP_KEEPINTVL 5: ok, now 5', 'set TCP_KEEPCNT 127: ok, now 127', 'set TCP_KEEPCNT 128: EINVAL, now 127', 'set TCP_SYNCNT 2: ok, now 2', 'set TCP_SYNCNT 128: EINVAL, now 2', 'set TCP_MAXSEG 1000: ok, now 1000', 'set TCP_MAXSEG 10: EINVAL, now 1000', 'set TCP_QUICKACK 0: ok, now 0', 'set TCP_USER_TIMEOUT 5000: ok, now 5000', 'set TCP_USER_TIMEOUT -1: EINVAL, now 5000', 'set TCP_DEFER_ACCEPT 5: ok, now 7', 'set TCP_CORK 7: ok, now 1', 'set TCP_LINGER2 30: ok, now 30', 'set TCP_NOTSENT_LOWAT 4096: ok, now 4096', 'set TCP_WINDOW_CLAMP 100: ok, now 1152', 'set SO_KEEPALIVE 5: ok, now 1', 'set SO_RCVLOWAT -5: ok, now large 1', 'set SO_RCVLOWAT 100: ok, now 100', 'set SO_SNDLOWAT 100: ENOPROTOOPT, now 1', 'set SO_PRIORITY 6: ok, now 6', 'set SO_OOBINLINE 1: ok, now 1', 'set SO_BROADCAST 1: ok, now 1', 'set SO_TIMESTAMP 1: ok, now 1', 'set IP_TTL 0: EINVAL, now 64', 'set IP_TTL 200: ok, now 200', 'set IP_TTL -1: ok, now 64', 'set IP_TOS 16: ok, now 16', 'set IP_MTU_DISCOVER 2: ok, now 2', 'set IP_MTU_DISCOVER 9: EINVAL, now 2', 'set IP_FREEBIND 1: ok, now 1', 'set IP_BIND_ADDRESS_NO_PORT 1: ok, now 1', 'set SO_LINGER: 0', 'SO_LINGER now 1 5', 'set SO_LINGER short: EINVAL', 'set TCP_CONGESTION reno: ok, now reno len 16', 'set TCP_CONGESTION nosuch: ENOENT, now reno len 16', 'set TCP_CONGESTION cubic: ok, now cubic len 16', 'short getsockopt: ok', 'short getsockopt len 2', 'udp SO_TYPE: 2 (len 4)', 'udp SO_PROTOCOL: 17 (len 4)', 'udp SO_DOMAIN: 2 (len 4)', 'udp SO_ACCEPTCONN: 0 (len 4)', 'udp SO_REUSEADDR: 0 (len 4)', 'udp SO_REUSEPORT: 0 (len 4)', 'udp SO_KEEPALIVE: 0 (len 4)', 'udp SO_OOBINLINE: 0 (len 4)', 'udp SO_DONTROUTE: 0 (len 4)', 'udp SO_BROADCAST: 0 (len 4)', 'udp SO_RCVLOWAT: 1 (len 4)', 'udp SO_SNDLOWAT: 1 (len 4)', 'udp SO_PRIORITY: 0 (len 4)', 'udp SO_MARK: 0 (len 4)', 'udp SO_TIMESTAMP: 0 (len 4)', 'udp SO_PASSCRED: EOPNOTSUPP', 'udp SO_ZEROCOPY: 0 (len 4)', 'udp SO_INCOMING_CPU: -1 (len 4)', 'udp SO_BUSY_POLL: 0 (len 4)', 'udp TCP_NODELAY: EOPNOTSUPP', 'udp TCP_MAXSEG: EOPNOTSUPP', 'udp TCP_CORK: EOPNOTSUPP', 'udp TCP_KEEPIDLE: EOPNOTSUPP', 'udp TCP_KEEPINTVL: EOPNOTSUPP', 'udp TCP_KEEPCNT: EOPNOTSUPP', 'udp TCP_SYNCNT: EOPNOTSUPP', 'udp TCP_LINGER2: EOPNOTSUPP', 'udp TCP_DEFER_ACCEPT: EOPNOTSUPP', 'udp TCP_WINDOW_CLAMP: EOPNOTSUPP', 'udp TCP_QUICKACK: EOPNOTSUPP', 'udp TCP_USER_TIMEOUT: EOPNOTSUPP', 'udp TCP_NOTSENT_LOWAT: EOPNOTSUPP', 'udp TCP_FASTOPEN: EOPNOTSUPP', 'udp TCP_THIN_LINEAR_TIMEOUTS: EOPNOTSUPP', 'udp TCP_TX_DELAY: EOPNOTSUPP', 'udp IP_TOS: 0 (len 4)', 'udp IP_TTL: 64 (len 4)', 'udp IP_MTU_DISCOVER: 1 (len 4)', 'udp IP_MTU: ENOTCONN', 'udp IP_RECVERR: 0 (len 4)', 'udp IP_FREEBIND: 0 (len 4)', 'udp IP_TRANSPARENT: 0 (len 4)', 'udp IP_BIND_ADDRESS_NO_PORT: 0 (len 4)', 'udp TCP_CONGESTION: EOPNOTSUPP', 'udp SO_LINGER: 0 0 len 8', 'set TCP_NODELAY 1: EOPNOTSUPP, now -999', 'TEST PASS tcpopts'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("bigudp", "init=/tests/bigudp", ['lo mtu 65536', 'v4 1400: send 1400 recv 1400 same 1 frames 1', 'v4 1473: send 1473 recv 1473 same 1 frames 1', 'v4 3000: send 3000 recv 3000 same 1 frames 1', 'v4 16000: send 16000 recv 16000 same 1 frames 1', 'v4 65507: send 65507 recv 65507 same 1 frames 1', 'v4 65508: send -1 EMSGSIZE recv -1 same 0 frames 0', 'v6 1400: send 1400 recv 1400 same 1 frames 1', 'v6 1473: send 1473 recv 1473 same 1 frames 1', 'v6 3000: send 3000 recv 3000 same 1 frames 1', 'v6 16000: send 16000 recv 16000 same 1 frames 1', 'v6 65487: send 65487 recv 65487 same 1 frames 1', 'v6 65488: send 65488 recv 65488 same 1 frames 1', 'v6 65489: send 65489 recv 65489 same 1 frames 2', 'v6 65526: send 65526 recv 65526 same 1 frames 2', 'v6 65527: send 65527 recv 65527 same 1 frames 2', 'v6 65528: send -1 EMSGSIZE recv -1 same 0 frames 0', 'TEST PASS bigudp'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("mcast", "init=/tests/mcast", ['defaults: ttl 1 loop 1 all 1', 'if default: 0.0.0.0 len 4', 'ttl 300: -1 EINVAL', 'ttl -1: 0', 'ttl now 1', 'ttl byte 7: 0', 'ttl now 7', 'ttl len 0: -1 EINVAL', 'loop 5: 0', 'loop now 1', 'all 2: -1 EINVAL', 'tcp ttl: -1 EINVAL', 'tcp loop: 0', 'tcp join: -1 EPROTO', 'tcp if: -1 EINVAL', 'join unicast: -1 EINVAL', 'join short: -1 EINVAL', 'join no if: -1 ENODEV', 'join bad ifindex: -1 ENODEV', 'join bad addr: -1 ENODEV', 'join lo: 0', 'join again by addr: -1 EADDRINUSE', 'drop other: -1 EADDRNOTAVAIL', 'joined 19 more, then ENOBUFS', 'drop lo by addr: 0', 'drop again: -1 EADDRNOTAVAIL', 'mcast join group: 0', 'mcast join group again: -1 EADDRINUSE', 'mcast leave group: 0', 'mcast join short: -1 EINVAL', 'get add membership: -1 ENOPROTOOPT', 'if bad addr: -1 EADDRNOTAVAIL', 'if lo addr: 0', 'if now 127.0.0.1', 'if by index: 0', 'if now 0.0.0.0', 'A join: 0', 'E join: 0', 'send no if: -1 ENETUNREACH', 'no if: A=- B=- C=- D=- E=-', 'send: 2', 'group: A=m1@127.0.0.1 B=m1@127.0.0.1 C=- D=- E=-', 'send no loop: 2', 'no loop: A=m2@127.0.0.1 B=m2@127.0.0.1 C=- D=- E=-', 'send other group: 2', 'other group: A=- B=- C=- D=- E=-', 'send all-hosts: 2', 'all-hosts: A=m4@127.0.0.1 B=- C=- D=- E=-', 'connect group: 0', 'send connected: 2', 'connected: A=m5@127.0.0.1 B=m5@127.0.0.1 C=- D=- E=-', 'C join: 0', 'C member: A=m6@127.0.0.1 B=m6@127.0.0.1 C=m6@127.0.0.1 D=- E=-', 'left: A=- B=- C=- D=-', 'TEST PASS mcast'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=90)
    test("udp6mix", "init=/tests/udp6mix", ['udp mapped sendto v6: -1 EAFNOSUPPORT', 'udp mapped sendto big v6: -1 EAFNOSUPPORT', 'udp mapped sendto mapped: 1 ', 'udp v4 recv: 1 ', 'got y', 'udp mapped connect v6: -1 EAFNOSUPPORT', 'udp mapped connect mapped: 0 ', 'udp mapped send: 1 ', 'tcp mapped connect v6: -1 EAFNOSUPPORT', 'udp native sendto mapped: -1 ENETUNREACH', 'udp native connect mapped: -1 ENETUNREACH', 'tcp native connect mapped: -1 ENETUNREACH', 'TEST PASS udp6mix'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("lonet", "init=/tests/lonet", ['udp 127.0.0.2 <- any: bind ok/ok send 2 recv 2 from 127.0.0.1', 'udp 127.0.0.2 <- 127.0.0.3: bind ok/ok send 2 recv 2 from 127.0.0.3', 'udp 127.1.2.3 <- 127.0.0.1: bind ok/ok send 2 recv 2 from 127.0.0.1', 'udp 127.0.0.1 <- 127.255.255.254: bind ok/ok send 2 recv 2 from 127.255.255.254', 'tcp listen 127.0.0.2 connect 127.0.0.2: bind ok connect ok local 127.0.0.1 peer 127.0.0.2 data x', 'tcp listen 0.0.0.0 connect 127.4.5.6: bind ok connect ok local 127.0.0.1 peer 127.4.5.6 data x', 'tcp listen 127.0.0.1 connect 127.0.0.2: bind ok connect ECONNREFUSED', 'bind 128.0.0.1: EADDRNOTAVAIL', '40 addresses: bound 40 received 40', 'ping 127.0.0.2: reply from 127.0.0.2', 'TEST PASS lonet'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("rawnits", "init=/tests/rawnits", ['v4 send oob: -1 EOPNOTSUPP', 'v4 recv oob: -1 EOPNOTSUPP', 'v6 send oob: -1 EOPNOTSUPP', 'v6 recv oob: -1 EOPNOTSUPP', 'filter6 set full: 0', 'filter6 set 8: 0', 'filter6 set 0: 0', 'filter6 set 40: 0', 'filter6 get: 0', 'filter6 len 32 words 00000000 00000000 ffffffff ffffffff aaaaaaaa', 'filter6 get 4: 0', 'filter6 len 4', 'v6 port=proto: 1', 'v6 port other: -1 EINVAL', 'v6 port 300: -1 EINVAL', 'v6 raw hdrincl get: 0', 'v6 raw hdrincl 1', 'v6 raw send: 44', 'v6 raw short: -1 EINVAL', 'proto 254 got 4 abcd', 'v6 raw port 254: 44', 'proto 254 got 4 abcd', 'v4 send proto 255: 24', 'raw4 recv 24 proto 255 payload p255', 'set lo mtu: 0', 'hdrincl 2000 mtu 1000: -1 EMSGSIZE', 'hdrincl 1000 mtu 1000: 1000', 'hdrincl 1001 mtu 1000: -1 EMSGSIZE', 'no hdrincl 2000 mtu 1000: 2000', 'set lo mtu: 0', 'TEST PASS rawnits'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("ifmtu", "init=/tests/ifmtu", ['lo set 0: 0  now 0', 'lo set 67: 0  now 67', 'lo set 68: 0  now 68', 'lo set 1000: 0  now 1000', 'lo set 65535: 0  now 65535', 'lo set 65536: 0  now 65536', 'lo set 65537: 0  now 65537', 'lo set -1: -1 EINVAL now 65537', 'lo set 65536: 0  now 65536', 'nosuch: -1 ENODEV', 'unprivileged: -1 EPERM', 'TEST PASS ifmtu'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("iouringbg", "init=/tests/iouringbg", ['busy-poll: data 1 res 3', 'nanosleep: 0 slept>=300 1', 'after sleep: data 2 res 4', 'read other: 2', 'after read: data 3 res 1', 'register eventfd: 0', 'eventfd read: 8 value 1', 'after eventfd: data 4 res 5', 'epoll: -1 EINTR data 0', 'after epoll: data 5 res 2', 'poll: 1 revents 1 in time 1', 'after timeout: data 6 res -62', 'after child: data 8 res 2', 'pause: -1 EINTR usr1 1 waited 1', 'after pause: data 12 res 2', 'sigsuspend: -1 EINTR usr1 1 waited 1', 'after sigsuspend: data 13 res 2', 'coop busy-poll: data 10 res 2', 'coop after sleep 0: no completion', 'defer busy-poll: no completion', 'defer after sleep 0: no completion', 'defer after enter 0: data 11 res 2', 'TEST PASS iouringbg'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("sleeprestart", "init=/tests/sleeprestart", ['  rem sane 1', 'nanosleep SA_RESTART=0: -1 EINTR full 0', 'clock_nanosleep abs SA_RESTART=0: -1 EINTR full 0', 'poll SA_RESTART=0: -1 EINTR full 0', '  ppoll ts left sane 1', 'ppoll SA_RESTART=0: -1 EINTR full 0', '  select tv left sane 1', 'select SA_RESTART=0: -1 EINTR full 0', 'epoll_wait SA_RESTART=0: -1 EINTR full 0', 'read pipe SA_RESTART=0: -1 EINTR full 0', '  rem sane 1', 'nanosleep SA_RESTART=1: -1 EINTR full 0', 'clock_nanosleep abs SA_RESTART=1: -1 EINTR full 0', 'poll SA_RESTART=1: -1 EINTR full 0', '  ppoll ts left sane 1', 'ppoll SA_RESTART=1: -1 EINTR full 0', '  select tv left sane 1', 'select SA_RESTART=1: -1 EINTR full 0', 'epoll_wait SA_RESTART=1: -1 EINTR full 0', 'read pipe SA_RESTART=1: 1  full 1', 'nanosleep stop/cont: 0  full 1', 'clock_nanosleep abs stop/cont: 0  full 1', 'poll stop/cont: 0  full 1', '  ppoll ts left sane 1', 'ppoll stop/cont: 0  full 1', '  select tv left sane 1', 'select stop/cont: 0  full 1', 'epoll_wait stop/cont: -1 EINTR full 0', 'read pipe stop/cont: 1  full 1', 'select ready: 1 tv left <5s 1 >4s 1', 'select zero: 1 tv 0 0', 'select negative: -1 EINVAL', 'select negative usec: -1 EINVAL', 'select usec 2e6: 0  ~2s 1 tv 0 0', 'pselect nsec 1e9: -1 EINVAL', 'ppoll nsec 1e9: -1 EINVAL', 'ppoll negative: -1 EINVAL', 'ppoll timeout: 0 ts 0 0', 'select timeout: 0 tv 0 0', 'pselect6 ready: 1 ts left <5s 1 >4s 1', 'pselect6 zero: 1 ts 0 0', 'ppoll ready: 1 ts left <5s 1 >4s 1', 'TEST PASS sleeprestart'], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("renamepath", "init=/tests/renamepath", [
        'fd: /tmp/rp/d1/a',
        'map: /tmp/rp/d1/a',
        'fd after rename: /tmp/rp/d1/b',
        'map after rename: /tmp/rp/d1/b',
        'fd after dir rename: /tmp/rp/d2/b',
        'map after dir rename: /tmp/rp/d2/b',
        'fd after unlink of its name (other link remains): /tmp/rp/d2/b (deleted)',
        'map after unlink: /tmp/rp/d2/b (deleted)',
        'fd after last unlink: /tmp/rp/d2/b (deleted)',
        'map after last unlink: /tmp/rp/d2/b (deleted)',
        'cwd: getcwd /tmp/rp/w1/in',
        '  /proc/self/cwd: /tmp/rp/w1/in',
        'cwd after parent rename: getcwd /tmp/rp/w2/in',
        '  /proc/self/cwd: /tmp/rp/w2/in',
        'cwd after rmdir: getcwd ENOENT',
        '  /proc/self/cwd: /tmp/rp/w2/in (deleted)',
        'dir fd after rename: /tmp/rp/e2',
        'openat in renamed dir: /tmp/rp/e2/x',
        'fchdir after rename: getcwd /tmp/rp/f2',
        '  /proc/self/cwd: /tmp/rp/f2',
        'covered cwd after rmdir above: getcwd /tmp/rp/m/d',
        '  /proc/self/cwd: /tmp/rp/m/d',
        'covered fd after rename above: /tmp/rp/m/d',
        'fd after rename in new mntns: /tmp/rp/n2',
        'fd after rename in old mntns: /tmp/rp/n3',
        'fd after unlink: /tmp/rp/n3 (deleted)',
        'exe after rename: /tmp/rp/prog2',
        'exe after unlink: /tmp/rp/prog2 (deleted)',
        'TEST PASS renamepath',
    ], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60),
    test("fanout", "init=/tests/fanout", [
        'not running: -1 EINVAL',
        'no group: 0',
        'short optlen: -1 EINVAL',
        'bad type: -1 EINVAL',
        'rollover+flag: -1 EINVAL',
        'uniqueid with id: -1 EINVAL',
        'join lb 7: 0',
        'getsockopt: 0x10007',
        'again: -1 EALREADY',
        'again other: -1 EALREADY',
        'bind in group: -1 EINVAL',
        'type mismatch: -1 EINVAL',
        'flags mismatch: -1 EINVAL',
        'proto mismatch: -1 EINVAL',
        'dev mismatch: -1 EINVAL',
        'join b: 0',
        'join c: 0',
        'b getsockopt: 0x10007',
        'unique: 0',
        'unique id: 0',
        'unique 2: 0',
        'unique id 2: 0x1',
        'join unique id without flag: 0',
        'args max 2: 0',
        'args second: 0',
        'args third: -1 ENOSPC',
        'args other max: -1 EINVAL',
        'args max 0 joins: -1 ENOSPC',
        'args max too big: -1 EINVAL',
        'rollover stats (lb): -1 EINVAL',
        'fanout data on lb: -1 EINVAL',
        'lb: 1 2 0 1 2 0 1',
        'lb after close: 0 1 0 1 0',
        'hash same flow: one member yes',
        'rollover: 0 0 0 0',
        'rollover stats: 0',
        'stats len 24: 4 0 0',
        'qm: 0 0 0',
        'cbpf no prog: 0 0 0',
        'cbpf data: 0',
        'cbpf ret 1: 1 1 1',
        'cbpf ret 7: 1 1 1',
        'cbpf data short: -1 EINVAL',
        'cbpf ip proto: 2 2 2',
        'optlen 5: -1 EINVAL',
        'optlen 16: -1 EINVAL',
        'optlen 8: 0',
        'cpu pinned 0: 0 0 0',
        'rnd: each once yes',
        'eth_p_all: frames 2',
        'eth_p_all ignore outgoing: frames 1',
        'rcvbuf -1: 8388608',
        'rcvbuf 0: 2304',
        'rcvbuf 100: 2304',
        'rcvbuf 5000: 10000',
        'small rcvbuf, 3 frames: 1',
        'rollover flag: first some, second some',
        'TEST PASS fanout',
    ], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60),
    test("acct", "init=/tests/acct", ["events ok", "TEST PASS acct"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("uprobe", "init=/tests/uprobe", ["uretprobe: sig 4 exit -1", "uprobe: -1 errno 71", "rseq_slice_yield: -1 errno 38", "set_thread_area: -1 errno 38", "TEST PASS uprobe"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("stackgrow", "init=/tests/stackgrow", ["after 1 MiB: grew 1, end same 1, size >= 1 MiB: 1", "read into deep stack buffer: 1", "guard mapping: 1", "MAP_GROWSDOWN grew one page: 1", "TEST PASS stackgrow"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("archprctl", "init=/tests/archprctl", ["cpuid traps 1 code 128", "child: GET_CPUID 0 traps 1", "after exec: GET_CPUID 1", "TEST PASS archprctl"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=30)
    test("landlock", "init=/tests/landlock", ["args ok", "rules ok", "enforce ok", "TEST PASS landlock"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("inet6", "init=/tests/inet6", ["TEST PASS inet6"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio")
    test("net", "init=/tests/net", ["TEST PASS net"], initrd="build/rootfs-base.cpio")
    test("https", "init=/bin/sh -- /tests/https.sh", ["TEST PASS https"], initrd="build/rootfs-base.cpio",
         fixture="https")
    test("https-live", "init=/bin/sh -- /tests/https-live.sh", ["TEST PASS https-live"],
         initrd="build/rootfs-base.cpio", timeout=120, live=True)
    test("tty", "init=/tests/tty", ["TEST PASS tty"], initrd="build/rootfs-base.cpio",
         script=[("ready-vtime", "ab"), ("ready-queued", "xy")])
    test("zsh-interactive", "init=/bin/zsh -- -i", ["hi 42", "root@(none)", "tty-2", "AUDIT-RC-0", "FPATH-INTACT"],
         initrd="build/rootfs-base.cpio", script=[
             ("# ", "echo hi $((6*7))\r"),
             ("hi 42", "print -P '%n@%m'\r"),
             ("root@(none)", "stty -a | grep -q icanon && tty && echo tty-$((1+1))\r"),
             ("tty-2", "sleep 10\r"),
             ("sleep 10", "\x03"),
             # The completion stack: group-writable system directories make
             # compaudit flag them and compinit strip them from fpath, so
             # compdump goes "missing" and dotfile flows die half-loaded.
             # On a non-zero RC the audit's own output is printed: runner
             # environments differ in what lands in fpath (e.g. systemd/curl
             # populate vendor-completions), and a silent timeout would hide
             # which directory compaudit actually flagged.
             ("# ", "autoload -Uz compaudit; out=$(compaudit 2>&1); r=$?; echo AUDIT-RC-$r; [ $r -eq 0 ] || { echo AUDIT-DETAIL; print -r -- \"$out\"; print -r -- \"FPATH-COUNT-$#fpath\"; }\r"),
             ("AUDIT-RC-0", "autoload -Uz compinit; compinit -d /tmp/.zd >/dev/null 2>&1; r=STRIPPED; [[ ${fpath[(r)/usr/share/zsh/functions/Completion]} == /usr/share/zsh/functions/Completion ]] && r=INTACT; echo FPATH-$r\r"),
             ("FPATH-INTACT", "exit 0\r"),
         ])
    # Hermetic version of the dotfiles flow (local HTTPS fixture, pinned inputs).
    test("zsh-plugins", "init=/bin/sh -- /tests/zsh-plugins.sh", ["setup done", "PLUGIN-LOADED", "git:main ?0", "git:main ?1", "Z-42"],
         initrd="build/rootfs-base.cpio", fixture="https", script=[
             ("PLUGIN-LOADED", "true\r"),
             ("git:main ?0", "touch ~/repo/new\r"),
             ("git:main ?1", "echo Z-$((40+2))\r"),
             ("Z-42", "exit\r"),
         ])
    # Run these same scripts under Linux for the differential test.
    test("chsh", "init=/bin/sh -- /tests/chsh.sh", [
        "ABI root zsh bash zsh", "ABI denied chsh -s /bin/bash root rc=1",
        "ABI denied chsh -s /bin/cat rc=1",
        "ABI denied setpriv --no-new-privs chsh -s /bin/zsh rc=1",
        "ABI user bash zsh bash", "TEST PASS chsh",
    ], initrd="build/rootfs-base.cpio")
    test("account-tools", "init=/bin/sh -- /tests/account-tools.sh", [
        "ABI passwd alice:x:2001:2000:Test User:/home/alice:/bin/sh",
        "ABI home 750 2001 2000 .bash_logout .bashrc .profile ",
        "ABI skel 644 2001 2000 219",
        "ABI id uid=2001(alice) gid=2000(staff2) groups=2000(staff2)",
        "ABI shadow mode 600 1",
        "ABI hash $y$",
        "ABI status alice P 0 99999 7 -1",
        "ABI chage 1:90:5::21915:",
        "ABI locked L",
        "ABI unlocked P",
        "ABI groups staff2 extra",
        "ABI after gpasswd -d staff2",
        "ABI gecos Renamed User,42,,",
        "ABI su 2001 2000 2000 2002 ",
        "ABI su env /home/alice alice /bin/sh /home/alice ",
        "ABI newgrp 2002 2002 2000 ",
        "ABI user useradd 1",
        "ABI user groupadd 10",
        "ABI user chage 1",
        "ABI user passwd root 1",
        "ABI user chfn root 1",
        "ABI user su root 1",
        "ABI user newgrp root 1",
        "ABI user chpasswd 1",
        "ABI root intact 1",
        "ABI dup useradd 9",
        "ABI dup groupadd 9",
        "ABI bad usermod 6",
        "ABI pwck 2 grpck 0",
        "ABI groupmod extra2:x:2002:alice 1",
        "ABI userdel /etc/passwd:0 /etc/shadow:0 /etc/group:0 /etc/gshadow:0 nohome",
        "TEST PASS account-tools"
    ], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=120)
    test("gnu-tools", "init=/bin/sh -- /tests/gnu-tools.sh", [
        "ABI copy 640 2 16 1700000001", "ABI owner 1000 1001 640",
        "ABI hash ccb438ef4ddb61916f9f7c1dc74de0c7aa323b69dbda3b5c02c85d25d82c27d0  renamed/file",
        "ABI uid 1000", "TEST PASS gnu-tools",
    ], initrd="build/rootfs-base.cpio")
    test("sysctl", "init=/bin/sh -- /tests/sysctl.sh", [
        "ABI boot_id stable", "ABI uuid fresh", "ABI file-nr 3 1 1 1", "ABI user-ns 1",
        "ABI wrap 398 399 in-range", "ABI hostname rc=0 box1 box1", "ABI follow-open hi",
        "ABI sem rc=0 250 32000 32 128 rc=0 1 2 32 128",
        "Operation not permitted", "ABI last-pid-skip skipped", "ABI last-pid-zero not-init",
        "TEST PASS sysctl",
    ], initrd="build/rootfs-base.cpio", timeout=120)
    test("sys-tools", "init=/bin/sh -- /tests/sys-tools.sh", [
        "ABI findmnt tmpfs rw,relatime,size=1024k,mode=710,uid=12,gid=34,inode64",
        "ABI statf tmpfs 4096 4096 256 256", "ABI root 710 12 34",
        "ABI remount rc=0  rw,relatime,size=2048k,mode=710,uid=12,gid=34,inode64",
        "ABI bind tmpfs rw,relatime,size=2048k,mode=710,uid=12,gid=34,inode64",
        "ABI getconf 4096 100 64", "ABI proc-stat proc devpts", "TEST PASS sys-tools",
    ], initrd="build/rootfs-base.cpio", timeout=120)
    test("proc-tools", "init=/bin/sh -- /tests/proc-tools.sh", [
        "ABI nice 0 5 19 -20", "ABI renice 7 7",
        "SCHED_DEADLINE min/max priority\t: 0/0", "ABI usr1 rc=138",
        "ABI getconf 2097152 1024 65536", "ABI argmax-low 131072 131072 6291456",
        "ABI unshare-uts inner (none)", "ABI unshare-pid 1", "ABI unshare-ipc 1 0", "ABI setsid 1 -1",
        "TEST PASS proc-tools",
    ], initrd="build/rootfs-base.cpio", timeout=120)
    test("proc-files", "init=/bin/sh -- /tests/proc-files.sh", [
        "ABI cols uptime 2", "ABI cols stat 52", "ABI cols statm 7",
        "ABI keys io rchar wchar syscr syscw read_bytes write_bytes cancelled_write_bytes",
        "HugePages_Total HugePages_Free HugePages_Rsvd HugePages_Surp Hugepagesize Hugetlb DirectMap4k",
        "ABI head interrupts NMI: LOC: SPU: PMI: IWI: RTR: RES: CAL: TLB: TRM: THR: DFR: MCE: MCP: HYP: ERR: MIS: PIN: NPI: PIW: VPMI:",
        "ABI head softirqs HI: TIMER: NET_TX: NET_RX: BLOCK: IRQ_POLL: TASKLET: SCHED: HRTIMER: RCU:",
        "TEST PASS proc-files",
    ], initrd="build/rootfs-base.cpio", timeout=120)
    test("ramfs", "init=/bin/sh -- /tests/ramfs.sh", [
        "ABI listed 1", "ABI default 755 0 0 ramfs rw,relatime",
        "ABI statf ramfs 858458f6 4096 4096 0 0 0 0 0 255", "ABI userns 755 0 0", "TEST PASS ramfs",
    ], initrd="build/rootfs-base.cpio", timeout=120)
    test("proc-net", "init=/bin/sh -- /tests/proc-net.sh", [
        "ABI netstat-values 136 19 77", "ABI psched 000003e8 00000040 000f4240 3b9aca00",
        "ABI ptype Type Device      Function 0800          ip_rcv 0806          arp_rcv 86dd          ipv6_rcv",
        "TEST PASS proc-net",
    ], initrd="build/rootfs-base.cpio", timeout=120)
    test("sysnet", "init=/bin/sh -- /tests/sysnet.sh", [
        "ABI val core/somaxconn 4096", "ABI val ipv4/ip_local_port_range 32768|60999",
        "ABI range-one  rc=0  39000|40010", "ABI ping  rc=0  1|0", "ABI somaxconn",
        "TEST PASS sysnet",
    ], initrd="build/rootfs-base.cpio", timeout=120)
    test("locktools", "init=/bin/sh -- /tests/locktools.sh", ["free ok", "held", "busy rc 1", "timeout rc 1", "FLOCK WRITE 0 0 0", "nested shared ok", "nested ex rc 1", "FLOCK WRITE", "0", "TEST PASS locktools"], initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("acltools", "init=/bin/sh -- /tests/acltools.sh", ["setfacl ok", "enforce ok", "default ok", "copy ok", "TEST PASS acltools"],
         initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    test("captools", "init=/bin/sh -- /tests/captools.sh", ["getcap ok", "file caps ok", "ambient ok", "securebits ok", "TEST PASS captools"],
         initrd="build/rootfs-base.cpio", needs="build/rootfs-base.cpio", timeout=60)
    # Stop condition (live): the user's dotfiles under zsh (antigen, oh-my-zsh, powerlevel10k + gitstatusd).
    test("dotfiles", "init=/bin/sh -- /tests/dotfiles.sh", ["install done", "DOTFILES-42", "master"],
         initrd="build/rootfs-base.cpio", timeout=400, live=True, script=[
             ("Installing romkatv/powerlevel10k", "cd ~/.dotfiles\r"),
             ("master", "(( $+functions[prompt_vcs] && GITSTATUS_DAEMON_PID_POWERLEVEL9K > 0 )) && echo DOTFILES-$((40+2))\r"),
             ("DOTFILES-42", "exit\r"),
         ])
    # Phase 2 workloads (extra rootfs).
    X = "build/rootfs-extra.cpio"
    test("avx", "init=/bin/sh -- /tests/avx.sh", ["vector ok", "TEST PASS avx"], initrd=X, needs=X, timeout=180)
    test("workloads", "init=/bin/sh -- /tests/workloads.sh", ["timerfd True", "TEST PASS workloads"], initrd=X, needs=X, timeout=120)
    test("cgroup-tools", "init=/bin/sh -- /tests/cgroup.sh", ["pids ok", "membership ok", "accounting ok", "TEST PASS cgroup-tools"], initrd=X, needs=X, timeout=120)

    test("loopback", "init=/bin/sh -- /tests/loopback.sh", ["py LO-OK", "served-ok", "py6 v6 ::1", "ping ok", "TEST PASS loopback"], initrd=X, needs=X, timeout=120)
    test("events", "init=/bin/sh -- /tests/events.sh", ["asyncio ok", "tail ok", "tar ok", "pidfd ok", "TEST PASS events"], initrd=X, needs=X, timeout=120)
    test("users", "init=/bin/sh -- /tests/users.sh", ["dac ok", "git ok", "cc ok", "python ok", "TEST PASS users"], initrd=X, needs=X, timeout=180)
    test("ns-tools", "init=/bin/sh -- /tests/ns.sh", ["unshare ok", "nsenter ok", "sched ok", "userns ok", "pidns ok", "netns ok", "ip ok", "timens ok", "TEST PASS ns-tools"], initrd=X, needs=X, timeout=120)
    test("tools", "init=/bin/sh -- /tests/tools.sh", ["files ok", "kernel ok", "procs ok", "net ok", "TEST PASS tools"], initrd=X, needs=X, timeout=120)
    # Virtual terminals on the VGA text screen, typed on the PS/2 keyboard.
    test("vt", "console=tty0 console=ttyS0 init=/bin/sh -- /tests/vt.sh",
         ["escapes ok", "vim ok", "typed ok", "ctrl-c ok", "switch ok", "TEST PASS vt"], initrd=X, needs=X, timeout=90,
         script=[("vt ready", ("keys", "echo kb$((6*7))\n")),
                 ("typed ok", ("keys", "sleep 31\n")),
                 ("sleeping", ("keys", "<ctrl-c>")),
                 ("interrupted", ("keys", "echo int$?\n")),
                 ("ctrl-c ok", ("keys", "<alt-f2>"))])
    test("sysfs", "init=/bin/sh -- /tests/sysfs.sh", ["cpu ok", "block ok", "net ok", "TEST PASS sysfs"], initrd=X, needs=X, timeout=120, disks=[(64, "mkfs.ext3 -q -F $IMG", None)])
    # Skipped where the host has no gdb to put in the rootfs.
    test("gdb", "init=/bin/sh -- /tests/gdb.sh", ["breakpoints ok", "stepping ok", "watchpoints ok", "threads ok", "attach ok", "core ok", "TEST PASS gdb"], initrd=X, needs="/usr/bin/gdb", timeout=300)
    test("tcpdump", "init=/bin/sh -- /tests/tcpdump.sh", ['status 0', 'IP 127.0.0.1.40003 > 127.0.0.1.40002: UDP, length 3', 'IP 127.0.0.1.40003 > 127.0.0.1.40002: UDP, length 4', 'IP 127.0.0.1.40003 > 127.0.0.1.40002: UDP, length 100', '3 packets captured', '6 packets received by filter', '0 packets dropped by kernel', '00:00:00:00:00:00 > 00:00:00:00:00:00, ethertype IPv4 (0x0800), length 142: 127.0.0.1.40003 > 127.0.0.1.40002: UDP, length 100', 'reading from file cap.pcap, link-type EN10MB (Ethernet), snapshot length 262144', 'TEST PASS tcpdump'], initrd=X, needs="/usr/bin/tcpdump", timeout=120)
    test("sshd", "init=/bin/sh -- /tests/sshd.sh", ["ssh ok", "pty ok", "scp ok", "TEST PASS sshd"], initrd=X, needs="/usr/sbin/sshd", timeout=180)
    test("mountcli", "init=/bin/sh -- /tests/mountcli.sh", ["fsmount ok", "bind ok", "table ok", "move ok", "remount ok", "TEST PASS mountcli"], initrd=X, needs=X, timeout=120)
    test("prochidepid", "init=/bin/sh -- /tests/prochidepid.sh", ["TEST PASS prochidepid"], initrd=X, needs=X, timeout=180)
    test("container", "init=/bin/sh -- /tests/container.sh", ["pivot_root ok", "move ok", "TEST PASS container"], initrd=X, needs=X, timeout=120)
    test("clocktools", "init=/bin/sh -- /tests/clock.sh", ["date ok", "hwclock ok", "python ok", "TEST PASS clocktools"], initrd=X, needs=X, timeout=120)
    test("ipc", "init=/bin/sh -- /tests/ipc.sh", ["ipcs ok", "ipcrm ok", "python shm ok", "mqueue ok", "TEST PASS ipc"], initrd=X, needs=X, timeout=120)
    # ext2/3 on virtio-blk; the host checks every image with e2fsck afterwards.
    B = "build/rootfs-base.cpio"
    FSCK = "e2fsck -fn $IMG"
    def ext(name, mode, prep, size=256, ty="ext3", check=FSCK, boots=1):
        test(name, "init=/bin/sh -- /tests/ext.sh %s %s" % (mode, ty), ["TEST PASS ext-" + mode],
             initrd=B, timeout=180, disks=[(size, prep, check)], boots=boots)
    XA = " && debugfs -R 'ea_get -V /xattr-keep user.keep' $IMG 2>/dev/null | grep -qx persisted"
    # The ACL ext.sh sets, as ext4_acl on disk (u:nobody:r on a 600 file).
    XA += (" && debugfs -R 'ea_list /persist/aclf' $IMG 2>/dev/null | grep -q"
           " '01 00 00 00 01 00 06 00 02 00 04 00 fe ff 00 00 04 00 00 00 10 00 04 00 20 00 00 00'")
    ext("ext3", "basic", "mkfs.ext3 -q -F $IMG", boots=2,
        check=FSCK + " && debugfs -R 'cat /persist/small' $IMG 2>/dev/null | grep -qx again" + XA)
    ext("ext2-1k", "basic", "mkfs.ext2 -q -F -b 1024 $IMG", ty="ext2", boots=2, check=FSCK + XA)
    POP = ("d=$(mktemp -d) && mkdir $d/bigdir && for i in $(seq 0 2999); do echo $i > $d/bigdir/f$i; done"
           " && seq 1 500000 > $d/big && cp /bin/ls $d/ls && (cd $d && md5sum big ls bigdir/f7 > sums)"
           " && echo acl > $d/aclf && chmod 600 $d/aclf && setfacl -m u:65534:r $d/aclf")
    HX = (" && echo hi > $d/hx.src && debugfs -w -R \"write $d/hx.src hx\" $IMG"
          " && debugfs -w -R 'ea_set /hx user.inode small' $IMG"
          " && python3 -c \"print('B'*300, end='')\" > $d/v && debugfs -w -R \"ea_set -f $d/v /hx user.blockattr\" $IMG"
          " && debugfs -w -R \"write $d/hx.src hx2\" $IMG && debugfs -w -R 'ea_set /hx2 user.inode2 small2' $IMG")
    ext("ext3-host", "host", POP + " && mkfs.ext3 -q -F -d $d $IMG" + HX + " && rm -rf $d",
        check=FSCK + " && [ $(debugfs -R 'ls /bigdir' $IMG 2>/dev/null | grep -o 'new[0-9]*' | wc -l) = 500 ]"
        " && debugfs -R 'ea_get -V /hx user.added' $IMG 2>/dev/null | grep -qx lynux"
        " && ! debugfs -R 'ea_get /hx user.inode' $IMG 2>/dev/null | grep -q small"
        " && [ $(debugfs -R 'ea_get -V /hx user.blockattr' $IMG 2>/dev/null | wc -c) -ge 300 ]"
        " && debugfs -R 'ea_get -V /hx2 user.inode2' $IMG 2>/dev/null | grep -qx small2")
    ext("ext3-journal", "journal",
        "mkfs.ext3 -q -F $IMG && d=$(mktemp -d) && echo original-content > $d/o"
        " && debugfs -w -R \"write $d/o victim\" $IMG && b=$(debugfs -R 'bmap victim 0' $IMG)"
        " && printf 'replayed-content\\n' > $d/n && truncate -s 4096 $d/n"
        " && printf 'jo\\njw -b %s %s\\njc\\n' $b $d/n | debugfs -w -f - $IMG && rm -rf $d"
        " && dumpe2fs -h $IMG | grep -q needs_recovery", size=64)
    ext("ext3-mkfs", "mkfs", None)
    ext("ext4-ro", "ext4ro", POP + " && mkfs.ext4 -q -F -O bigalloc -d $d $IMG && rm -rf $d", ty="ext4")
    # ext4 read-write: default features (extents, 64bit, flex_bg, metadata_csum).
    E4 = FSCK + " && debugfs -R 'cat /persist/small' $IMG 2>/dev/null | grep -qx again" + XA
    ext("ext4", "basic", "mkfs.ext4 -q -F $IMG", ty="ext4", boots=2, check=E4)
    ext("ext4-1k", "basic", "mkfs.ext4 -q -F -b 1024 $IMG", ty="ext4", boots=2, check=E4)
    ext("ext4-edge", "ext4edge",
        "mkfs.ext4 -q -F $IMG && d=$(mktemp -d) && head -c 4096 /dev/zero | tr '\\0' A > $d/a"
        " && debugfs -w -R \"write $d/a pre\" $IMG && debugfs -w -R 'fallocate /pre 1 1' $IMG && rm -rf $d",
        size=64, ty="ext4", boots=2,
        check=FSCK + " && ! debugfs -R 'ex /pre' $IMG 2>/dev/null | grep -q Uninit"
        # i_crtime as Lynux wrote it (debugfs: "crtime: 0x<sec>:<extra>").
        " && [ $(( $(debugfs -R 'stat /born' $IMG 2>/dev/null | sed -n 's/^ *crtime: \\(0x[0-9a-f]*\\):.*/\\1/p') ))"
        " = $(debugfs -R 'cat /born' $IMG 2>/dev/null) ]")
    # I/O errors injected mid-operation leave the image inconsistent: no fsck.
    ext("ext4-fail", "ext4fail", "mkfs.ext4 -q -F $IMG", size=16, ty="ext4", check="true")
    ext("ext4-host", "host", POP + " && mkfs.ext4 -q -F -d $d $IMG" + HX + " && rm -rf $d", ty="ext4",
        check=FSCK + " && [ $(debugfs -R 'ls /bigdir' $IMG 2>/dev/null | grep -o 'new[0-9]*' | wc -l) = 500 ]"
        " && debugfs -R 'ea_get -V /hx user.added' $IMG 2>/dev/null | grep -qx lynux")

    # The server image (tools/mkserver.sh) on ext4: its init, sshd, and
    # development work over SSH as the dev user. Where the host has a Rust
    # toolchain (as in CI), the image also carries one plus the Lynux source
    # with vendored crates, and the check builds Lynux inside the VM.
    RUST = bool(shutil.which("rustup"))
    test("server", "root=/dev/vda init=/sbin/lynux-init",
         ["lynux server ready", "ssh dev ok", "chsh dev ok", "node ok", "git ok"] +
         (["rust build ok"] if RUST else []) + ["TEST PASS server"],
         timeout=600, needs=X,
         disks=[(6144, "CLAUDE=none HOOKS=tests/server KEYS=/dev/null tools/mkserver.sh $IMG", FSCK)])
    # The same with the host's Claude Code, run against a mock API.
    test("server-claude", "root=/dev/vda init=/sbin/lynux-init",
         ["lynux server ready", "ssh dev ok", "chsh dev ok"] + (["rust build ok"] if RUST else []) +
         ["claude ok", "claude tui ok", "TEST PASS server"],
         timeout=600, needs=shutil.which("claude") or "/nonexistent/claude", fixture="anthropic",
         disks=[(6144, "HOOKS=tests/server KEYS=/dev/null tools/mkserver.sh $IMG", FSCK)])
    # Partitions: a GPT disk made on the host (vda2: ext4 at sector 67584),
    # and a blank one partitioned in the guest (MBR, logical, BLKRRPART).
    GPT = ("printf 'label: gpt\\nstart=2048,size=65536\\nstart=67584,size=131072\\n' | sfdisk -q $IMG"
           " && d=$(mktemp -d) && echo on-vda2 > $d/marker"
           " && mkfs.ext4 -q -F -E offset=34603008 -d $d $IMG 65536; r=$?; rm -rf $d; exit $r")
    test("parts", "init=/bin/sh -- /tests/parts.sh", ["gpt ok", "mbr ok", "stats ok", "TEST PASS parts"],
         initrd=X, needs=X, timeout=120, disks=[(128, GPT, None), (64, None, None)])
    # Root filesystem on a GPT partition.
    test("partroot", "root=/dev/vda2 init=/bin/sh -- /tests/parts.sh root", ["TEST PASS partroot"],
         timeout=120, needs=B,
         disks=[(512, "printf 'label: gpt\\nstart=2048,size=65536\\nstart=67584\\n' | sfdisk -q $IMG"
                      " && mkfs.ext4 -q -F -E offset=34603008 -d build/rootfs-base $IMG 480000", None)])
    # Root filesystem on ext3 (image built from the base rootfs), two boots.
    test("diskroot", "root=/dev/vda init=/bin/sh -- /tests/diskroot.sh", ["TEST PASS diskroot"],
         timeout=120, needs=B, boots=2,
         disks=[(512, "mkfs.ext3 -q -F -d build/rootfs-base $IMG",
                 FSCK + " && debugfs -R 'cat /root/marker' $IMG 2>/dev/null | tr '\\n' ' ' | grep -qx 'boot1 boot2 '")])
    test("unix-py", "init=/bin/sh -- /tests/unix-py.sh", ["mp forkserver ok", "py-unix ok", "TEST PASS unix-py"],
         initrd=X, needs=X, timeout=120)
    test("pty-tools", "init=/bin/sh -- /tests/pty.sh", ["script ok", "python pty ok", "tmux ok", "TEST PASS pty-tools"],
         initrd=X, needs=X, timeout=120)
    test("strace", "init=/bin/sh -- /tests/strace.sh", ["TEST PASS strace"], initrd=X, needs=X, timeout=120)
    test("proctools", "init=/bin/sh -- /tests/proctools.sh", ["TEST PASS proctools"], initrd=X, needs=X, timeout=120)
    test("fullscreen", "init=/bin/sh -- /tests/fullscreen.sh", ["vim ok", "nano ok", "less ok", "htop ok", "TEST PASS fullscreen"],
         initrd=X, needs=X, timeout=120)
    test("devflow", "init=/bin/sh -- /tests/devflow.sh", ["git+make ok", "python unittest ok", "TEST PASS devflow"],
         initrd=X, needs=X, timeout=240, disks=[(256, "mkfs.ext4 -q -F $IMG", FSCK)])
