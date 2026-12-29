# 10 Networking

- [x] PCI config scan; legacy virtio-net (polled from the 1 kHz tick).
- [x] smoltcp TCP/IP; static slirp config 10.0.2.15/24, gw 10.0.2.2, DNS 10.0.2.3.
- [x] AF_INET TCP (blocking/nonblocking connect, listen/accept, SO_ERROR, shutdown) and UDP (connect, sendto/recvfrom).
- [x] socket syscalls incl. sendmsg/recvmsg/sendmmsg/recvmmsg, get/setsockopt.
- [x] AF_UNIX socketpair; named AF_UNIX connect fails cleanly (ENOENT/ECONNREFUSED).
- [x] Test `net`: socketpair, glibc DNS, HTTP HEAD, ECONNREFUSED.
- [x] IPv6, the loopback interface and named AF_UNIX listeners (later tasks).
- [x] ICMP datagram (ping) sockets, IPv4 and IPv6, open to every group (as
  distributions set `ping_group_range`). Only echo requests may be sent;
  the kernel sets their identifier, and only replies to it (and to the
  bound address) are received. Built on the stack's raw IP sockets: the
  source is the bound address or the route's, and IP_RECVTTL /
  IPV6_RECVHOPLIMIT report the received hop limit. The stack answers echo
  requests. No raw sockets for users.
- [x] The neighbour table (`net/neigh.rs`, smoltcp's `iface/neighbor.rs`):
  Linux's states and timers, RTM_*NEIGH with notifications, SIOCSARP and its
  like, /proc/net/arp. Tests: `neigh` (matches Linux, LYNUX_REF_NIC=1),
  `iptools` (`ip neigh`, `arp`).
- [x] The tables' settings: `/proc/sys/net/*/neigh`, RTM_*NEIGHTBL
  (`ip ntable`). Test `neighconf` matches Linux (LYNUX_REF_NIC=1). The
  table's statistics are zeros; `anycast_delay` and `proxy_*` are only kept.
- [ ] A bridge's fdb; the entries Linux makes for packets through lo and to groups; proxy entries
  are only kept.
- Tests: `ping` (C; also passes on real Linux), `loopback` (iputils ping to
  127.0.0.1, 10.0.2.2 and ::1, and as uid 1000).

/proc/net files as Linux 7.0 (`tests/scripts/proc-net.sh`, compared by
`make test-abi`):
- [x] netstat (TcpExt, IpExt, MPTcpExt keys; IpExt octets), snmp6,
  softnet_stat, psched, ptype, arp, and the udplite(6), icmp(6) and
  rt_cache headers.
- [x] ping sockets in icmp(6): the sockets bound to an identifier, as
  udp's lines (`procicmp`), and counted in /proc/net/protocols. As on
  Linux, a disconnect gives back an identifier that bind didn't name, and a
  receive takes none. The slot is the bucket of the identifier alone
  (Linux mixes in a per-namespace value), and the receive queue counts the
  replies' bytes, not their buffers.
- [x] sockstat's "sockets: used" counts ping, raw and packet sockets too,
  RAW and RAW6 the raw sockets while hashed, and /proc/net/protocols counts
  RAW, RAWv6 and PACKET (`sockstatn`); netlink sockets count unbound too.
  TCP connections not yet accepted, and orphans but in FIN_WAIT2, count in
  "sockets: used", TCP inuse and alloc and /proc/net/protocols
  (`sockstattcp`); one reset before it is accepted leaves inuse. FIN_WAIT2
  orphans are always left out, as with Linux's default tcp_fin_timeout
  (Linux keeps them when the wait is over 60 s).
- [x] Connections not yet accepted are listed in /proc/net/tcp(6) and
  sock_diag dumps with inode 0 and the listener's owner (`proctcpq`). A
  lookup finds one before its listener, and SOCK_DESTROY resets it, with
  ECONNABORTED for the program that accepts it. Their diag replies have
  only the head (no tcp_info), and half-open handshakes aren't listed. One
  destroyed after its peer's FIN reads EOF, as on Linux, but its SO_ERROR
  stays 0 where Linux gives ECONNABORTED.
- [ ] The other /proc/net files tracked in task 112.
