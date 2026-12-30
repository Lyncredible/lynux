# 114: Option and ioctl sweeps against Linux

`tools/sweep/run.sh` runs a program that tries every number of an
interface on Linux 7.0 and on Lynux, and diffs the output:

    tools/sweep/run.sh tools/sweep/getopt-ioctl.c '^(opt|ioctl) '
    tools/sweep/run.sh tools/sweep/setopt.c '^set '

Baseline (main at 1cf8fed; cells are socket type x level x name, or file
type x command):

| Sweep | Linux answers | Lynux succeeds, Linux: no such option | Missing | Other differences |
|---|---|---|---|---|
| getsockopt | 4450 | 1885 | 872 | 2694 |
| setsockopt | 1533 | 1180 | 6 | 1219 |
| ioctl | 196 | 1 | 150 | 5 |

- [x] getsockopt and setsockopt of an unknown name or level succeeded (value
  0) on TCP, UDP and unix sockets. They fail now: ENOPROTOOPT, or
  EOPNOTSUPP for a level of another protocol (net/optnames.rs; test
  `optnames`, Linux output).
- [x] NETLINK_LIST_MEMBERSHIPS is empty until groups are first joined or left,
  then tells its whole length and copies whole words; IPV6_FLOWLABEL_MGR reads
  check the request's action; IP_MSFILTER reads work on raw IPv4 sockets.
  Test `optfix` matches Linux.
- [x] Every IP, IPv6 and UDP option takes, refuses and keeps what Linux's does, on
  each kind of socket (`net/ipopts.rs`, test `ipsweep`, matches Linux).
- [ ] IPV6_ADDRFORM doesn't convert a socket with an IPv4-mapped peer; accepted
  connections don't take the listener's kept options.
- [ ] Of those, kept without effect: IP_OPTIONS, IP_MINTTL, IP_UNICAST_IF,
  IP_LOCAL_PORT_RANGE, IP_RECVFRAGSIZE, IP_CHECKSUM, IPV6_2292*, sticky
  headers, IPV6_ADDR_PREFERENCES, UDP_NO_CHECK6_*.
- [x] UDP_SEGMENT makes several datagrams of one send, and UDP_GRO receives them
  as one (tests `udpgso`, `gsomtu`, `gsomore`, match Linux). Datagrams from the
  wire aren't put together.
- [x] SOL_SOCKET options are checked and kept for every kind of socket
  (`net/sockopt.rs`). Tests: `sockopts`, `sockvals` (match Linux).
- [x] On unix sockets SO_PEERGROUPS, SO_PEERPIDFD, SO_PASSPIDFD,
  SO_PASSRIGHTS, SO_INQ and SO_PEEK_OFF work, and SO_PASSCRED on netlink
  ones. Test: `unixopts` (matches Linux).
- [x] net.core.{r,w}mem_{default,max} set the buffer sizes and their limits;
  shutdown of unix sockets reaches the peer both ways. Test: `sockbuf`
  (matches Linux).
- [x] TCP data left unread when both sides have closed can be read for as long as
  the socket is open, not only until its TIME-WAIT ends (test `tcpunread`).
- [x] A UDP socket's own shutdown; unix sockets closed with data unread give
  ECONNRESET once. Test: `sockshut` (matches Linux).
- [x] SO_BINDTODEVICE: a socket receives only by its device, and sockets on
  different ones share a port. Among several the best is found in the order
  of Linux's lists (SO_REUSEPORT). Test: `devrx` (matches Linux).
- [ ] Still without their effect: buffer sizes (but packet sockets'), SO_TXTIME, SO_MAX_PACING_RATE,
  SO_TIMESTAMPING's transmit times, SO_RCVMARK and SO_RCVPRIORITY on raw and
  packet sockets, SO_PEEK_OFF over multicast; SO_MEMINFO counts no memory
  in use.
- [x] SO_PEEK_OFF, SO_RCVMARK, SO_RCVPRIORITY, SO_TIMESTAMPING's receive
  times, IP_TOS's priority; TCP data after SHUT_RD. Test: `sockfx` (matches
  Linux).
- [x] SO_BROADCAST and SO_DONTROUTE; broadcasts reach every matching IPv4 socket
  of this host (test `bcast`). A datagram goes to the best matching socket
  on its port, not the first (test `udpwho`). Both match Linux.
- [x] SO_REUSEPORT: one user's sockets share a port, by hash or as a filter
  (SO_ATTACH_REUSEPORT_CBPF, _EBPF) says; a connection goes to the best
  matching listener. Test `reuseport` matches Linux.
- [ ] SO_REUSEPORT: BPF_PROG_TYPE_SK_REUSEPORT, and handing a closed
  listener's connections on (net.ipv4.tcp_migrate_req).
- [ ] Dual-stack sockets don't hear IPv4 multicast, nor broadcasts an IPv4
  socket took.
- [x] ifconfig's ioctls (SIOCSIFADDR, NETMASK, BRDADDR, DSTADDR, aliases);
  addresses keep Linux's order, labels, scope and peer (`net/addr.rs`, test
  `ifaddr` matches Linux).
- [x] IPv4 routes (`net/fib.rs`): netlink and SIOCADDRT/SIOCDELRT, metrics,
  scopes, refusing types, other tables (see policy rules), and
  what goes with an address or interface. Tests `routes`, `readdr`,
  `rtioctl` match Linux.
- [x] Addresses over netlink: what adding, replacing and deleting match,
  lifetimes, metrics, origins, IPv6 peers. Test `nladdr` matches Linux.
- [x] Packets from the wire from or to a loopback address, or from one of
  this host's own, are dropped; IPv6 ones from an IPv4-mapped address, too.
  In-kernel test `martian`.
- [x] IPv6 link-local addresses and duplicate address detection
  (`net/addrconf.rs`), with conf's `disable_ipv6`, `accept_dad`,
  `dad_transmits` and `addr_gen_mode`. Test `addrconf` matches Linux,
  in-kernel test `dad`.
- [x] Router solicitations and advertisements (`net/ra.rs`): default routes,
  prefixes and their addresses, expiry, a router's subnet anycast addresses.
  Test `radv` matches Linux, in-kernel test `dad` has crafted ones.
  At most 64 routes come from them.
- [ ] No IFA_F_MCAUTOJOIN, optimistic, stable-privacy or temporary addresses;
  an address that fails the check doesn't disable IPv6 (`accept_dad` 2).
  Advertisements: route information and RDNSS are ignored, the hop limit and
  MTU are shown but not used, a dead router isn't avoided; `anycast6` is
  empty and anycast addresses take no packets.
- [x] Notifications (`net/rtnotify.rs`): links, addresses and routes, by bind
  or NETLINK_ADD_MEMBERSHIP; NETLINK_PKTINFO, overruns. Test `rtmon` matches
  Linux.
- [x] An address stays local while its interface is down, and all of lo's
  subnets are. Test `downlocal` matches Linux.
- [x] Interface flags: all that Linux lets change, by ioctl and netlink;
  promiscuity counts with packet socket memberships. Test `ifflags` matches
  Linux.
- [x] NETLINK_CAP_ACK, EXT_ACK (texts, offsets, policies), GET_STRICT_CHK
  and its dump filters, NLM_F_ECHO, RTM_F_FIB_MATCH (`net/nlcheck.rs`). Test
  `nlopts` matches Linux.
- [ ] NETLINK_BROADCAST_ERROR and LISTEN_ALL_NSID are kept, not acted on.
  IPv6 routes by source are refused; bulk deletes aren't known for any
  type.
- [x] Route lookups with RTA_IIF (`net/inroute.rs`), a mark and a TOS. Test
  `rtlookup` matches Linux.
- [x] Policy rules (`net/rules.rs`): adding, removing, listing and telling of
  them, and route lookups over netlink by them. Test `iprule` matches Linux.
- [x] What is sent follows policy rules: once they change the stack has a copy
  of them and the routes (`rules::Policy`). fchown on a socket changes the
  user it sends as. Test `ruletx` matches Linux (LYNUX_REF_NIC=1).
- [ ] Policy rules: SO_DONTROUTE and the device multicast leaves by ignore
  them; a lookup may scan
  every table for each rule with interrupts off; a dump of all families may
  give ENOBUFS when several are nearly full; the IPv6 flow label isn't sent.
- [x] IPv6 routes (`net/fib6.rs`): netlink and the ioctls, all tables,
  gateways, types that refuse, preferred sources, notifications. Test
  `routes6` (Linux's output with a NIC, LYNUX_REF_NIC=1).
- [x] IPv6 scope ids: bind and connect take the interface from one, sends go
  by it. Test `scope6` (with a NIC).
- [x] Link-local senders and peers have a scope id (`net/scope.rs`), and an
  IPv6 socket's SIOCSIFADDR and SIOCDIFADDR take a struct in6_ifreq. Test
  `inet6io` (with a NIC); `fib6max`: Lynux's limits on routes.
- [x] Routes with several next hops and with metrics, IPv6 routes' lifetimes
  and preference. Test `rtattr` matches Linux.
- [ ] A multipath route's hop is chosen by the destination alone (Linux: also
  the source), even if its router doesn't answer. Metrics are kept and
  told, but the MTU, hop limit, windows and so on aren't used.
  A socket bound to a device may be given a hop on another, and its packet
  dropped, if the route has hops on both.
- [ ] IPv6 routes: packets that a route on lo refuses get no ICMP error; a peer's own route
  is missing. At most 1024 routes; a dump of all families can overrun a
  netlink socket's queue (ENOBUFS).
- [ ] IPv4 routes: what Linux receives by a local route in the main
  table is dropped. A custom broadcast address isn't one to smoltcp.
  At most 2048 routes.
- [x] IPv4 routes with a TOS and ones that throw, for what is sent; IP_TTL,
  IP_TOS, IPV6_UNICAST_HOPS, IPV6_TCLASS and SO_BINDTODEVICE on raw and ping
  sockets. Test `tostx` matches Linux (LYNUX_REF_NIC=1).
- [x] Neighbours that don't answer: asked for three times, their packets wait
  apart from others, then EHOSTUNREACH; ICMP errors end a TCP connect. Test
  `nohost` matches Linux (LYNUX_REF_NIC=1). All that wait together get 4 MB
  (Linux: what the sockets' send buffers allow).
- [x] ICMP errors about a connected TCP socket: kept until something is
  acknowledged, for SO_ERROR or a timeout; reported at once with IP_RECVERR.
  Test `tcpicmp` matches Linux. They don't shorten the wait to send again.
- [x] ICMP errors for raw and ping sockets: pending and in the error queue.
  Test `rawerr` matches Linux.
- [ ] A UDP socket whose own address was removed still sends from it (Linux:
  EINVAL).
- [x] Control messages on raw and ping sockets, received (packet info, TTL,
  TOS, flow information, original destination) and sent. Test `rawcmsg`
  matches Linux. Raw sockets read the IP header as it came; echo replies have
  the request's TOS.
- [ ] IP and IPv6 options on raw sockets have no effect.
- [x] UDP sockets tell IPV6_FLOWINFO (the traffic class and flow label as
  they came, when not zero), IPV6_2292PKTINFO and IPV6_2292HOPLIMIT, in
  Linux's order. Test `udpflow` matches Linux (its automatic flow labels
  off).
- [ ] No flow label goes out: neither automatic ones (net.ipv6.auto_flowlabels)
  nor those asked for with IPV6_FLOWINFO_SEND; multicast datagrams carry no
  IPV6_FLOWINFO; no socket tells IP options, extension headers or fragment
  sizes, nor UDP IP_CHECKSUM (none on lo in Linux either).
- [x] TCP_INFO, from counts smoltcp keeps (`net/tcpinfo.rs`). Test: `tcpinfo`
  (matches Linux).
- [x] TCP connect called again, disconnects (connect to AF_UNSPEC), shutdown
  at each stage; a SYN to a full accept queue is dropped. Test `reconnect`.
- [x] IPv4 and IPv6 sockets side by side: which binds clash, IPV6_V6ONLY,
  IPv4-mapped addresses. Test `families`.
- [ ] TCP itself differs in what it shows: windows scaled by 3
  (Linux 8), a minimum timeout of 1 s (200 ms). Not kept: the slow start
  threshold, pacing, busy and limited times.
- [x] Every TCP option takes, refuses and keeps what Linux's does (test
  `tcpsweep`); TCP_INQ works (`tcpinq`). Both match Linux 7.0.
- [ ] Of those, repair mode (EPERM), MD5 and AO keys (ENOPROTOOPT), TLS (ENOENT) and
  zero-copy receives (EINVAL) are refused; TCP_FASTOPEN*, TCP_SAVE_SYN,
  TCP_TX_DELAY, TCP_NOTSENT_LOWAT and thin streams are kept without effect.
- [ ] ioctls: FIGETBSZ, FIOQSIZE, FS_IOC_GETVERSION, FS_IOC_FIEMAP's
  EOPNOTSUPP, the filesystem UUID; every ioctl on an O_PATH descriptor is
  EBADF (FIOCLEX too); epoll and urandom give EINVAL for unknown ones;
  RNDGETENTCNT; ttys lack TCGETA, TIOCGPKT's family and TIOCGSERIAL-style
  queries (see the diff).

Socket queue ioctls (FIONREAD, SIOCOUTQ, ...) are in task 100.
- [x] ICMP errors reach UDP sockets: the pending error, and
  IP_RECVERR/IPV6_RECVERR's error queue (`udperr`).
- [x] Datagrams longer than the device takes: IP_MTU_DISCOVER, IPV6_DONTFRAG
  and IP_MTU on UDP, raw and ping sockets. Test `udpmtu` matches Linux. No
  path MTU is learnt from ICMP errors or taken from a route's metrics.
- [x] An ICMP error finds its socket past the IPv6 extension headers of the
  packet it quotes, and by SO_BINDTODEVICE. Test `icmpdev` matches Linux.
- [x] An echo reply goes to the newest ping socket with its identifier
  that is bound to no address or the one it came to (ping_lookup); ping
  sockets share identifiers, as made with SO_REUSEADDR. Test `pingident`
  matches Linux.
- [ ] Ping sockets: the source a connect picked doesn't narrow which
  replies they take (Linux sets rcv_saddr), and ICMP errors pick the newest
  socket by inode, not by when it took the identifier.
- [x] A TCP connection whose local address is removed goes on once it is back; what
  it received can be read meanwhile (test `tcpaddr`).
- [x] Connecting or sending from an IPv4 address that is gone is ENETUNREACH; from
  an IPv6 one it is tried (test `goneaddr`).
- [x] The same for datagrams to groups and broadcast addresses, and by a given
  interface; which source they get otherwise (test `gonesend`).
- [ ] What is resent while the address is gone counts in TCP_INFO, and giving up
  is ETIMEDOUT; Linux likely counts none and gives the route's error.
- [x] Packet socket options PACKET_COPY_THRESH, PACKET_TX_HAS_OFF,
  PACKET_QDISC_BYPASS (kept), and PACKET_VNET_HDR(_SZ): a virtio_net_hdr
  before each frame both ways, marking loopback checksums left to do; a
  sent header's checksum is done at once. A frame from a packet socket keeps
  its checksum state on loopback (none, or the header's). Test `vnethdr`
  matches Linux. The getsockopt and setsockopt sweeps (Dec 28) differ from
  Linux only in values that change from run to run, TCP_REPAIR (EPERM here),
  IP_MSFILTER on raw sockets, IPv6 option 32 and NETLINK_LIST_MEMBERSHIPS's
  length.
- [x] PACKET_VNET_HDR and PACKET_VNET_HDR_SZ on V1 and V2 receive rings.
  `vnethdr` compares offsets, captured length and checksum metadata with Linux.
  A 64-byte frame publishes the offsets with zero captured bytes.
- [x] V3 receive blocks include virtio headers in the packet stride. The
  `vnethdr` test checks both header sizes against Linux after block retirement.
- [ ] PACKET_TX_RING (EINVAL for a short request, else ENOPROTOOPT); a header
  asking for GSO (EINVAL). A checksum left partial (loopback TCP and
  UDP, or a sent header's) holds the finished sum here, only the
  pseudo-header's on Linux.
