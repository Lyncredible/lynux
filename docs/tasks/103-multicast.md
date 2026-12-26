# 103. IPv4 multicast on UDP sockets

Was: IP_MULTICAST_* and IP_ADD_MEMBERSHIP returned ENOPROTOOPT, binding
or sending to a 224.0.0.0/4 address failed, and smoltcp (built without
its multicast feature) dropped any multicast datagram it received.

Lynux now handles IPv4 multicast for UDP itself (`kernel/src/net/mcast.rs`),
beside smoltcp: each AF_INET UDP socket keeps its multicast options,
memberships and a queue of received multicast datagrams.

- [x] Options: IP_MULTICAST_TTL (default 1; -1 resets; 0..255, one byte
  accepted), IP_MULTICAST_LOOP (default 1), IP_MULTICAST_ALL (default 1;
  only 0 or 1), IP_MULTICAST_IF (in_addr, ip_mreq or ip_mreqn; an
  address that is not on an up interface gives EADDRNOTAVAIL; getsockopt
  returns the 4-byte interface address). TCP sockets: TTL gives EINVAL,
  LOOP is accepted, membership gives EPROTO, as on Linux.
- [x] Membership: IP_ADD/DROP_MEMBERSHIP (ip_mreq or ip_mreqn) and
  MCAST_JOIN/LEAVE_GROUP (group_req). Errors as on Linux: a unicast group
  EINVAL, no usable interface ENODEV, a second join EADDRINUSE, leaving a
  group not joined EADDRNOTAVAIL, the 21st membership ENOBUFS
  (igmp_max_memberships 20). getsockopt of the membership options gives
  ENOPROTOOPT.
- [x] Delivery: a multicast datagram goes to every UDP socket in the
  namespace bound to its port (wildcard or the group address), filtered
  by the connected peer and by membership on the receiving interface,
  unless IP_MULTICAST_ALL is on (Linux's default: any socket on the port
  gets it once some socket in the namespace has joined the group on that
  interface). 224.0.0.1 always matches. poll, FIONREAD, MSG_PEEK and MSG_TRUNC see the queue.
- [x] Sending: sendto or connect to a group picks the interface from
  IP_MULTICAST_IF, else from the route; with no route, ENETUNREACH. On
  lo, the datagram loops to local members; on eth0 it goes out with the
  multicast TTL, and to local members too unless IP_MULTICAST_LOOP is off.
- [x] Checked against the Linux reference (Ubuntu 7.0.0-44-generic): the
  `mcast` test prints the same 55 lines on both kernels. It runs in a new
  network namespace, where lo is the only interface. Test: `mcast`
- [ ] No IGMP reports or queries on the wire.
- [x] IPv4 source filters: IP_{ADD,DROP}_SOURCE_MEMBERSHIP,
  IP_{BLOCK,UNBLOCK}_SOURCE, IP_MSFILTER and the MCAST_ forms (test
  `mcsrc` matches Linux), listed in /proc/net/mcfilter.
- [ ] IPv6 source filters, and the IPv4 ones on AF_INET6 sockets.
- [ ] Fragmented IPv4 multicast (over 1472 bytes on eth0) is dropped.
- [x] IPv6 multicast options as Linux's ipv6_setsockopt: IPV6_MULTICAST_
  HOPS (default 1; -1..255), LOOP (0 or 1), IF (an existing ifindex, else
  ENODEV), ALL (default 1); TCP gives ENOPROTOOPT for HOPS and IF.
  IPV6_JOIN/LEAVE_GROUP and MCAST_JOIN/LEAVE_GROUP as ipv6_sock_mc_join/
  drop (non-multicast EINVAL, no interface ENODEV, twice EADDRINUSE, not
  joined EADDRNOTAVAIL, ENOMEM past optmem_max; IPV6_JOIN on TCP EPROTO,
  group_req not AF_INET6 EADDRNOTAVAIL). Memberships are listed in
  /proc/net/igmp6 (newest group first, with users) and dev_mcast. IPv6-
  level options on an AF_INET socket give ENOPROTOOPT (get: EOPNOTSUPP).
  Test `mcast6`, output as Linux 7.0's.
- [x] IPv6 groups for UDP, raw and ping sockets: what is sent out of eth0
  loops back to those that hear it, with their own copies, and this host
  answers echo requests to its groups; dual-stack sockets hear IPv4 groups
  and broadcasts, and send to them. Test `mcv6`, output as Linux 7.0's.
  Received from outside the VM: compared by hand only (QEMU's `-netdev
  dgram`).
- [x] IPv4 groups and broadcasts on raw and ping sockets: options, delivery
  and loopback as Linux's; icmp_echo_ignore_all, _broadcasts and IPv6's
  echo_ignore_all, _multicast are honoured (test mcraw4).
- [x] Raw sockets hear UDP to a group or broadcast address, and packet
  sockets see it on lo: copies for this host are whole packets.
- [ ] No MLD is sent.
- [ ] UDP to an IPv6 group behind extension headers goes to one socket.
