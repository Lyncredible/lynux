# 94: Raw IP sockets

Was: socket(AF_INET[6], SOCK_RAW, ...) gave EPERM, even with CAP_NET_RAW.

- [x] CAP_NET_RAW (EPERM), protocol 0 EPROTONOSUPPORT, SO_TYPE/PROTOCOL,
  getsockname (port = protocol).
- [x] Receive: copies of every packet of the protocol (IPv4 with header,
  IPv6 without), to the bound address, from the connected peer; socket
  filters; ICMP_FILTER, ICMP6_FILTER.
- [x] Send: header built (TTL, DF), IP_HDRINCL (length, id, source,
  checksum filled), IPPROTO_RAW (send-only, header included), IPv6 with
  IPV6_CHECKSUM (2 and fixed for ICMPv6); EDESTADDRREQ, EINVAL,
  EAFNOSUPPORT, EMSGSIZE.
- [x] Inet sockets: options of other levels (e.g. SOL_RAW) give
  ENOPROTOOPT.
- [x] 127.0.0.2 and the rest of 127/8 as local addresses: a socket
  (inet, raw or ICMP) that binds, connects or sends to one holds it on
  the stack (smoltcp only takes configured addresses), announced by ARP
  from the driver; orphaned TCP keeps it until closed. smoltcp has 64
  address slots (SMOLTCP_IFACE_MAX_ADDR_COUNT); past that, EADDRNOTAVAIL
  rather than evicting one in use. Test: `lonet` (Linux output).
- [x] /proc/net/raw and raw6 (the first column is the protocol; Linux's
  is a per-boot hashed bucket).
- [x] MSG_OOB gives EOPNOTSUPP; IPPROTO_RAW sockets receive protocol
  255; short ICMP6_FILTER values replace the first bytes; IPv6 sin6_port
  names the protocol (EINVAL unless it's the socket's or the socket is
  IPPROTO_RAW); IPV6_HDRINCL (IPPROTO_RAW: the caller's IPv6 header);
  IP_HDRINCL and IPv6 header-included sends past the link MTU give
  EMSGSIZE. Test `rawnits` (Linux output).
- [x] SIOCSIFMTU, and netlink IFLA_MTU with the same limits (Linux
  dev_set_mtu): loopback any non-negative value, Ethernet 68 to 65535.
  Test `ifmtu` (lo; Linux output).
- [ ] IP options (IP_OPTIONS); SO_RCVBUF/SO_SNDBUF are fixed.
- Tests: `rawip`, `procraw` (Linux output).
