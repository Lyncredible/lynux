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
- [ ] 127.0.0.2 and the rest of 127/8 as local addresses (smoltcp only
  takes configured addresses).
- [x] /proc/net/raw and raw6 (the first column is the protocol; Linux's
  is a per-boot hashed bucket).
- [ ] IP options (IP_OPTIONS), IPV6_HDRINCL.
- Tests: `rawip`, `procraw` (Linux output).
