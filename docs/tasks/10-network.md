# 10 Networking

- [x] PCI config scan; legacy virtio-net (polled from the 1 kHz tick).
- [x] smoltcp TCP/IP; static slirp config 10.0.2.15/24, gw 10.0.2.2, DNS 10.0.2.3.
- [x] AF_INET TCP (blocking/nonblocking connect, listen/accept, SO_ERROR, shutdown) and UDP (connect, sendto/recvfrom).
- [x] socket syscalls incl. sendmsg/recvmsg/sendmmsg/recvmmsg, get/setsockopt.
- [x] AF_UNIX socketpair; named AF_UNIX connect fails cleanly (ENOENT/ECONNREFUSED).
- [x] Test `net`: socketpair, glibc DNS, HTTP HEAD, ECONNREFUSED.
- [ ] IPv6, loopback interface, named AF_UNIX listeners (not needed yet).
- [x] ICMP datagram (ping) sockets, IPv4 and IPv6, open to every group (as
  distributions set `ping_group_range`). Only echo requests may be sent;
  the kernel sets their identifier, and only replies to it (and to the
  bound address) are received. Built on the stack's raw IP sockets: the
  source is the bound address or the route's, and IP_RECVTTL /
  IPV6_RECVHOPLIMIT report the received hop limit. The stack answers echo
  requests. No raw sockets for users.
- [x] Local addresses are announced to the stack's neighbor cache (looped
  ARP replies and neighbor advertisements, refreshed every 30 s). smoltcp's
  one-request-per-second ARP limit no longer delays the first packet to a
  second address by 1 s.
- Tests: `ping` (C; also passes on real Linux), `loopback` (iputils ping to
  127.0.0.1, 10.0.2.2 and ::1, and as uid 1000).
