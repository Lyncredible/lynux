# 99. IP fragmentation; lo MTU 65536

Was: the stack's MTU was the wire's (1514-byte frames) and smoltcp was
built without fragmentation, so any UDP datagram over 1472 bytes (IPv4)
or 1452 (IPv6) was silently dropped, on lo and on the wire.

- [x] The stack's MTU is lo's (65535 + Ethernet header, so TCP's MSS
  keeps IPv4 lengths in 16 bits): loopback frames go whole (one 64 KiB
  UDP datagram, one frame on lo, as tcpdump shows on Linux).
- [ ] IPv6 UDP datagrams of 65488..65527 bytes: Linux fragments them on
  lo; smoltcp can't fragment IPv6, so they get EMSGSIZE.
- [x] Frames for the wire larger than its MTU (1500) are fragmented by
  the driver: IPv4 (DF ignored at the source host; each datagram its own
  ident, since smoltcp sends 0) and IPv6 (fragment header after the
  fixed header). The eth0 packet tap shows the fragments.
- [x] TCP SYNs to the wire advertise the wire's MSS (1460 / 1440), not
  lo's.
- [x] Reassembly: IPv4 by smoltcp (4 × 64 KiB buffers); IPv6 by the
  driver after the packet tap (smoltcp 0.14 has none), 60 s timeout, 8
  pending datagrams under 4 MiB; overlaps drop the datagram (RFC 5722),
  duplicates and fragments past the end are dropped. Test: `ip6-reasm`
  (in-kernel, hostile input).
- [x] UDP send limit: 65507 bytes over IPv4, 65487 over IPv6 (EMSGSIZE;
  Linux 65527, see above).
- [ ] TCP_MAXSEG getsockopt reads 0 (Linux: the connection's MSS, e.g.
  32741 on lo).
- [ ] Per-interface MTU for the wire (SIOCSIFMTU on eth0 doesn't change
  fragmentation; fixed 1500).
- Test: `bigudp` (Linux output: delivery, EMSGSIZE limits, frames on lo).
