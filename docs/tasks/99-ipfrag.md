# 99. IP fragmentation; lo MTU 65536

Was: the stack's MTU was the wire's (1514-byte frames) and smoltcp was
built without fragmentation, so any UDP datagram over 1472 bytes (IPv4)
or 1452 (IPv6) was silently dropped, on lo and on the wire.

- [x] The stack's MTU is lo's (65535 + Ethernet header, so TCP's MSS
  keeps IPv4 lengths in 16 bits): loopback frames go whole (one 64 KiB
  UDP datagram, one frame on lo, as tcpdump shows on Linux).
- [x] Local IPv6 UDP payloads of 65488..65527 bytes use smoltcp's
  packet emitters directly in the driver TX path, bypassing its
  interface MTU check. At the default lo MTU, 65488 bytes fit in one
  frame. Payloads from 65489 to 65527 require two fragments.
- [ ] Nonlocal IPv6 UDP payloads above 65487 still return EMSGSIZE.
  Transmitting those requires neighbor resolution before fragmentation.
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
- [x] Loopback UDP send limit: 65507 bytes over IPv4 and 65527 over
  IPv6. Larger sends return EMSGSIZE without transmitting a frame.
- [ ] TCP_MAXSEG getsockopt reads 0 (Linux: the connection's MSS, e.g.
  32741 on lo).
- [ ] Per-interface MTU for the wire (SIOCSIFMTU on eth0 doesn't change
  fragmentation; fixed 1500).
- Test: static `bigudp`, QEMU/KVM x86-64 Ubuntu 7.0.0-48-generic and
  Lynux, lo MTU 65536. Compare payload bytes, EMSGSIZE and AF_PACKET
  frame counts, including 65487/65488/65489 and 65526/65527/65528.
