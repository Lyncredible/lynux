# 100. Inet socket options

Was: TCP/UDP getsockopt answered 0 for any option it didn't know and
setsockopt accepted and forgot them.

- [x] Kept per socket with Linux defaults and validation: SO_KEEPALIVE,
  SO_OOBINLINE, SO_DONTROUTE, SO_BROADCAST, SO_PRIORITY, SO_MARK,
  SO_TIMESTAMP, SO_BUSY_POLL, SO_ZEROCOPY, SO_RCVLOWAT (1; negative:
  capped), SO_SNDLOWAT (1, read-only: ENOPROTOOPT), SO_LINGER (8 bytes).
- [x] TCP: KEEPIDLE 7200 / KEEPINTVL 75 / KEEPCNT 9 / SYNCNT 6 with
  ranges, LINGER2 60, DEFER_ACCEPT in retransmit steps, WINDOW_CLAMP
  (at least 1152), QUICKACK 1, CORK, USER_TIMEOUT, NOTSENT_LOWAT,
  CONGESTION "cubic" (reno; others ENOENT), MAXSEG (536 unconnected,
  user value, or the path's segment size).
- [x] IP: TTL 64 (-1 resets), TOS, MTU_DISCOVER 1 (0..5), MTU (ENOTCONN
  unless connected), RECVERR, FREEBIND, TRANSPARENT, BIND_ADDRESS_NO_PORT.
- [x] SO_PROTOCOL; SO_PASSCRED EOPNOTSUPP; SO_INCOMING_CPU -1 until
  connected; TCP-level options on UDP sockets EOPNOTSUPP.
- [x] IP_TTL sets the TTL of the socket's packets (UDP and TCP); TCP_NODELAY,
  IP_TTL and SO_KEEPALIVE apply to a listener's pending connections, and
  accepted sockets inherit the listener's options. Test: `ttlopt` (Linux
  output).
- [x] IPV6_UNICAST_HOPS (default 64, -1 resets, 0..255) sets the hop
  limit of IPv6 packets, inherited by accept; on AF_INET
  sockets set gives ENOPROTOOPT, get EOPNOTSUPP. A hop limit of 0 goes
  out as 1 (smoltcp refuses 0). Test: `v6hops` (Linux output).
- [x] AF_INET6 with a mapped IPv4 peer uses IP_TTL for TCP connect,
  accept and subsequent option changes. UDP selects by destination.
  QEMU/KVM, x86-64 Ubuntu 7.0.0-48-generic and Lynux, static `v6hops`
  on lo with ::ffff:127.0.0.1: UDP default 64, SYN 21, SYN-ACK and
  accepted data 42 with a mapped bind.
- [ ] A wildcard dual-stack listener still has one hop limit before
  accept, including for SYN-ACK. (Queued UDP datagrams keep their own
  TTL: [102](102-control-messages.md).)
- [x] UDP multicast uses IP_MULTICAST_TTL (default 1), not IP_TTL.
  See [103](103-multicast.md).
- [x] IP_TOS / IPV6_TCLASS on TCP segments: ECN bits masked, an accepted
  socket (and its SYN-ACK) has the listener's, changes apply to later
  segments (test `tcptos`, as Linux 7.0; through third_party/smoltcp's
  `set_meta_id`). UDP's: [102](102-control-messages.md).
- [x] SO_LINGER with a timeout: the last close of a TCP socket waits
  for its FIN to be acknowledged, up to the timeout or a signal, even
  nonblocking; not on exit (test `solinger`, output as Linux 7.0's).
- [x] TCP_USER_TIMEOUT: while a connection attempt, data or a FIN waits
  for the peer (a zero window included), the connection is given up after
  that long without hearing from it: ETIMEDOUT, the peer reset (test
  `tcpusertimeout`, output as Linux 7.0's).
- [x] TCP_USER_TIMEOUT with a zero window counts from the first probe,
  whether or not the peer answers them.
- [ ] TCP_USER_TIMEOUT otherwise counts from the peer's last packet
  (smoltcp), not from the oldest unacknowledged data: a peer that keeps
  sending without acknowledging ours lasts longer.
- [x] Lost segments go again after Linux's RTO (200 ms and the round trip,
  then doubled), SYNs after 1 s each for the first four; TCP_SYNCNT (test
  `tcprto`, output as Linux 7.0's).
- [x] TCP timestamps (RFC 7323), unless tcp_timestamps is 0: round trips after
  a loss, and old duplicates dropped (test `tcpstamps`).
- [x] Tail loss probes, unless tcp_early_retrans is 0: the last segment goes
  once more before the RTO (test `tcptail`, output as Linux 7.0's).
- [x] The sysctls behind TCP options (keepalive's, tcp_syn_retries,
  tcp_fin_timeout, tcp_rto_min_us, tcp_rto_max_ms), tcp_syn_linear_timeouts
  and tcp_retries2 take effect; TCP_RTO_MAX_MS, TCP_RTO_MIN_US (test
  `tcpsysctl`, output as Linux 7.0's).
- [ ] They are read as a socket is made or an option set, not at each timer:
  a change doesn't reach connections already there.
- [ ] tcp_synack_retries and tcp_retries1 change nothing.
- [x] When data is acknowledged, TCP_QUICKACK and TCP_DELACK_MAX_US (test
  `quickack`; `finack` for FINs; output as Linux 7.0's).
- [x] TCP_CORK, MSG_MORE and SPLICE_F_MORE hold back less than a segment, for
  200 ms at most (test `cork`, output as Linux 7.0's).
- [x] UDP_CORK and MSG_MORE: several sends make one datagram (test `udpcork`,
  output as Linux 7.0's).
- [x] MSG_MORE on raw sockets (test `rawcork`, output as Linux 7.0's); ping
  sockets ignore it.
- [ ] Route errors of a held datagram are told
  by the last send, not the first.
- [ ] TCP_QUICKACK 0 set before connecting has no effect on the connection.
- [x] Connections closed by their program: new data is answered with a reset,
  FIN-WAIT-2 ends after TCP_LINGER2 (tcp_fin_timeout), tcp_orphan_retries,
  and /proc/net/tcp shows them (test `tcporphan`, output as Linux 7.0's).
- [x] TIME-WAIT: the end that closed first keeps its port for a minute;
  tcp_tw_reuse, tcp_tw_reuse_delay, tcp_max_tw_buckets (16384 at most) and
  tcp_rfc1337 (test `tcptw`, output as Linux 7.0's).
- [ ] tcp_max_orphans changes nothing.
- [x] Keepalive's timer is Linux's: TCP_KEEPIDLE, KEEPINTVL and KEEPCNT, or
  TCP_USER_TIMEOUT, and a peer that doesn't answer is given up with
  ETIMEDOUT (test `keepcnt`, output as Linux 7.0's).
- [ ] TCP_MAXSEG and TCP_WINDOW_CLAMP of a connection don't follow
  Linux's TCP state (e.g. 32741 on lo, bound to half the peer window).
- [x] close(): RST instead of FIN with SO_LINGER {1, 0} or unread data
  (tcp_close). A reset connection reports ECONNRESET once (read, write
  without SIGPIPE, or SO_ERROR; POLLERR until then), then EOF / EPIPE.
  The stack records the peer's FIN and RST per connection, since smoltcp
  forgets both on reset (TIME-WAIT's end reads EOF; a timeout gives
  ETIMEDOUT). A read after a refused connect: ENOTCONN (blocking) or
  ECONNREFUSED then EOF (nonblocking). Test: `rstclose` (Linux output).
- [x] Dual-stack family mismatch (#179): bound to a v4-mapped address,
  a native IPv6 peer gives EAFNOSUPPORT for UDP sendto/connect and TCP
  connect (`ip6_dst_lookup_tail`); bound to a native IPv6 address, a
  v4-mapped peer gives ENETUNREACH for all three. smoltcp used to panic
  on the mixed source. Test: `udp6mix` (Linux output, Ubuntu
  7.0.0-44-generic).
- [x] Socket ioctls (they gave ENOTTY): FIONREAD/SIOCINQ, SIOCOUTQ (unix:
  Linux's skb truesize), SIOCOUTQNSD, SIOCATMARK, FIOSETOWN,
  SIOCSPGRP and their getters, SIOCGSTAMP(NS); FIOASYNC on every file
  type (test `sockioctl`, Linux output).
- [x] TCP urgent data: MSG_OOB, SO_OOBINLINE, SIOCATMARK, SIGURG, POLLPRI and
  tcp_stdurg (test `tcpurg`, output as Linux 7.0's).
- [ ] O_ASYNC files get no POLL_PRI signal for urgent data.
- [ ] After the first SIOCGSTAMP, raw and packet sockets give the time of the
  read, not of arrival.
- Test: `tcpopts` (Linux output).

## Window scale

- [x] The window scale a TCP socket offers is Linux's
  (tcp_select_initial_window): from tcp_rmem's maximum or rmem_max, or
  from SO_RCVBUF set before the connection (a listener's goes to its
  connections), no more than TCP_WINDOW_CLAMP, so 8 by default (`wscale`).
  A segment past what the receive buffer can take is trimmed, whatever was
  advertised.
- [x] net.ipv4.tcp_window_scaling=0 offers no scale and takes none; a
  listener reads it as each SYN comes.
- [ ] Rounding the window to the scale can move its right edge left by up
  to a unit (Linux never shrinks it).

## UDP receive buffer

- [x] Each datagram queued on a UDP socket is charged what Linux charges
  one that came over lo (skb truesize: its sk_buff and a small or kmalloc
  head, the data past SKB_MAX_ALLOC in pages, IPv6 fragments past lo's
  MTU). One that would take the charge past SO_RCVBUF is dropped, unless
  nothing is queued (__udp_enqueue_schedule_skb), and counted in the
  socket's drops (/proc/net/udp, SO_MEMINFO) and Udp RcvbufErrors and
  InErrors in /proc/net/snmp. What is read is given back once it reaches a
  quarter of the buffer or the reader has taken the datagrams it found
  (udp_rmem_release and its reader_queue), so
  SO_MEMINFO's rmem_alloc keeps it until then and /proc/net/udp and
  sock_diag show the rest (udp_rqueue_get). The queue grows as the buffer
  allows, up to 64 MiB more for all UDP sockets together (udp_mem, which
  doesn't follow net.ipv4.udp_mem yet); past
  that, or with no memory, a datagram is dropped and counted in MemErrors
  and InErrors. Once empty it goes back to its first size (`udprmem`,
  Linux output).
- [ ] Datagrams from other interfaces are charged as if they came over lo
  (Linux: what the driver gave them); skb_condense under pressure, IPv6's
  Udp6 counters (/proc/net/snmp6 reads 0) and SO_RXQ_OVFL's drop count
  are missing. Multicast and broadcast datagrams have their own queue,
  not charged this way; a socket filter runs as they are read, not before
  they are charged.
