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
- [ ] Options are kept, not acted on (keepalive probes, TTL/TOS on
  packets, linger on close, user timeout).
- [ ] TCP_MAXSEG and TCP_WINDOW_CLAMP of a connection don't follow
  Linux's TCP state (e.g. 32741 on lo, bound to half the peer window).
- Test: `tcpopts` (Linux output).
