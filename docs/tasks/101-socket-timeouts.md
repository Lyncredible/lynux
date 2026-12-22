# 101. Socket timeouts

- [x] Handle SO_RCVTIMEO and SO_SNDTIMEO for all socket implementations.
  Old (20, 21) and new (66, 67) options use the same 16-byte timeval
  on x86-64. Invalid microseconds give EDOM and short values EINVAL.
  Round up to ticks, retaining large values until deadline conversion.
- [x] Distinguish zero (indefinite) from negative seconds (immediate).
  Both read as zero. A finite wait interrupted by a signal returns
  EINTR even with SA_RESTART. Preserve partial transfers.
- [x] Use the receive timeout for accept, send timeout for TCP connect
  (EINPROGRESS on expiration), and a single deadline across stream
  chunks. Accepted TCP sockets inherit the listener's timeouts.
- [x] An accepted socket copies the listener's options (timeouts,
  timestamp flags, TCP_NODELAY, SO_LINGER and the other stored options)
  as they were when its handshake completed, not at accept (test
  `acceptsnap`, output as Linux 7.0's). SO_LINGER with l_onoff 0 keeps
  the old time. TCP SO_RCVBUF/SO_SNDBUF are fixed (as task 94's raw
  sockets).
- [ ] Compare a timed TCP connect to an unresponsive peer and a send
  during a pending connection.

The same static `socktimeo` ran on x86-64 QEMU/KVM with Ubuntu
7.0.0-48-generic and Lynux (1000 Hz). It checks option validation and
round trips for UDP, TCP, Unix, netlink, packet and raw sockets, a full
Unix stream, timed accept, TCP inheritance, MSG_WAITALL and signal
interruption. Run `make test K=socktimeo` and
`tools/linux-ref.sh build/user/bin/socktimeo`.
