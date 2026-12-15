# 93: AF_PACKET sockets

Was: socket(AF_PACKET) gave EAFNOSUPPORT.

- [x] SOCK_RAW / SOCK_DGRAM (ESOCKTNOSUPPORT otherwise), CAP_NET_RAW
  (EPERM), bind/getsockname with sockaddr_ll and Linux's errors.
- [x] Device tap: ETH_P_ALL sockets see both directions; others the
  received frames of their protocol. Loopback traffic on lo (ifindex 1,
  ARPHRD_LOOPBACK, zero MACs), leaving and arriving; the sender doesn't
  see its own frame leave.
- [x] sendto: raw frames, cooked (SOCK_DGRAM builds the header); ENXIO,
  EINVAL, EMSGSIZE, ENETDOWN. Frames sent on lo reach the stack, except
  IPv4 with 127/8 addresses (martian on Linux).
- [x] Socket filters (from the link or network header), PACKET_AUXDATA,
  PACKET_STATISTICS (reset on read), membership, VERSION and other
  SOL_PACKET options.
- [x] TPACKET RX rings: see [95](95-tpacket.md).
- [x] /proc/net/packet (test `procpkt`; Rmem counts queued bytes, not
  skb truesize).
- [x] PACKET_FANOUT (`fanout`): join rules, unique ids, member limits, lb, hash, cpu, rnd, qm, rollover (type and flag, with stats), cbpf data. SO_RCVBUF sets the queue limit (frames charged with skb overhead).
- [ ] SOCK_PACKET; eBPF fanout programs.
- Test: `packet` (Linux output, lo only).
