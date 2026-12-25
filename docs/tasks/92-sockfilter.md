# 92: Classic BPF socket filters

Was: SO_ATTACH_FILTER and friends were accepted and ignored.

- [x] SO_ATTACH_FILTER / SO_DETACH_FILTER / SO_LOCK_FILTER, SO_GET_FILTER
  (counted in instructions), Linux's errors (optlen, EPERM when locked,
  ENOENT, EFAULT).
- [x] Verifier as bpf_check_classic: opcodes, constant division/shift,
  jump ranges, final RET, scratch cells stored before loaded, ancillary
  offsets.
- [x] Interpreter: packet loads (ABS/IND/MSH, SKF_NET_OFF), LEN, ancillary
  loads (protocol, ifindex, hatype, nlattr, cpu, random, ...); a failed
  load drops.
- [x] Applied as Linux: unix datagram/seqpacket (receiver's filter; a drop
  still reports the send), UDP (UDP header and payload, cap 8, IP header
  at SKF_NET_OFF), ping sockets (ICMP message), netlink (each datagram).
  Unix streams are not filtered, as Linux.
- [x] SO_ATTACH_BPF's checks: optlen 4, EPERM when locked, then the fd
  (no bpf(2): EBADF/EINVAL).
- [x] TCP: each segment (header and payload, cap the header), before it is
  processed; accepted connections copy the listener's.
- [ ] Reuseport groups.
- Tests: `sockfilter`, `filteropts`, `tcpfilter` (Linux output).
