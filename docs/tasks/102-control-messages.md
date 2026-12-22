# 102. Socket control messages

- [x] recvmsg and recvmmsg use Linux control-buffer lengths and flags.
  A complete header can carry a partial payload. SCM_RIGHTS needs
  space for at least one complete descriptor. A short SCM_CREDENTIALS
  record takes precedence over descriptors. Report MSG_CTRUNC for
  lost data, preserve MSG_CMSG_CLOEXEC and leave padding untouched.
- [x] MSG_PEEK installs new descriptors for the files in flight on every
  peek and leaves them queued, on stream, datagram and seqpacket sockets
  (test `peekfds`, output as Linux 7.0's).
- [x] sendmsg control data as Linux's __scm_send: header and length
  checks, 253 descriptors at most, other levels skipped on unix sockets,
  explicit SCM_CREDENTIALS checked as scm_check_creds (EINVAL, EPERM,
  ESRCH). Messages carry the sender's real ids by default; SO_PEERCRED
  reports effective ids, the creator for a datagram socketpair, and pid 0
  with ids -1 without a peer. Test `cmsgsend`, output as Linux 7.0's.
- [x] SO_TIMESTAMP, SO_TIMESTAMPNS and the _NEW forms on unix, UDP and
  TCP sockets (test `sockts`, output as Linux 7.0's); inet arrival times
  come from the stack poll that first saw the data.
- [x] IP_PKTINFO and IPV6_RECVPKTINFO on UDP sockets, with short control
  buffers truncated as Linux (test `pktinfo`, output as Linux 7.0's).
- [x] IP_RECVTTL, IP_RECVTOS, IPV6_RECVHOPLIMIT and IPV6_RECVTCLASS on UDP:
  each frame's header fields are noted by packet id, which smoltcp keeps
  with the datagram it queues; multicast copies carry their own (test
  `recvttl`, output as Linux 7.0's). IPv4 fragments get TTL 64 and TOS 0.
- [x] IP_RECVORIGDSTADDR and IPV6_RECVORIGDSTADDR on UDP (test `origdst`,
  output as Linux 7.0's).
- [x] IP_TOS and IPV6_TCLASS on sent UDP datagrams, as socket options and
  control messages (an int, or a byte for IP_TOS; IPV6_TCLASS -1 sends
  0xff); multicast too (test `udptos`, output as Linux 7.0's). smoltcp
  emits TOS 0; the driver sets it from IPv4 packet metadata, and for IPv6
  (no metadata) from a per-datagram note matched by addresses and ports.
- [ ] Other control messages on send (IP_TTL, IP_PKTINFO, IPV6_HOPLIMIT,
  IPV6_PKTINFO...) fail with EINVAL.

Test `cmsgsize` compares a single descriptor, credentials alone and
credentials followed by three descriptors for every buffer size from
0 through 65 bytes. The same static test runs under x86-64 QEMU/KVM
with Ubuntu 7.0.0-48-generic and Lynux. The `unix` regression checks
descriptor rollback if copying the control or data buffer fails.
