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
  emits TOS 0; the driver sets it from the datagram's packet metadata
  (IPv6 needs third_party/smoltcp's one-line fix).
- [x] Datagrams sent just before close() arrive: removing a loopback
  address (a socket bound to 127.0.0.2 closing) flushed smoltcp's
  neighbor cache, so the next send waited a second on ARP for 127.0.0.1
  and a close meanwhile dropped it. 127.0.0.1 and the other local
  addresses are announced again after any change (test `udpclose`).
- [x] A UDP socket closed while its datagrams wait on ARP for a remote
  host: they are sent when the neighbour answers (test `nohost`).
- [x] IP_TTL, IP_PKTINFO, IPV6_HOPLIMIT and IPV6_PKTINFO on UDP sends:
  per-datagram TTL / hop limit (0 included; IP_TTL also overrides
  IP_MULTICAST_TTL), source address from spec_dst / ipi6_addr, Linux's
  errors (test `udpsendctl`, output as Linux 7.0's). The driver sets the
  TTL from the datagram's packet metadata, so queued datagrams keep their
  own.
- [x] The PKTINFO interface index picks the outgoing interface (over
  IP_MULTICAST_IF) and source, as Linux's route lookup with an output
  interface; arrival interfaces reported by the address's owner (test
  `pktinfoif`, lo and eth0 up, output as Linux 7.0's with
  `LYNUX_REF_NIC=1 tools/linux-ref.sh`).
- [x] SOL_SOCKET send control messages on UDP and TCP as Linux's
  __sock_cmsg_send: SO_MARK (CAP_NET_RAW/ADMIN, else EPERM), SO_PRIORITY
  (above 6 needs them), SO_TIMESTAMPING TX flags, SCM_DEVMEM_DMABUF
  accepted; SCM_TXTIME and SCM_TS_OPT_ID EINVAL (no SO_TXTIME or
  SO_TIMESTAMPING here); others EINVAL; SCM_RIGHTS and SCM_CREDENTIALS
  ignored. IPV6_DONTFRAG (0 or 1) and IPV6_FLOWINFO accepted. TCP takes
  only SOL_SOCKET ones (any error EINVAL) and ignores the rest (test
  `sendcmsg`, output as Linux 7.0's). None of these change the packet.
- [ ] IPV6_FLOWINFO's label is not sent (smoltcp's flow label is 0), so
  a receiver with IPV6_FLOWINFO on reads 0. SCM_TXTIME and SCM_TS_OPT_ID
  stay EINVAL only while SO_TXTIME and SO_TIMESTAMPING's OPT_ID are not
  supported.
- [ ] IP options and IPv6 extension headers on sends (IP_RETOPTS,
  IPV6_HOPOPTS, IPV6_DSTOPTS, IPV6_RTHDRDSTOPTS, IPV6_RTHDR type 2) fail
  with EINVAL; Linux sends them and the receiver reports them.

Test `cmsgsize` compares a single descriptor, credentials alone and
credentials followed by three descriptors for every buffer size from
0 through 65 bytes. The same static test runs under x86-64 QEMU/KVM
with Ubuntu 7.0.0-48-generic and Lynux. The `unix` regression checks
descriptor rollback if copying the control or data buffer fails.
