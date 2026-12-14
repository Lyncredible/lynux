# 95: TPACKET rings, SIOCETHTOOL; tcpdump

Was: no PACKET_RX_RING or mmap on packet sockets; SIOCETHTOOL gave
ENOTTY, so tcpdump failed on any interface.

- [x] PACKET_RX_RING: V1/V2 frame rings, V3 block rings (retired when
  full, or by the timer after tp_retire_blk_tov); Linux's validation,
  header layouts and offsets, status hand-back, poll, drops and freeze
  counts. Busy while mapped; PACKET_VERSION/RESERVE EBUSY with a ring.
- [x] mmap of the ring (offset 0, whole size); PACKET_HDRLEN.
- [x] SIOCETHTOOL: timestamping info, link, offload getters (setters
  need CAP_NET_ADMIN and change nothing), drvinfo for the NIC.
- [x] initramfs: a later archive replaces earlier entries, as Linux.
- [x] tcpdump in the extra rootfs (optional) and CI.
- [ ] PACKET_TX_RING, PACKET_QDISC_BYPASS, fanout, timestamping options
  (PACKET_TIMESTAMP, SO_TIMESTAMPING).
- Tests: `tpacket`, `ethtool` (Linux output); `tcpdump` (capture with a
  filter, -e, -w/-r; as on Linux).
