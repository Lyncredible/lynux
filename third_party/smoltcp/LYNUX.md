# smoltcp 0.14.0, patched

The crates.io release, with `src`, `build.rs`, the license and README.
The manifest drops the example, test and bench targets, the
dev-dependencies and the release profile.

Changes, so the driver can set each packet's TOS / traffic class:

- `src/iface/interface/mod.rs`: the IPv6 transmit path calls
  `TxToken::set_meta`, as the IPv4 one does.
- `src/socket/tcp.rs`: `Socket::set_meta_id` sets the packet id given
  with every segment the socket sends (it was always 0); its `unused_mut`
  expectation on `packet_meta` goes (it is always mutated now).
- `src/iface/interface/{mod,tcp}.rs`: a TCP socket's immediate reply to
  a received segment (`process_tcp`, then `dispatch`) carries the
  socket's packet id too (`InterfaceInner::reply_meta_id`).
- `src/socket/tcp.rs`: `Socket::set_probe_timeout`, a timeout counted from
  the first zero window probe (TCP_USER_TIMEOUT); the first probe goes
  after Linux's RTO (`RttEstimator::probe_delay`).
  `Socket::set_keep`: keepalive with an interval and count of its own, as
  tcp_keepalive_timer; the RTO is the round trip and at least 200 ms, up to
  120 s, and doesn't double for the first four SYNs; timestamps as RFC 7323
  (which one is echoed, PAWS, round trips after a loss); tail loss probes (`tail_probe`);
  the retries and RTO's bounds are settings (`Limits`), and one that doesn't
  answer them all gets no reset; `close_orphan` and `rx_shut`, for data nobody
  will read and a limit to FIN-WAIT-2;
  challenge ACKs each 500 ms, not 1 s.
- `src/socket/tcp.rs`: `Socket::info` and its `Stats`, the counts TCP_INFO
  shows.
- `src/socket/tcp.rs`, `src/iface/interface/tcp.rs`: `Socket::set_filter`
  (SO_ATTACH_FILTER); a segment for no socket is reset even if a raw
  socket got a copy (`udp.rs`: likewise the port unreachable).
- `src/socket/{tcp,udp}.rs`: `set_only`, the one IP version a socket takes.
- `src/iface/interface/mod.rs`: its own addresses need no neighbour lookup;
  `update_ip_addrs` keeps the neighbours;
  `Interface::has_neighbor`.
- `src/iface/interface/mod.rs`: `poll` tells of a TCP state that changed
  without a packet sent.
- `src/iface/interface/ipv6.rs`: duplicate address detection probes are
  answered, solicited-node groups compared in full, and an advertisement is
  about its target.
- `src/socket/udp.rs`: `unbind` and `rebind`, for a disconnect.
- `src/iface/interface/{mod,tcp}.rs`: `Interface::set_listeners`; a SYN to a
  full listener is dropped.
- `src/iface/interface/{mod,ipv4,ipv6}.rs`: `Interface::take_icmp_errors`,
  the ICMP errors received (for UDP sockets).
- `src/iface/interface/{mod,ipv4,ipv6}.rs`: `set_no_echo`, which echo requests
  aren't answered.
- `src/phy/mod.rs`: `PacketMeta::mark` and `priority`, passed to the driver;
  `by_lo`, told by it for groups, `raw_only`, for what only raw sockets are
  still to hear, `ours`, for what this host sent itself whatever its header
  says, and `whole`, for a packet inside one that shows the way.
- `src/iface/interface/mod.rs`: a packet without a destination is dropped, not
  a panic.
- `src/storage/packet_buffer.rs`, `src/socket/{udp,tcp}.rs`: `peek_nth`,
  `peek_slice_at` (SO_PEEK_OFF); `fin_received`,
  `synchronized` and `last_endpoints`.
- `src/socket/udp.rs`, `src/iface/interface/udp.rs`: `set_peer` and
  `set_place`; a datagram goes to the socket that matches best, and one to a
  broadcast address not to sockets bound to another.
- `src/iface/route.rs`, `src/iface/interface/{mod,ipv4,ipv6}.rs`: any number
  of routes, `Route::direct`, `Route::source` and `Route::discard` (sent to
  the zero hardware address, which the device drops), `Route::weight` and
  `spread` (several routes to one prefix share it); a route counts before
  the interface's networks, and ARP replies from what it reaches are taken,
  but none that claim this host's own addresses. `get_source_address_ipv4`
  gives the route's source, and never a loopback address if there is another;
  `get_source_address_ipv6` this host's own address, or the route's source.
- `src/iface/choose.rs`, `src/iface/interface/{tcp,udp}.rs`: `Choose` decides
  among sockets that match alike (SO_REUSEPORT); a SYN goes to the best
  listener of `Interface::set_listeners`, not the first.
- `src/socket/tcp.rs`: a reset for any segment without ACK acknowledges it.
- `src/iface/interface/{mod,tcp}.rs`: a route's router may be a group or
  broadcast address; TCP to or from those is dropped.
- `src/iface/interface/{mod,ipv4}.rs`: `set_noarp` (IFF_NOARP).
- `src/iface/route.rs`, `src/phy/mod.rs`, `src/iface/interface/{mod,tcp}.rs`,
  `src/socket/{raw,tcp}.rs`: `Routes::set_policy` picks routes by the whole
  packet (`PacketFlow`) and what its socket says (`PacketMeta::flow`, for
  TCP `set_flow`, for raw sockets `send_slice_as`). A neighbour is asked for
  by the packet's own source.
- `src/iface/neighbor.rs`: rewritten, as Linux's table: states, timers,
  unicast probes, notifications (`Neighbors`, `Interface::neighbors`). ARP,
  neighbour discovery and router advertisements feed it as on Linux. A packet
  for a neighbour still asked for goes to the device at once, to a stand-in
  address (`waiting_id`), and waits there until `Interface::take_settled`
  tells of it.
- `src/socket/tcp.rs`: `give_up`, `hears_error` and `soft_error`, for ICMP errors.
- `src/socket/raw.rs`: `set_ends`, `set_send_only`: what it receives, and so
  whether a protocol nobody hears is answered with an ICMP error.
- `src/iface/choose.rs`, `src/iface/interface/{mod,tcp,udp}.rs`,
  `src/socket/{raw,tcp,udp}.rs`: `set_device` (SO_BINDTODEVICE) limits what a
  socket receives to what `came_by_lo`, or didn't; `find` walks the sockets on
  a port in Linux's order.
- `src/iface/interface/{ipv4,ipv6}.rs`, `src/socket/raw.rs`: packets to any
  group are taken (the driver leaves out those this host isn't in), by raw
  sockets bound to other addresses too; TCP ones and errors about them aren't.
- `src/socket/raw.rs`, `src/iface/interface/{mod,ipv4,ipv6}.rs`: raw sockets
  get the IP header as it came, and are told whether by lo (`recv_by`).
- `src/socket/tcp.rs`, `src/iface/interface/{mod,tcp}.rs`: a connection in
  TIME-WAIT leaves its socket for a small `TimeWait` in the interface. Initial
  sequence numbers follow a clock (`set_isn_key`), as Linux's.
- `src/wire/tcp.rs`, `src/socket/tcp.rs`: urgent data (`mark_urgent`,
  `urgent_byte`); `read` stops at the mark.
- `src/socket/tcp.rs`: a connection outlives its local address.
- `src/socket/tcp.rs`: `cork`, `more_follows`: less than a segment is held back.
- `src/socket/tcp.rs`: `Acks`, when data is acknowledged (quick ACKs, a delay
  that adapts, or once all was read), as Linux does.
  The unit tests `test_delayed_ack*` still expect 10 ms.
- `src/socket/{mod,tcp,udp,raw}.rs`: `events`, what happened to a socket, for
  epoll; `has_room` and `full`, when a TCP socket polls as writable.
- `src/phy/mod.rs`, `src/socket/udp.rs`, `src/storage/packet_buffer.rs`:
  `train`, `set_gro`, `has_room`, for UDP_SEGMENT and UDP_GRO.

Check against the release:

    cargo download smoltcp==0.14.0   # or the registry's copy
    diff -r <release>/src third_party/smoltcp/src
