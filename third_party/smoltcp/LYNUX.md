# smoltcp 0.14.0, patched

The crates.io release, with `src`, `build.rs`, the license and README.
The manifest drops the example, test and bench targets, the
dev-dependencies and the release profile.

Changes, so the driver can set each packet's TOS / traffic class:

- `src/iface/interface/mod.rs`: the IPv6 transmit path calls
  `TxToken::set_meta`, as the IPv4 one does.
- `src/socket/tcp.rs`: `Socket::set_meta_id` sets the packet id given
  with every segment the socket sends (it was always 0).

Check against the release:

    cargo download smoltcp==0.14.0   # or the registry's copy
    diff -r <release>/src third_party/smoltcp/src
