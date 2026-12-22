# smoltcp 0.14.0, patched

The crates.io release, with `src`, `build.rs`, the license and README.
The manifest drops the example, test and bench targets, the
dev-dependencies and the release profile.

One change: `src/iface/interface/mod.rs`'s IPv6 transmit path calls
`TxToken::set_meta`, as the IPv4 one does, so the driver can set the
traffic class (IPV6_TCLASS) of the datagram it belongs to.

Check against the release:

    cargo download smoltcp==0.14.0   # or the registry's copy
    diff -r <release>/src third_party/smoltcp/src
