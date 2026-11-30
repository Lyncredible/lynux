//! /proc/<pid>/net: the process's network namespace as Linux prints it
//! (tcp, tcp6, udp, udp6, unix, dev, route, if_inet6), so ss and similar
//! tools work without sock_diag.
use super::NetNs;
use super::netlink;
use super::socket::InetSocket;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::net::Ipv6Addr;
use smoltcp::wire::{IpAddress, IpCidr, IpEndpoint};

pub struct Row {
    local: IpEndpoint,
    remote: IpEndpoint,
    state: u8,
    tx: usize,
    rx: usize,
    uid: u32,
    ino: u64,
}

impl Row {
    pub(super) fn new(
        s: &InetSocket,
        local: IpEndpoint,
        remote: IpEndpoint,
        state: u8,
        tx: usize,
        rx: usize,
    ) -> Row {
        let (uid, ino) = s.proc_ids();
        Row {
            local,
            remote,
            state,
            tx,
            rx,
            uid,
            ino,
        }
    }
}

/// An address as Linux prints it: each 32-bit word in host (little-endian)
/// order; IPv4 peers of an IPv6 socket as v4-mapped.
fn hex(a: IpAddress, v6: bool) -> String {
    let b: Vec<u8> = match (a, v6) {
        (IpAddress::Ipv4(x), false) => x.octets().to_vec(),
        (IpAddress::Ipv4(x), true) => x.to_ipv6_mapped().octets().to_vec(),
        (IpAddress::Ipv6(x), _) => x.octets().to_vec(),
    };
    b.chunks(4)
        .map(|c| format!("{:08X}", u32::from_le_bytes(c.try_into().unwrap())))
        .collect()
}

/// tcp, tcp6, udp or udp6.
pub fn inet(ns: &NetNs, stream: bool, v6: bool) -> String {
    let socks: Vec<Arc<InetSocket>> = ns
        .inet
        .lock()
        .iter()
        .filter_map(|w| w.upgrade())
        .filter(|s| s.kind() == (stream, v6))
        .collect();
    let mut out = String::from(match (stream, v6) {
        (true, false) => {
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
        }
        (false, false) => {
            "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"
        }
        (true, true) => {
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
        }
        (false, true) => {
            "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"
        }
    });
    // IPv4 lines are space-padded to a fixed width, as Linux.
    let width = match (stream, v6) {
        (_, true) => 0,
        (true, false) => 149,
        (false, false) => 127,
    };
    pad(&mut out, width);
    let rows: Vec<Row> = socks.iter().filter_map(|s| s.proc_row()).collect();
    drop(socks);
    for (i, r) in rows.iter().enumerate() {
        let w = if stream { 4 } else { 5 };
        let _ = write!(
            out,
            "{:w$}: {}:{:04X} {}:{:04X} {:02X} {:08X}:{:08X} 00:00000000 00000000 {:5} {:8} {} ",
            i,
            hex(r.local.addr, v6),
            r.local.port,
            hex(r.remote.addr, v6),
            r.remote.port,
            r.state,
            r.tx,
            r.rx,
            crate::userns::munge(r.uid, false),
            0,
            r.ino,
        );
        out.push_str(if stream {
            "1 0000000000000000 100 0 0 10 0"
        } else {
            "2 0000000000000000 0"
        });
        pad(&mut out, width);
    }
    out
}

/// End the last line of `out`, space-padded to `width` columns.
fn pad(out: &mut String, width: usize) {
    let line = out.len() - out.rfind('\n').map_or(0, |i| i + 1);
    for _ in line..width {
        out.push(' ');
    }
    out.push('\n');
}

pub fn dev(ns: &NetNs) -> String {
    let mut out = String::from(
        "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n",
    );
    for l in ns.links.lock().iter() {
        let _ = write!(out, "{:>6}:", l.name);
        for w in [7, 7, 4, 4, 4, 5, 10, 9, 8, 7, 4, 4, 4, 5, 7, 10] {
            let _ = write!(out, " {:>w$}", 0);
        }
        out.push('\n');
    }
    out
}

/// The IPv4 main table (RTF_UP, plus RTF_GATEWAY for the default route).
pub fn route(ns: &NetNs) -> String {
    let links = ns.links.lock().clone();
    let mut out = String::from(
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT",
    );
    pad(&mut out, 127);
    let le = |a: Option<IpAddress>| match a {
        Some(IpAddress::Ipv4(x)) => u32::from_le_bytes(x.octets()),
        _ => 0,
    };
    for r in netlink::routes(ns, &links).iter().filter(|r| r.family == 2) {
        let name = links
            .iter()
            .find(|l| l.index == r.oif)
            .map_or("", |l| l.name);
        let plen = r.dst.map_or(0, |c| c.prefix_len());
        let mask = if plen == 0 {
            0
        } else {
            u32::MAX << (32 - plen)
        };
        let flags = 1 | if r.gw.is_some() { 2 } else { 0 };
        let _ = write!(
            out,
            "{}\t{:08X}\t{:08X}\t{:04X}\t0\t0\t0\t{:08X}\t0\t0\t0",
            name,
            le(r.dst.map(|c| c.address())),
            le(r.gw),
            flags,
            u32::from_le_bytes(mask.to_be_bytes()),
        );
        pad(&mut out, 127);
    }
    out
}

/// IPv6 addresses: address, index, prefix, scope, flags (permanent), name.
pub fn if_inet6(ns: &NetNs) -> String {
    let mut out = String::new();
    for l in ns.links.lock().iter() {
        for c in &l.addrs {
            let IpCidr::Ipv6(c6) = c else { continue };
            let a: Ipv6Addr = c6.address();
            let scope = if a.is_loopback() {
                0x10
            } else if a.is_unicast_link_local() {
                0x20
            } else {
                0
            };
            let h: String = a.octets().iter().map(|b| format!("{:02x}", b)).collect();
            let _ = writeln!(
                out,
                "{} {:02x} {:02x} {:02x} 80 {:>8}",
                h,
                l.index,
                c6.prefix_len(),
                scope,
                l.name
            );
        }
    }
    out
}

/// The file `name` of /proc/<pid>/net, for namespace `ns`.
pub fn file(ns: &NetNs, name: &str) -> Option<String> {
    Some(match name {
        "tcp" => inet(ns, true, false),
        "tcp6" => inet(ns, true, true),
        "udp" => inet(ns, false, false),
        "udp6" => inet(ns, false, true),
        "unix" => super::unix::proc_net(ns.id),
        "dev" => dev(ns),
        "route" => route(ns),
        "if_inet6" => if_inet6(ns),
        _ => return None,
    })
}

pub const FILES: [&str; 8] = [
    "tcp", "tcp6", "udp", "udp6", "unix", "dev", "route", "if_inet6",
];
