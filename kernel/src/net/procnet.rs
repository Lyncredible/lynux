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
use core::sync::atomic::{AtomicU64, Ordering};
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
pub(super) fn hex(a: IpAddress, v6: bool) -> String {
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
        let s = ns.link_stats(l);
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let v = [
            g(&s.rx_bytes),
            g(&s.rx_packets),
            0,
            0,
            0,
            0,
            0,
            0,
            g(&s.tx_bytes),
            g(&s.tx_packets),
            0,
            g(&s.tx_dropped),
            0,
            0,
            0,
            0,
        ];
        let _ = write!(out, "{:>6}:", l.name);
        for (w, v) in [7, 7, 4, 4, 4, 5, 10, 9, 8, 7, 4, 4, 4, 5, 7, 10]
            .iter()
            .zip(v)
        {
            let _ = write!(out, " {:>w$}", v, w = *w);
        }
        out.push('\n');
    }
    out
}

/// TCP state codes as /proc/net/tcp prints them.
const TCP_ESTABLISHED: u8 = 1;
const TCP_TIME_WAIT: u8 = 6;

/// (in use, time-wait) sockets of a kind: those /proc/net lists.
fn inuse(ns: &NetNs, stream: bool, v6: bool) -> (usize, usize) {
    let rows = rows(ns, stream, v6);
    let tw = rows.iter().filter(|r| r.state == TCP_TIME_WAIT).count();
    (rows.len(), tw)
}

fn rows(ns: &NetNs, stream: bool, v6: bool) -> Vec<Row> {
    let socks: Vec<Arc<InetSocket>> = ns
        .inet
        .lock()
        .iter()
        .filter_map(|w| w.upgrade())
        .filter(|s| s.kind() == (stream, v6))
        .collect();
    socks.iter().filter_map(|s| s.proc_row()).collect()
}

/// sockstat: sockets of the namespace; TCP "alloc" counts every TCP socket.
pub fn sockstat(ns: &NetNs) -> String {
    let inet = ns
        .inet
        .lock()
        .iter()
        .filter(|w| w.strong_count() > 0)
        .count();
    let used = inet + super::unix::count(ns.id) + netlink::count(ns.id);
    let alloc: usize = super::ALL
        .lock()
        .iter()
        .map(|n| {
            n.inet
                .lock()
                .iter()
                .filter_map(|w| w.upgrade())
                .filter(|s| s.kind().0)
                .count()
        })
        .sum();
    let (tcp, tw) = inuse(ns, true, false);
    let (tw6, udp) = (inuse(ns, true, true).1, inuse(ns, false, false).0);
    format!(
        "sockets: used {used}\nTCP: inuse {} orphan 0 tw {} alloc {alloc} mem 0\nUDP: inuse {udp} mem 0\nUDPLITE: inuse 0\nRAW: inuse 0\nFRAG: inuse 0 memory 0\n",
        tcp - tw,
        tw + tw6,
    )
}

pub fn sockstat6(ns: &NetNs) -> String {
    let (tcp, tw) = inuse(ns, true, true);
    format!(
        "TCP6: inuse {}\nUDP6: inuse {}\nUDPLITE6: inuse 0\nRAW6: inuse 0\nFRAG6: inuse 0 memory 0\n",
        tcp - tw,
        inuse(ns, false, true).0
    )
}

/// Header and value lines for each protocol, as Linux.
fn table(out: &mut String, proto: &str, fields: &[(&str, i64)]) {
    let _ = write!(out, "{proto}:");
    for (n, _) in fields {
        let _ = write!(out, " {n}");
    }
    let _ = write!(out, "\n{proto}:");
    for (_, v) in fields {
        let _ = write!(out, " {v}");
    }
    out.push('\n');
}

pub fn snmp(ns: &NetNs) -> String {
    let s = &ns.stats;
    let g = |c: &AtomicU64| c.load(Ordering::Relaxed) as i64;
    let estab = [false, true]
        .iter()
        .flat_map(|&v6| rows(ns, true, v6))
        .filter(|r| r.state == TCP_ESTABLISHED)
        .count() as i64;
    let mut out = String::new();
    let mut ip: Vec<(&str, i64)> = [
        "Forwarding",
        "DefaultTTL",
        "InReceives",
        "InHdrErrors",
        "InAddrErrors",
        "ForwDatagrams",
        "InUnknownProtos",
        "InDiscards",
        "InDelivers",
        "OutRequests",
        "OutDiscards",
        "OutNoRoutes",
        "ReasmTimeout",
        "ReasmReqds",
        "ReasmOKs",
        "ReasmFails",
        "FragOKs",
        "FragFails",
        "FragCreates",
        "OutTransmits",
    ]
    .iter()
    .map(|&n| (n, 0))
    .collect();
    ip[0].1 = 2; // not forwarding
    ip[1].1 = 64;
    ip[2].1 = g(&s.ip_in);
    ip[8].1 = g(&s.ip_in);
    ip[9].1 = g(&s.ip_out);
    ip[19].1 = g(&s.ip_out);
    table(&mut out, "Ip", &ip);
    let icmp = [
        "InMsgs",
        "InErrors",
        "InCsumErrors",
        "InDestUnreachs",
        "InTimeExcds",
        "InParmProbs",
        "InSrcQuenchs",
        "InRedirects",
        "InEchos",
        "InEchoReps",
        "InTimestamps",
        "InTimestampReps",
        "InAddrMasks",
        "InAddrMaskReps",
        "OutMsgs",
        "OutErrors",
        "OutRateLimitGlobal",
        "OutRateLimitHost",
        "OutDestUnreachs",
        "OutTimeExcds",
        "OutParmProbs",
        "OutSrcQuenchs",
        "OutRedirects",
        "OutEchos",
        "OutEchoReps",
        "OutTimestamps",
        "OutTimestampReps",
        "OutAddrMasks",
        "OutAddrMaskReps",
    ];
    let (inr, outr) = (g(&s.icmp_in_echorep), g(&s.icmp_out_echo));
    let mut icmp = icmp.map(|n| (n, 0));
    for (i, v) in [(0, inr), (9, inr), (14, outr), (23, outr)] {
        icmp[i].1 = v;
    }
    table(&mut out, "Icmp", &icmp);
    // Per-type counts, listed only when some are non-zero.
    let msg: Vec<(&str, i64)> = [("InType0", inr), ("OutType8", outr)]
        .into_iter()
        .filter(|m| m.1 != 0)
        .collect();
    if !msg.is_empty() {
        table(&mut out, "IcmpMsg", &msg);
    }
    table(
        &mut out,
        "Tcp",
        &[
            ("RtoAlgorithm", 1),
            ("RtoMin", 200),
            ("RtoMax", 120000),
            ("MaxConn", -1),
            ("ActiveOpens", g(&s.tcp_active)),
            ("PassiveOpens", g(&s.tcp_passive)),
            ("AttemptFails", 0),
            ("EstabResets", 0),
            ("CurrEstab", estab),
            ("InSegs", 0),
            ("OutSegs", 0),
            ("RetransSegs", 0),
            ("InErrs", 0),
            ("OutRsts", 0),
            ("InCsumErrors", 0),
        ],
    );
    let udp = |i, o| {
        [
            ("InDatagrams", i),
            ("NoPorts", 0),
            ("InErrors", 0),
            ("OutDatagrams", o),
            ("RcvbufErrors", 0),
            ("SndbufErrors", 0),
            ("InCsumErrors", 0),
            ("IgnoredMulti", 0),
            ("MemErrors", 0),
        ]
    };
    table(&mut out, "Udp", &udp(g(&s.udp_in), g(&s.udp_out)));
    table(&mut out, "UdpLite", &udp(0, 0));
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
        "raw" => super::raw::proc_net(ns, false),
        "raw6" => super::raw::proc_net(ns, true),
        "packet" => super::packet::proc_net(ns.id),
        "dev" => dev(ns),
        "route" => route(ns),
        "if_inet6" => if_inet6(ns),
        "sockstat" => sockstat(ns),
        "sockstat6" => sockstat6(ns),
        "snmp" => snmp(ns),
        _ => return None,
    })
}

pub const FILES: [&str; 14] = [
    "tcp",
    "tcp6",
    "udp",
    "udp6",
    "unix",
    "raw",
    "raw6",
    "packet",
    "dev",
    "route",
    "if_inet6",
    "sockstat",
    "sockstat6",
    "snmp",
];
