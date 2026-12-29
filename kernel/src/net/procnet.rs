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
    pub(super) local: IpEndpoint,
    pub(super) remote: IpEndpoint,
    pub(super) state: u8,
    pub(super) tx: usize,
    pub(super) rx: usize,
    pub(super) uid: u32,
    pub(super) ino: u64,
    /// In TIME-WAIT, for so many ms more.
    pub(super) left: Option<u64>,
    /// UDP: datagrams dropped (sk_drops).
    pub(super) drops: u32,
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
            left: None,
            drops: 0,
        }
    }
}

/// Linux's number for a TCP state (TCP_ESTABLISHED...); none once closed.
pub(super) fn tcp_code(state: smoltcp::socket::tcp::State) -> Option<u8> {
    use smoltcp::socket::tcp::State::*;
    Some(match state {
        Established => 1,
        SynSent => 2,
        SynReceived => 3,
        FinWait1 => 4,
        FinWait2 => 5,
        TimeWait => 6,
        CloseWait => 8,
        LastAck => 9,
        Listen => 0x0a,
        Closing => 0x0b,
        Closed => return None,
    })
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
    let mut rows: Vec<Row> = socks.iter().filter_map(|s| s.proc_row()).collect();
    if stream {
        rows.extend(backlog(ns, v6));
        rows.extend(orphans(ns, v6));
        rows.extend(time_waits(ns, v6));
    }
    drop(socks);
    for (i, r) in rows.iter().enumerate() {
        let w = if stream { 4 } else { 5 };
        let _ = write!(
            out,
            "{:w$}: {}:{:04X} {}:{:04X} {:02X} {:08X}:{:08X} {:02X}:{:08X} 00000000 {:5} {:8} {} ",
            i,
            hex(r.local.addr, v6),
            r.local.port,
            hex(r.remote.addr, v6),
            r.remote.port,
            r.state,
            r.tx,
            r.rx,
            if r.left.is_some() { 3 } else { 0 },
            r.left.unwrap_or(0) / 10,
            crate::userns::munge(r.uid, false),
            0,
            r.ino,
        );
        let udp;
        out.push_str(if r.left.is_some() {
            "3 0000000000000000"
        } else if stream {
            "1 0000000000000000 100 0 0 10 0"
        } else {
            udp = format!("2 0000000000000000 {}", r.drops);
            &udp
        });
        pad(&mut out, width);
    }
    out
}

/// End the last line of `out`, space-padded to `width` columns.
pub(super) fn pad(out: &mut String, width: usize) {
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
    let links = ns.links.lock().clone();
    for l in links.iter() {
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
const TCP_FIN_WAIT2: u8 = 5;
const TCP_TIME_WAIT: u8 = 6;

/// TCP connections closed by their programs: they have no inode.
pub(super) fn orphans(ns: &NetNs, v6: bool) -> Vec<Row> {
    use smoltcp::socket::tcp::{Socket, State};
    ns.with(|s| {
        let row = |(t, uid): (&Socket, u32)| {
            Some(Row {
                local: t.local_endpoint()?,
                remote: t.remote_endpoint()?,
                state: tcp_code(t.state())?,
                tx: t.send_queue(),
                rx: t.recv_queue(),
                // Linux keeps only a stub of those waiting for a FIN.
                uid: if t.state() == State::FinWait2 { 0 } else { uid },
                ino: 0,
                left: None,
                drops: 0,
            })
        };
        s.orphans(v6).filter_map(row).collect()
    })
}

/// Established connections waiting in the backlogs of a family's listeners:
/// Linux lists their sockets with inode 0 and the listener's owner.
pub(super) fn backlog(ns: &NetNs, v6: bool) -> Vec<Row> {
    backlog_handles(ns, v6)
        .into_iter()
        .map(|(r, _)| r)
        .collect()
}

/// `backlog`, with each connection's smoltcp socket.
pub(super) fn backlog_handles(ns: &NetNs, v6: bool) -> Vec<(Row, smoltcp::iface::SocketHandle)> {
    use smoltcp::socket::tcp::Socket;
    let mine: alloc::collections::BTreeMap<u64, u32> = {
        let socks: Vec<Arc<InetSocket>> =
            ns.inet.lock().iter().filter_map(|w| w.upgrade()).collect();
        (socks.iter())
            .filter(|s| s.kind() == (true, v6))
            .map(|s| {
                let (uid, ino) = s.proc_ids();
                (ino, uid)
            })
            .collect()
    };
    ns.with(|s| {
        let mut rows = Vec::new();
        for (ino, q) in s.listen_q.iter() {
            let Some(&uid) = mine.get(ino) else {
                continue;
            };
            for &h in q
                .handles
                .iter()
                .filter(|&&h| super::ListenQ::ready(&s.sockets, h))
            {
                let t = s.sockets.get::<Socket>(h);
                // A reset one is no longer hashed: not listed.
                let (Some(local), Some(remote), Some(state)) =
                    (t.local_endpoint(), t.remote_endpoint(), tcp_code(t.state()))
                else {
                    continue;
                };
                let row = Row {
                    local,
                    remote,
                    state,
                    tx: t.send_queue(),
                    rx: t.recv_queue(),
                    uid,
                    ino: 0,
                    left: None,
                    drops: 0,
                };
                rows.push((row, h));
            }
        }
        rows
    })
}

/// TCP connections in TIME-WAIT.
pub(super) fn time_waits(ns: &NetNs, v6: bool) -> Vec<Row> {
    let now = super::now();
    ns.with(|s| {
        let all = s.iface.time_waits().values().filter(|w| w.v6 == v6);
        let row = |w: &smoltcp::socket::tcp::TimeWait| Row {
            local: w.local,
            remote: w.remote,
            state: TCP_TIME_WAIT,
            tx: 0,
            rx: 0,
            uid: 0,
            ino: 0,
            left: Some(w.until.total_millis().saturating_sub(now.total_millis()) as u64),
            drops: 0,
        };
        all.map(row).collect()
    })
}

/// (in use, closed by their programs, time-wait) sockets of a kind: those
/// /proc/net lists, the orphans but in FIN_WAIT2 and the connections not
/// yet accepted but reset. Linux counts those waiting for a FIN with the
/// last.
fn inuse(ns: &NetNs, stream: bool, v6: bool) -> (usize, usize, usize) {
    let used = rows(ns, stream, v6).len();
    if !stream {
        return (used, 0, 0);
    }
    let orphans = orphans(ns, v6);
    let left = orphans.iter().filter(|r| r.state != TCP_FIN_WAIT2).count();
    let tw = ns.with(|s| s.iface.time_waits().values().filter(|w| w.v6 == v6).count());
    (
        used + left + unaccepted(ns, v6, false),
        left,
        tw + orphans.len() - left,
    )
}

/// Established connections in the listen backlogs of a family's listeners,
/// not yet accepted: Linux has made their sockets already. One reset since
/// is still allocated but no longer hashed: counted only with `reset`.
fn unaccepted(ns: &NetNs, v6: bool, reset: bool) -> usize {
    let mine: alloc::collections::BTreeSet<u64> = {
        let socks: Vec<Arc<InetSocket>> =
            ns.inet.lock().iter().filter_map(|w| w.upgrade()).collect();
        (socks.iter())
            .filter(|s| s.kind() == (true, v6))
            .map(|s| s.proc_ids().1)
            .collect()
    };
    ns.with(|s| {
        (s.listen_q.iter())
            .filter(|(ino, _)| mine.contains(ino))
            .map(|(_, q)| {
                (q.handles.iter())
                    .filter(|&&h| super::ListenQ::ready(&s.sockets, h))
                    .filter(|&&h| {
                        reset
                            || s.sockets.get::<smoltcp::socket::tcp::Socket>(h).state()
                                != smoltcp::socket::tcp::State::Closed
                    })
                    .count()
            })
            .sum()
    })
}

/// TCP sockets that Linux has and that have no InetSocket here: those not
/// yet accepted, and orphans but in FIN_WAIT2 (which become timewait ones).
fn tcp_extra(ns: &NetNs) -> usize {
    let left = [orphans(ns, false), orphans(ns, true)]
        .into_iter()
        .flatten()
        .filter(|r| r.state != TCP_FIN_WAIT2)
        .count();
    left + unaccepted(ns, false, true) + unaccepted(ns, true, true)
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
/// Live sockets in every namespace for /proc/slabinfo: TCP, TCPv6, UDP,
/// UDPv6 and all sockets (sock_inode_cache).
pub fn slab_socks() -> [usize; 5] {
    let mut n = [0; 5];
    for ns in super::ALL.lock().iter() {
        for s in ns.inet.lock().iter().filter_map(|w| w.upgrade()) {
            let (stream, v6) = s.kind();
            n[(!stream as usize) * 2 + v6 as usize] += 1;
        }
    }
    n[4] = super::SOCKETS.load(core::sync::atomic::Ordering::Relaxed);
    n
}

pub fn sockstat(ns: &NetNs) -> String {
    let inet = ns
        .inet
        .lock()
        .iter()
        .filter(|w| w.strong_count() > 0)
        .count();
    // sock_inuse_get: every socket of the namespace.
    let used = inet
        + tcp_extra(ns)
        + super::unix::count(ns.id)
        + netlink::count(ns.id)
        + super::icmp::count(ns)
        + super::raw::count(ns)
        + super::packet::diag_socks(ns.id).len();
    // tcp_sockets_allocated: every namespace's.
    let nss: Vec<Arc<NetNs>> = super::ALL.lock().clone();
    let alloc: usize = (nss.iter())
        .map(|n| {
            let socks: Vec<Arc<InetSocket>> =
                n.inet.lock().iter().filter_map(|w| w.upgrade()).collect();
            socks.iter().filter(|s| s.kind().0).count() + tcp_extra(n)
        })
        .sum();
    let (tcp, _, tw) = inuse(ns, true, false);
    let ((_, _, tw6), udp) = (inuse(ns, true, true), inuse(ns, false, false).0);
    // Every namespace's (tcp_orphan_count).
    let all: Vec<Arc<NetNs>> = super::ALL.lock().clone();
    let left: usize = (all.iter())
        .flat_map(|n| [orphans(n, false), orphans(n, true)])
        .flatten()
        .filter(|r| r.state != TCP_FIN_WAIT2)
        .count();
    format!(
        "sockets: used {used}\nTCP: inuse {} orphan {} tw {} alloc {alloc} mem 0\nUDP: inuse {udp} mem 0\nUDPLITE: inuse 0\nRAW: inuse {}\nFRAG: inuse 0 memory 0\n",
        tcp,
        left,
        tw + tw6,
        super::raw::diag_socks(ns, false).len(),
    )
}

pub fn sockstat6(ns: &NetNs) -> String {
    format!(
        "TCP6: inuse {}\nUDP6: inuse {}\nUDPLITE6: inuse 0\nRAW6: inuse {}\nFRAG6: inuse 0 memory 0\n",
        inuse(ns, true, true).0,
        inuse(ns, false, true).0,
        super::raw::diag_socks(ns, true).len(),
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
    let udp = |i, o, full, mem| {
        [
            ("InDatagrams", i),
            ("NoPorts", 0),
            ("InErrors", full + mem),
            ("OutDatagrams", o),
            ("RcvbufErrors", full),
            ("SndbufErrors", 0),
            ("InCsumErrors", 0),
            ("IgnoredMulti", 0),
            ("MemErrors", mem),
        ]
    };
    // Datagrams with no room in their socket's receive buffer.
    let (full, mem) = ns.with(|s| (s.iface.udp_rcvbuf_errors()[0], s.iface.udp_mem_errors()[0]));
    table(
        &mut out,
        "Udp",
        &udp(g(&s.udp_in), g(&s.udp_out), full as i64, mem as i64),
    );
    table(&mut out, "UdpLite", &udp(0, 0, 0, 0));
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
    let routes: Vec<_> = ns.fib.lock().iter().map(netlink::fib_route).collect();
    for r in routes
        .iter()
        // Not broadcast and multicast ones.
        .filter(|r| r.table == 254 && !matches!(r.ty, 3 | 5))
    {
        let name = links
            .iter()
            .find(|l| l.index == r.oif)
            .map_or("*", |l| l.name);
        let plen = r.dst.map_or(0, |c| c.prefix_len());
        let mask = if plen == 0 {
            0
        } else {
            u32::MAX << (32 - plen)
        };
        // RTF_UP, RTF_GATEWAY, RTF_HOST, RTF_REJECT
        let refuses = matches!(r.ty, super::fib::UNREACHABLE | 8);
        let flags = 1
            | if r.gw.is_some() { 2 } else { 0 }
            | if plen == 32 { 4 } else { 0 }
            | if refuses { 0x200 } else { 0 };
        let _ = write!(
            out,
            "{}\t{:08X}\t{:08X}\t{:04X}\t0\t0\t{}\t{:08X}\t0\t0\t0",
            name,
            le(r.dst.map(|c| c.address())),
            le(r.gw),
            flags,
            r.metric,
            u32::from_le_bytes(mask.to_be_bytes()),
        );
        pad(&mut out, 127);
    }
    out
}

/// ipv6_route as Linux's ipv6_route_native_seq_show: each table's routes,
/// and its root's null (reject) entry unless there is a default route.
fn ipv6_route(ns: &NetNs) -> String {
    let hex = |a: Ipv6Addr| -> String { a.octets().iter().map(|b| format!("{:02x}", b)).collect() };
    let z = hex(Ipv6Addr::UNSPECIFIED);
    let links = ns.links.lock().clone();
    let fib = ns.fib6.lock();
    let mut out = String::new();
    for t in fib.tables() {
        let mut default = false;
        for e in fib.iter().filter(|e| e.table == t) {
            default |= e.dst.prefix_len() == 0;
            let dev = links.iter().find(|l| l.index == e.oif);
            let _ = writeln!(
                out,
                "{} {:02x} {z} 00 {} {:08x} {:08x} 00000000 {:08x} {:>8}",
                hex(e.dst.address()),
                e.dst.prefix_len(),
                hex(e.gw.unwrap_or(Ipv6Addr::UNSPECIFIED)),
                e.metric,
                // References.
                if t == 255 { 2 } else { 1 },
                e.flags(),
                dev.map_or("", |l| l.name),
            );
        }
        if !default {
            let _ = writeln!(
                out,
                "{z} 00 {z} 00 {z} ffffffff 00000001 00000000 00200200 {:>8}",
                "lo"
            );
        }
    }
    out
}

/// rt6_stats: fib nodes, route nodes, allocated, entries, cache, dst
/// entries, discarded (Linux's fib6_stats).
fn rt6_stats(ns: &NetNs) -> String {
    let [nodes, with, n, gone] = ns.fib6.lock().stats();
    format!("{nodes:04x} {with:04x} 0000 {n:04x} 0000 0000 {gone:04x}\n")
}

/// The IPv4 FIB trie: the main table's routes and the local table's
/// (each address host LOCAL, its subnet's broadcast for prefixes under /31,
/// a loopback prefix host LOCAL), as fib_add_ifaddr adds them. With no
/// policy rules Linux merges the two tables into one trie.
fn fib(ns: &NetNs) -> super::fibtrie::Trie {
    let links = ns.links.lock().clone();
    let mut t = super::fibtrie::Trie::new();
    let routes: Vec<_> = ns.fib.lock().iter().map(netlink::fib_route).collect();
    for r in routes.iter().filter(|r| r.table == 254) {
        let (key, plen) = match r.dst {
            Some(IpCidr::Ipv4(c)) => (
                u32::from_be_bytes(c.network().address().octets()),
                c.prefix_len(),
            ),
            _ => (0, 0),
        };
        let what = if r.scope == 253 {
            "link UNICAST"
        } else {
            "universe UNICAST"
        };
        t.insert(key, plen, what);
    }
    for l in &links {
        // Each address adds its host route; a secondary shares its
        // primary's prefix and broadcast routes (Linux fib_add_ifaddr).
        let mut prefixes: Vec<(u32, u8)> = Vec::new();
        for c in &l.addrs {
            let (routed, spreads) = (c.routed, c.spreads());
            let IpCidr::Ipv4(c) = c.cidr else { continue };
            let a = u32::from_be_bytes(c.address().octets());
            let plen = c.prefix_len();
            let mask = if plen == 0 {
                0
            } else {
                u32::MAX << (32 - plen)
            };
            t.insert(a, 32, "host LOCAL");
            if !spreads || prefixes.contains(&(a & mask, plen)) {
                continue;
            }
            prefixes.push((a & mask, plen));
            if l.flags & super::IFF_LOOPBACK != 0 && plen < 32 && routed {
                t.insert(a & mask, plen, "host LOCAL");
            }
            if plen < 31 && l.up {
                t.insert(a | !mask, 32, "link BROADCAST");
            }
        }
    }
    t
}

/// fib_trie: the merged trie, under each table's name.
fn fib_trie(ns: &NetNs) -> String {
    let t = fib(ns);
    let mut out = String::new();
    for name in ["Main", "Local"] {
        out += name;
        out += ":\n";
        t.show(&mut out);
    }
    out
}

/// fib_triestat: each table's trie statistics; no lookups are counted.
fn fib_triestat(ns: &NetNs) -> String {
    let t = fib(ns);
    let mut out = String::from("Basic info: size of leaf: 48 bytes, size of tnode: 40 bytes.\n");
    for name in ["Main", "Local"] {
        out += name;
        out += ":\n";
        t.stats(&mut out);
        out += "\nCounters:\n---------\ngets = 0\nbacktracks = 0\nsemantic match passed = 0\n\
                semantic match miss = 0\nnull node hit= 0\nskipped node resize = 0\n\n";
    }
    out
}

/// /proc/net/mcfilter: the sources of multicast memberships.
fn mcfilter(ns: &NetNs) -> String {
    let mut s = String::from("Idx Device        MCA        SRC    INC    EXC\n");
    let links = ns.links.lock().clone();
    for l in links.iter() {
        for (g, src, inc, exc) in super::mcast::host_sources(ns.id, l.index) {
            let (g, src) = (g.to_bits(), src.to_bits());
            let _ = writeln!(
                s,
                "{:3} {:>6} {g:#010x} {src:#010x} {inc:6} {exc:6}",
                l.index, l.name
            );
        }
    }
    s
}

/// igmp as Linux's igmp_mc_seq_show: per interface its IPv4 groups,
/// newest first. No reports are sent, so timers and reporter stay 0.
fn igmp(ns: &NetNs) -> String {
    let mut out = String::from("Idx\tDevice    : Count Querier\tGroup    Users Timer\tReporter\n");
    let links = ns.links.lock().clone();
    for l in links.iter() {
        let groups = super::mcast::host_groups(ns.id, l.index, l.up);
        let _ = writeln!(
            out,
            "{}\t{:<10}: {:>5} {:>7}",
            l.index,
            l.name,
            groups.len(),
            "V3"
        );
        for (g, users) in groups {
            let _ = writeln!(
                out,
                "\t\t\t\t{:08X} {users:>5} 0:00000000\t\t0",
                u32::from_le_bytes(g.octets())
            );
        }
    }
    out
}

/// An interface's IPv6 groups, newest first, with users and Linux's flags:
/// the solicited-node group of each address (not on lo), all-nodes
/// ff02::1 and interface-local all-nodes ff01::1.
fn v6_groups(ns: u64, l: &super::Link) -> Vec<(Ipv6Addr, u32, u32)> {
    let mut g: Vec<(Ipv6Addr, u32, u32)> = Vec::new();
    if l.flags & super::IFF_LOOPBACK == 0 {
        for c in l.addrs.iter().rev() {
            let IpCidr::Ipv6(c6) = c.cidr else { continue };
            let o = c6.address().octets();
            let sol = Ipv6Addr::new(
                0xff02,
                0,
                0,
                0,
                0,
                1,
                0xff00 | o[13] as u16,
                u16::from_be_bytes([o[14], o[15]]),
            );
            match g.iter_mut().find(|e| e.0 == sol) {
                Some(e) => e.1 += 1,
                None => g.push((sol, 1, 4)),
            }
        }
    }
    g.push((Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1), 1, 0xc));
    g.push((Ipv6Addr::new(0xff01, 0, 0, 0, 0, 0, 0, 1), 1, 0x8));
    // Socket memberships: newer than the interface's own groups (listed
    // first, MAF_LOADED), or more users of one of them.
    let mut socks: Vec<(Ipv6Addr, u32, u32)> = Vec::new();
    for (a, n) in super::mcast::host_groups6(ns, l.index) {
        match g.iter_mut().find(|e| e.0 == a) {
            Some(e) => e.1 += n,
            None => socks.push((a, n, 4)),
        }
    }
    socks.extend(g);
    socks
}

/// igmp6 as Linux's igmp6_mc_seq_show.
fn igmp6(ns: &NetNs) -> String {
    let mut out = String::new();
    let links = ns.links.lock().clone();
    for l in links.iter() {
        for (a, users, flags) in v6_groups(ns.id, l) {
            let h: String = a.octets().iter().map(|b| format!("{:02x}", b)).collect();
            let _ = writeln!(
                out,
                "{:<4} {:<15} {h} {users:>5} {flags:08X} 0",
                l.index, l.name
            );
        }
    }
    out
}

/// dev_mcast as Linux's dev_mc_seq_show: the link-layer multicast
/// addresses of each Ethernet interface (none on lo).
fn dev_mcast(ns: &NetNs) -> String {
    let mut out = String::new();
    let links = ns.links.lock().clone();
    for l in links.iter() {
        if l.flags & super::IFF_LOOPBACK != 0 {
            continue;
        }
        let mut macs: Vec<[u8; 6]> = alloc::vec![[0x33, 0x33, 0, 0, 0, 1]];
        let v4 = super::mcast::host_groups(ns.id, l.index, l.up);
        let mut add = |m: [u8; 6]| {
            if !macs.contains(&m) {
                macs.push(m);
            }
        };
        for (g, _) in v4.iter().rev() {
            let o = g.octets();
            add([0x01, 0x00, 0x5e, o[1] & 0x7f, o[2], o[3]]);
        }
        for (a, _, flags) in v6_groups(ns.id, l).iter().rev() {
            // ff01::1 is not loaded into the device.
            if flags & 4 != 0 {
                let o = a.octets();
                add([0x33, 0x33, o[12], o[13], o[14], o[15]]);
            }
        }
        for m in macs {
            let h: String = m.iter().map(|b| format!("{:02x}", b)).collect();
            let _ = writeln!(out, "{:<4} {:<15} {:<5} {:<5} {h}", l.index, l.name, 1, 0);
        }
    }
    out
}

/// IPv6 addresses: address, index, prefix, scope, flags (permanent), name.
pub fn if_inet6(ns: &NetNs) -> String {
    let mut out = String::new();
    let links = ns.links.lock().clone();
    for l in links.iter() {
        for c in &l.addrs {
            let IpCidr::Ipv6(c6) = c.cidr else { continue };
            let a: Ipv6Addr = c6.address();
            let scope = if a.is_loopback() {
                0x10
            } else if a.is_unicast_link_local() {
                0x20
            } else if a.segments()[0] & 0xffc0 == 0xfec0 {
                0x40
            } else {
                0
            };
            let h: String = a.octets().iter().map(|b| format!("{:02x}", b)).collect();
            let _ = writeln!(
                out,
                "{} {:02x} {:02x} {:02x} {:02x} {:>8}",
                h,
                l.index,
                c6.prefix_len(),
                scope,
                c.flags() as u8,
                l.name
            );
        }
    }
    out
}

/// The file `name` of /proc/<pid>/net, for namespace `ns`.
const TCP_EXT: [&str; 135] = [
    "SyncookiesSent",
    "SyncookiesRecv",
    "SyncookiesFailed",
    "EmbryonicRsts",
    "PruneCalled",
    "RcvPruned",
    "OfoPruned",
    "OutOfWindowIcmps",
    "LockDroppedIcmps",
    "ArpFilter",
    "TW",
    "TWRecycled",
    "TWKilled",
    "PAWSActive",
    "PAWSEstab",
    "BeyondWindow",
    "TSEcrRejected",
    "PAWSOldAck",
    "PAWSTimewait",
    "DelayedACKs",
    "DelayedACKLocked",
    "DelayedACKLost",
    "ListenOverflows",
    "ListenDrops",
    "TCPHPHits",
    "TCPPureAcks",
    "TCPHPAcks",
    "TCPRenoRecovery",
    "TCPSackRecovery",
    "TCPSACKReneging",
    "TCPSACKReorder",
    "TCPRenoReorder",
    "TCPTSReorder",
    "TCPFullUndo",
    "TCPPartialUndo",
    "TCPDSACKUndo",
    "TCPLossUndo",
    "TCPLostRetransmit",
    "TCPRenoFailures",
    "TCPSackFailures",
    "TCPLossFailures",
    "TCPFastRetrans",
    "TCPSlowStartRetrans",
    "TCPTimeouts",
    "TCPLossProbes",
    "TCPLossProbeRecovery",
    "TCPRenoRecoveryFail",
    "TCPSackRecoveryFail",
    "TCPRcvCollapsed",
    "TCPBacklogCoalesce",
    "TCPDSACKOldSent",
    "TCPDSACKOfoSent",
    "TCPDSACKRecv",
    "TCPDSACKOfoRecv",
    "TCPAbortOnData",
    "TCPAbortOnClose",
    "TCPAbortOnMemory",
    "TCPAbortOnTimeout",
    "TCPAbortOnLinger",
    "TCPAbortFailed",
    "TCPMemoryPressures",
    "TCPMemoryPressuresChrono",
    "TCPSACKDiscard",
    "TCPDSACKIgnoredOld",
    "TCPDSACKIgnoredNoUndo",
    "TCPSpuriousRTOs",
    "TCPMD5NotFound",
    "TCPMD5Unexpected",
    "TCPMD5Failure",
    "TCPSackShifted",
    "TCPSackMerged",
    "TCPSackShiftFallback",
    "TCPBacklogDrop",
    "PFMemallocDrop",
    "TCPMinTTLDrop",
    "TCPDeferAcceptDrop",
    "IPReversePathFilter",
    "TCPTimeWaitOverflow",
    "TCPReqQFullDoCookies",
    "TCPReqQFullDrop",
    "TCPRetransFail",
    "TCPRcvCoalesce",
    "TCPOFOQueue",
    "TCPOFODrop",
    "TCPOFOMerge",
    "TCPChallengeACK",
    "TCPSYNChallenge",
    "TCPFastOpenActive",
    "TCPFastOpenActiveFail",
    "TCPFastOpenPassive",
    "TCPFastOpenPassiveFail",
    "TCPFastOpenListenOverflow",
    "TCPFastOpenCookieReqd",
    "TCPFastOpenBlackhole",
    "TCPSpuriousRtxHostQueues",
    "BusyPollRxPackets",
    "TCPAutoCorking",
    "TCPFromZeroWindowAdv",
    "TCPToZeroWindowAdv",
    "TCPWantZeroWindowAdv",
    "TCPSynRetrans",
    "TCPOrigDataSent",
    "TCPHystartTrainDetect",
    "TCPHystartTrainCwnd",
    "TCPHystartDelayDetect",
    "TCPHystartDelayCwnd",
    "TCPACKSkippedSynRecv",
    "TCPACKSkippedPAWS",
    "TCPACKSkippedSeq",
    "TCPACKSkippedFinWait2",
    "TCPACKSkippedTimeWait",
    "TCPACKSkippedChallenge",
    "TCPWinProbe",
    "TCPKeepAlive",
    "TCPMTUPFail",
    "TCPMTUPSuccess",
    "TCPDelivered",
    "TCPDeliveredCE",
    "TCPAckCompressed",
    "TCPZeroWindowDrop",
    "TCPRcvQDrop",
    "TCPWqueueTooBig",
    "TCPFastOpenPassiveAltKey",
    "TcpTimeoutRehash",
    "TcpDuplicateDataRehash",
    "TCPDSACKRecvSegs",
    "TCPDSACKIgnoredDubious",
    "TCPMigrateReqSuccess",
    "TCPMigrateReqFailure",
    "TCPPLBRehash",
    "TCPAORequired",
    "TCPAOBad",
    "TCPAOKeyNotFound",
    "TCPAOGood",
    "TCPAODroppedIcmps",
];
const IP_EXT: [&str; 18] = [
    "InNoRoutes",
    "InTruncatedPkts",
    "InMcastPkts",
    "OutMcastPkts",
    "InBcastPkts",
    "OutBcastPkts",
    "InOctets",
    "OutOctets",
    "InMcastOctets",
    "OutMcastOctets",
    "InBcastOctets",
    "OutBcastOctets",
    "InCsumErrors",
    "InNoECTPkts",
    "InECT1Pkts",
    "InECT0Pkts",
    "InCEPkts",
    "ReasmOverlaps",
];
const MPTCP_EXT: [&str; 76] = [
    "MPCapableSYNRX",
    "MPCapableSYNTX",
    "MPCapableSYNACKRX",
    "MPCapableACKRX",
    "MPCapableFallbackACK",
    "MPCapableFallbackSYNACK",
    "MPCapableSYNTXDrop",
    "MPCapableSYNTXDisabled",
    "MPCapableEndpAttempt",
    "MPFallbackTokenInit",
    "MPTCPRetrans",
    "MPJoinNoTokenFound",
    "MPJoinSynRx",
    "MPJoinSynBackupRx",
    "MPJoinSynAckRx",
    "MPJoinSynAckBackupRx",
    "MPJoinSynAckHMacFailure",
    "MPJoinAckRx",
    "MPJoinAckHMacFailure",
    "MPJoinRejected",
    "MPJoinSynTx",
    "MPJoinSynTxCreatSkErr",
    "MPJoinSynTxBindErr",
    "MPJoinSynTxConnectErr",
    "DSSNotMatching",
    "DSSCorruptionFallback",
    "DSSCorruptionReset",
    "InfiniteMapTx",
    "InfiniteMapRx",
    "DSSNoMatchTCP",
    "DataCsumErr",
    "OFOQueueTail",
    "OFOQueue",
    "OFOMerge",
    "NoDSSInWindow",
    "DuplicateData",
    "AddAddr",
    "AddAddrTx",
    "AddAddrTxDrop",
    "EchoAdd",
    "EchoAddTx",
    "EchoAddTxDrop",
    "PortAdd",
    "AddAddrDrop",
    "MPJoinPortSynRx",
    "MPJoinPortSynAckRx",
    "MPJoinPortAckRx",
    "MismatchPortSynRx",
    "MismatchPortAckRx",
    "RmAddr",
    "RmAddrDrop",
    "RmAddrTx",
    "RmAddrTxDrop",
    "RmSubflow",
    "MPPrioTx",
    "MPPrioRx",
    "MPFailTx",
    "MPFailRx",
    "MPFastcloseTx",
    "MPFastcloseRx",
    "MPRstTx",
    "MPRstRx",
    "SubflowStale",
    "SubflowRecover",
    "SndWndShared",
    "RcvWndShared",
    "RcvWndConflictUpdate",
    "RcvWndConflict",
    "MPCurrEstab",
    "Blackhole",
    "MPCapableDataFallback",
    "MD5SigFallback",
    "DssFallback",
    "SimultConnectFallback",
    "FallbackFailed",
    "WinProbe",
];
const SNMP6: [&str; 86] = [
    "Ip6InReceives",
    "Ip6InHdrErrors",
    "Ip6InTooBigErrors",
    "Ip6InNoRoutes",
    "Ip6InAddrErrors",
    "Ip6InUnknownProtos",
    "Ip6InTruncatedPkts",
    "Ip6InDiscards",
    "Ip6InDelivers",
    "Ip6OutForwDatagrams",
    "Ip6OutRequests",
    "Ip6OutDiscards",
    "Ip6OutNoRoutes",
    "Ip6ReasmTimeout",
    "Ip6ReasmReqds",
    "Ip6ReasmOKs",
    "Ip6ReasmFails",
    "Ip6FragOKs",
    "Ip6FragFails",
    "Ip6FragCreates",
    "Ip6InMcastPkts",
    "Ip6OutMcastPkts",
    "Ip6InOctets",
    "Ip6OutOctets",
    "Ip6InMcastOctets",
    "Ip6OutMcastOctets",
    "Ip6InBcastOctets",
    "Ip6OutBcastOctets",
    "Ip6InNoECTPkts",
    "Ip6InECT1Pkts",
    "Ip6InECT0Pkts",
    "Ip6InCEPkts",
    "Ip6OutTransmits",
    "Icmp6InMsgs",
    "Icmp6InErrors",
    "Icmp6OutMsgs",
    "Icmp6OutErrors",
    "Icmp6InCsumErrors",
    "Icmp6OutRateLimitHost",
    "Icmp6InDestUnreachs",
    "Icmp6InPktTooBigs",
    "Icmp6InTimeExcds",
    "Icmp6InParmProblems",
    "Icmp6InEchos",
    "Icmp6InEchoReplies",
    "Icmp6InGroupMembQueries",
    "Icmp6InGroupMembResponses",
    "Icmp6InGroupMembReductions",
    "Icmp6InRouterSolicits",
    "Icmp6InRouterAdvertisements",
    "Icmp6InNeighborSolicits",
    "Icmp6InNeighborAdvertisements",
    "Icmp6InRedirects",
    "Icmp6InMLDv2Reports",
    "Icmp6OutDestUnreachs",
    "Icmp6OutPktTooBigs",
    "Icmp6OutTimeExcds",
    "Icmp6OutParmProblems",
    "Icmp6OutEchos",
    "Icmp6OutEchoReplies",
    "Icmp6OutGroupMembQueries",
    "Icmp6OutGroupMembResponses",
    "Icmp6OutGroupMembReductions",
    "Icmp6OutRouterSolicits",
    "Icmp6OutRouterAdvertisements",
    "Icmp6OutNeighborSolicits",
    "Icmp6OutNeighborAdvertisements",
    "Icmp6OutRedirects",
    "Icmp6OutMLDv2Reports",
    "Udp6InDatagrams",
    "Udp6NoPorts",
    "Udp6InErrors",
    "Udp6OutDatagrams",
    "Udp6RcvbufErrors",
    "Udp6SndbufErrors",
    "Udp6InCsumErrors",
    "Udp6IgnoredMulti",
    "Udp6MemErrors",
    "UdpLite6InDatagrams",
    "UdpLite6NoPorts",
    "UdpLite6InErrors",
    "UdpLite6OutDatagrams",
    "UdpLite6RcvbufErrors",
    "UdpLite6SndbufErrors",
    "UdpLite6InCsumErrors",
    "UdpLite6MemErrors",
];

/// netstat: the TcpExt, IpExt and MPTcpExt counters (IpExt octets from the
/// links' byte counts).
pub fn netstat(ns: &NetNs) -> String {
    let mut out = String::new();
    table(&mut out, "TcpExt", &TCP_EXT.map(|k| (k, 0)));
    let (mut rx, mut tx) = (0, 0);
    for l in &ns.stats.link {
        rx += l.rx_bytes.load(Ordering::Relaxed) as i64;
        tx += l.tx_bytes.load(Ordering::Relaxed) as i64;
    }
    let ip = IP_EXT.map(|k| {
        (
            k,
            match k {
                "InOctets" => rx,
                "OutOctets" => tx,
                _ => 0,
            },
        )
    });
    table(&mut out, "IpExt", &ip);
    table(&mut out, "MPTcpExt", &MPTCP_EXT.map(|k| (k, 0)));
    out
}

/// snmp6: one "%-32s\t%lu" line per IPv6 counter.
fn snmp6() -> String {
    SNMP6.iter().map(|k| format!("{k:<32}\t0\n")).collect()
}

/// softnet_stat: a line of 15 counters per online CPU (the 13th is the CPU
/// number); no packets go through a backlog here.
fn softnet_stat() -> String {
    (0..crate::smp::ncpus())
        .map(|c| {
            let mut v = [0u32; 15];
            v[12] = c as u32;
            let l: Vec<String> = v.iter().map(|x| format!("{x:08x}")).collect();
            l.join(" ") + "\n"
        })
        .collect()
}

/// The empty socket tables Linux prints a header for (no such sockets).
const UDPLITE_HDR: &str = "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops            \n";
const V6_HDR: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n";
const RT_CACHE_HDR: &str = "Iface\tDestination\tGateway \tFlags\t\tRefCnt\tUse\tMetric\tSource\t\tMTU\tWindow\tIRTT\tTOS\tHHRef\tHHUptod\tSpecDst                          \n";

const PROTO_HDR: &str = "protocol  size sockets  memory press maxhdr  slab module     cl co di ac io in de sh ss gs se re bi br ha uh gp em\n";
/// Linux 7.0's protocols rows for the socket kinds Lynux has, in its order:
/// name, object size, and the columns after the socket count.
const PROTOS: [(&str, u32, &str); 12] = [
    (
        "PACKET",
        1664,
        "      -1   NI       0   no   kernel      n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n",
    ),
    (
        "PINGv6",
        1408,
        "      -1   NI       0   yes  kernel      y  y  y  n  n  y  n  n  y  y  y  y  y  y  n  y  y  n",
    ),
    (
        "RAWv6",
        1408,
        "      -1   NI       0   yes  kernel      y  y  y  n  y  y  y  n  y  y  y  y  y  y  y  y  n  n",
    ),
    (
        "UDPv6",
        1472,
        "       0   NI       0   yes  kernel      y  y  y  n  y  y  y  n  y  y  y  y  n  n  y  y  y  n",
    ),
    (
        "TCPv6",
        2560,
        "       0   no     320   yes  kernel      y  y  y  y  y  y  y  y  y  y  y  y  n  y  y  y  y  y",
    ),
    (
        "UNIX-STREAM",
        1152,
        "      -1   NI       0   yes  kernel      y  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n",
    ),
    (
        "UNIX",
        1152,
        "      -1   NI       0   yes  kernel      y  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n",
    ),
    (
        "PING",
        1056,
        "      -1   NI       0   yes  kernel      y  y  y  n  n  y  n  n  y  y  y  y  y  y  n  y  y  n",
    ),
    (
        "RAW",
        1216,
        "      -1   NI       0   yes  kernel      y  y  y  n  y  y  y  n  y  y  y  y  y  y  y  y  n  n",
    ),
    (
        "UDP",
        1344,
        "       0   NI       0   yes  kernel      y  y  y  n  y  y  y  n  y  y  y  y  n  n  y  y  y  n",
    ),
    (
        "TCP",
        2432,
        "       0   no     320   yes  kernel      y  y  y  y  y  y  y  y  y  y  y  y  n  y  y  y  y  y",
    ),
    (
        "NETLINK",
        1120,
        "      -1   NI       0   no   kernel      n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n  n",
    ),
];

/// protocols: each row's socket count is the namespace's in-use count, as
/// Linux's sock_prot_inuse_get: raw sockets while hashed, packet sockets
/// all along.
fn protocols(ns: &NetNs) -> String {
    let mut out = String::from(PROTO_HDR);
    for (name, size, rest) in PROTOS {
        let n = match name {
            "TCP" => inuse(ns, true, false).0,
            "TCPv6" => inuse(ns, true, true).0,
            "UDP" => inuse(ns, false, false).0,
            "UDPv6" => inuse(ns, false, true).0,
            "UNIX-STREAM" => super::unix::count_type(ns.id, true),
            "UNIX" => super::unix::count_type(ns.id, false),
            "NETLINK" => netlink::count(ns.id),
            "PING" => super::icmp::inuse(ns, false),
            "RAW" => super::raw::diag_socks(ns, false).len(),
            "RAWv6" => super::raw::diag_socks(ns, true).len(),
            "PACKET" => super::packet::diag_socks(ns.id).len(),
            "PINGv6" => super::icmp::inuse(ns, true),
            _ => 0,
        };
        out += &format!("{name:<9} {size:>4} {n:>6}{rest}\n");
    }
    out
}

/// xfrm_stat: "%-24s\t%lu" per counter (no IPsec here).
const XFRM: [&str; 32] = [
    "XfrmInError",
    "XfrmInBufferError",
    "XfrmInHdrError",
    "XfrmInNoStates",
    "XfrmInStateProtoError",
    "XfrmInStateModeError",
    "XfrmInStateSeqError",
    "XfrmInStateExpired",
    "XfrmInStateMismatch",
    "XfrmInStateInvalid",
    "XfrmInTmplMismatch",
    "XfrmInNoPols",
    "XfrmInPolBlock",
    "XfrmInPolError",
    "XfrmOutError",
    "XfrmOutBundleGenError",
    "XfrmOutBundleCheckError",
    "XfrmOutNoStates",
    "XfrmOutStateProtoError",
    "XfrmOutStateModeError",
    "XfrmOutStateSeqError",
    "XfrmOutStateExpired",
    "XfrmOutPolBlock",
    "XfrmOutPolDead",
    "XfrmOutPolError",
    "XfrmFwdHdrError",
    "XfrmOutStateInvalid",
    "XfrmAcquireError",
    "XfrmOutStateDirError",
    "XfrmInStateDirError",
    "XfrmInIptfsError",
    "XfrmOutNoQueueSpace",
];

/// /proc/net's directories.
pub const DIRS: [&str; 3] = ["dev_snmp6", "netfilter", "stat"];

/// The files of /proc/net directory `dir`: dev_snmp6 has one per
/// interface (each is IPv6-capable here).
pub fn dir_files(ns: &NetNs, dir: &str) -> Vec<&'static str> {
    match dir {
        "dev_snmp6" => ns.links.lock().iter().map(|l| l.name).collect(),
        "netfilter" => alloc::vec!["nf_log"],
        "stat" => alloc::vec!["arp_cache", "ndisc_cache", "rt_cache"],
        _ => Vec::new(),
    }
}

/// Columns of /proc/net/stat/{arp,ndisc}_cache (Linux's neigh_stat_seq_show).
const NEIGH_STAT_HDR: &str = "entries  allocs   destroys hash_grows lookups  hits     res_failed rcv_probes_mcast rcv_probes_ucast periodic_gc_runs forced_gc_runs unresolved_discards table_fulls\n";
const RT_STAT_HDR: &str = "entries  in_hit   in_slow_tot in_slow_mc in_no_route in_brd   in_martian_dst in_martian_src out_hit  out_slow_tot out_slow_mc gc_total gc_ignored gc_goal_miss gc_dst_overflow in_hlist_search out_hlist_search\n";

/// A file of /proc/net directory `dir`.
pub fn dir_file(ns: &NetNs, dir: &str, name: &str) -> Option<String> {
    if !dir_files(ns, dir).contains(&name) {
        return None;
    }
    let z = |n: usize| alloc::vec!["00000000"; n];
    // A line of zero counters per CPU, laid out under the header's columns.
    let per_cpu = |hdr: &str| -> String {
        let cols: Vec<usize> = hdr
            .trim_end()
            .split(' ')
            .filter(|c| !c.is_empty())
            .map(|c| c.len())
            .collect();
        let line: Vec<String> = z(cols.len())
            .iter()
            .zip(&cols)
            .map(|(v, w)| format!("{v:<w$}", w = (*w).max(8)))
            .collect();
        let line = String::from(line.join(" ").trim_end()) + "\n";
        let mut out = String::from(hdr);
        for _ in 0..crate::smp::ncpus() {
            out += &line;
        }
        out
    };
    Some(match (dir, name) {
        ("dev_snmp6", n) => {
            let idx = ns
                .links
                .lock()
                .iter()
                .find(|l| l.name == n)
                .map_or(0, |l| l.index);
            let mut out = format!("{:<32}\t{idx}\n", "ifIndex");
            // Rate limiting is counted per namespace, not per device.
            for k in SNMP6
                .iter()
                .take_while(|k| !k.starts_with("Udp"))
                .filter(|k| **k != "Icmp6OutRateLimitHost")
            {
                let _ = writeln!(out, "{k:<32}\t0");
            }
            out
        }
        // Each protocol family, without a logger.
        ("netfilter", _) => (0..11).map(|i| format!("{i:2} NONE ()\n")).collect(),
        ("stat", "rt_cache") => per_cpu(RT_STAT_HDR),
        ("stat", _) => per_cpu(NEIGH_STAT_HDR),
        _ => return None,
    })
}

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
        "netlink" => netlink::proc_net(ns.id),
        "dev" => dev(ns),
        "route" => route(ns),
        "if_inet6" => if_inet6(ns),
        "sockstat" => sockstat(ns),
        "sockstat6" => sockstat6(ns),
        "snmp" => snmp(ns),
        "netstat" => netstat(ns),
        "snmp6" => snmp6(),
        "softnet_stat" => softnet_stat(),
        // PSCHED_TICKS2NS(1), NSEC_PER_USEC, 1000000, NSEC_PER_SEC
        "psched" => "000003e8 00000040 000f4240 3b9aca00\n".into(),
        "arp" => super::neigh::proc_net(ns),
        "ptype" => "Type Device      Function\n0800          ip_rcv\n0806          arp_rcv\n86dd          ipv6_rcv\n".into(),
        "udplite" => UDPLITE_HDR.into(),
        "icmp" => super::icmp::proc_net(ns, false),
        "icmp6" => super::icmp::proc_net(ns, true),
        "udplite6" => V6_HDR.into(),
        "rt_cache" => RT_CACHE_HDR.into(),
        "protocols" => protocols(ns),
        "igmp" => igmp(ns),
        "fib_trie" => fib_trie(ns),
        "fib_triestat" => fib_triestat(ns),
        "ipv6_route" => ipv6_route(ns),
        "rt6_stats" => rt6_stats(ns),
        "igmp6" => igmp6(ns),
        "dev_mcast" => dev_mcast(ns),
        "xfrm_stat" => XFRM.iter().map(|k| format!("{k:<24}\t0\n")).collect(),
        // 256 realms of struct ip_rt_acct (four u32s), all zero.
        "rt_acct" => "\0".repeat(4096),
        // No IPv6 anycast addresses.
        "anycast6" => String::new(),
        "connector" => "Name            ID\n".into(),
        "ip6_flowlabel" => "Label S Owner  Users  Linger Expires  Dst                              Opt\n".into(),
        "ip6_mr_cache" => "Group                            Origin                           Iif      Pkts  Bytes     Wrong  Oifs\n".into(),
        "ip6_mr_vif" => "Interface      BytesIn  PktsIn  BytesOut PktsOut Flags\n".into(),
        "ip_mr_cache" => "Group    Origin   Iif     Pkts    Bytes    Wrong Oifs\n".into(),
        "ip_mr_vif" => "Interface      BytesIn  PktsIn  BytesOut PktsOut Flags Local    Remote\n".into(),
        "mcfilter" => mcfilter(ns),
        "mcfilter6" => "Idx Device                Multicast Address                   Source Address    INC    EXC\n".into(),
        "wireless" => "Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE\n face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22\n".into(),
        _ => return None,
    })
}

pub const FILES: [&str; 46] = [
    "tcp",
    "tcp6",
    "udp",
    "udp6",
    "unix",
    "raw",
    "raw6",
    "packet",
    "netlink",
    "dev",
    "route",
    "if_inet6",
    "sockstat",
    "sockstat6",
    "snmp",
    "netstat",
    "snmp6",
    "softnet_stat",
    "psched",
    "arp",
    "ptype",
    "udplite",
    "udplite6",
    "icmp",
    "icmp6",
    "rt_cache",
    "protocols",
    "xfrm_stat",
    "rt_acct",
    "anycast6",
    "connector",
    "ip6_flowlabel",
    "ip6_mr_cache",
    "ip6_mr_vif",
    "ip_mr_cache",
    "ip_mr_vif",
    "mcfilter",
    "mcfilter6",
    "wireless",
    "igmp",
    "igmp6",
    "dev_mcast",
    "ipv6_route",
    "rt6_stats",
    "fib_trie",
    "fib_triestat",
];
