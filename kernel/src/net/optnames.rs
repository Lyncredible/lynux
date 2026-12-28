//! Which socket options exist, as on Linux 7.0 (found by tools/sweep):
//! for other names getsockopt and setsockopt fail, and for the levels of
//! protocols a socket doesn't have.
use super::netlink::AF_NETLINK;
use super::socket::{AF_INET, AF_INET6, AF_UNIX, SocketOps};
use crate::errno::*;

const SOL_SOCKET: i32 = 1;
const SOL_NETLINK: i32 = 270;
const SO_TYPE: i32 = 3;
const SO_PROTOCOL: i32 = 38;
const SO_DOMAIN: i32 = 39;

/// The error for an option `s` does not have. Packet sockets'
/// own level is left to them.
pub fn check(s: &dyn SocketOps, set: bool, level: i32, name: i32) -> KResult<()> {
    let there = |b: bool| if b { Ok(()) } else { Err(ENOPROTOOPT) };
    if level == SOL_SOCKET {
        // SO_INQ: unix sockets only, as sockopt::set knows.
        return there(if set {
            sol_set(name) || name == 84
        } else {
            sol_get(name)
        });
    }
    let dom = domain(s);
    if dom == AF_UNIX {
        return Err(EOPNOTSUPP);
    }
    if dom == AF_NETLINK && level == SOL_NETLINK {
        return there(
            matches!(name, 3..=5 | 8 | 10..=12)
                || if set { name < 3 && name > 0 } else { name == 9 },
        );
    }
    if dom != AF_INET && dom != AF_INET6 {
        return Ok(());
    }
    // Raw sockets' protocol is a number of the caller's.
    let (raw, proto) = (own(s, SO_TYPE) == 3, own(s, SO_PROTOCOL));
    let v6 = dom == AF_INET6;
    // Multicast routing (MRT_*, MRT6_*): not here. Linux gives this too,
    // unless the socket is a raw IGMP or ICMPv6 one.
    if (200..=212).contains(&name) && (level == 0 && !(raw && v6) || level == 41 && v6) {
        let known = if set {
            name != 206
        } else {
            (206..=208).contains(&name)
        };
        return Err(if level == 41 && raw && proto == 58 && !known {
            ENOPROTOOPT
        } else {
            EOPNOTSUPP
        });
    }
    match level {
        6 if !raw && proto == 6 => there(if set { tcp_set(name) } else { tcp_get(name) }),
        17 if !raw && proto == 17 => there(udp(set, name)),
        0 if !(raw && v6) => there(if set {
            ip_set(name) || raw && matches!(name, 3 | 22)
        } else {
            ip_get(name) || !raw && proto == 6 && name == 9
        }),
        41 if v6 => there(if set {
            ip6_set(name)
                || raw && matches!(name, 7 | 36)
                || raw && proto == 255 && name == 22
                || proto != 6 && matches!(name, 17 | 18)
        } else {
            ip6_get(name) || raw && matches!(name, 7 | 36) || !raw && proto == 6 && name == 6
        }),
        // ICMP_FILTER, ICMPV6_FILTER and IPV6_CHECKSUM.
        255 if raw && !v6 && proto != 1 && name == 1 => Err(EOPNOTSUPP),
        255 if raw && !v6 => there(proto == 1 && name == 1),
        58 if raw && v6 => there(proto == 58 && name == 1),
        255 if raw => there(matches!(name, 7 | 36)),
        // ip_getsockopt refuses the level, the others the option.
        _ if !set && !v6 => Err(EOPNOTSUPP),
        _ => Err(ENOPROTOOPT),
    }
}

pub fn is_inet(s: &dyn SocketOps) -> bool {
    matches!(domain(s), AF_INET | AF_INET6)
}

pub fn is_netlink(s: &dyn SocketOps) -> bool {
    domain(s) == 16 // AF_NETLINK
}

/// Whether its SO_TYPE is `ty`.
pub fn is_type(s: &dyn SocketOps, ty: i32) -> bool {
    own(s, SO_TYPE) == ty
}

pub fn is_tcp(s: &dyn SocketOps) -> bool {
    is_inet(s) && is_type(s, 1) && own(s, SO_PROTOCOL) == 6
}

pub fn is_udp(s: &dyn SocketOps) -> bool {
    is_inet(s) && is_type(s, 2) && own(s, SO_PROTOCOL) == 17
}

fn own(s: &dyn SocketOps, name: i32) -> i32 {
    s.getsockopt(SOL_SOCKET, name)
        .ok()
        .and_then(|v| Some(i32::from_le_bytes(v.get(..4)?.try_into().ok()?)))
        .unwrap_or(0)
}

fn domain(s: &dyn SocketOps) -> u16 {
    own(s, SO_DOMAIN) as u16
}

fn sol_get(n: i32) -> bool {
    matches!(n, 1..=21 | 25 | 26 | 28..=30 | 34..=49 | 55..=57 | 59..=67 | 69 | 71..=77 | 82 | 83)
}

fn sol_set(n: i32) -> bool {
    matches!(n, 1 | 2 | 5..=16 | 18 | 20 | 21 | 25..=27 | 29 | 32..=37 | 40..=47 | 49..=53
        | 60..=70 | 72..=76 | 80 | 82 | 83)
}

/// UDP_CORK, UDPLITE_*_CSCOV, UDP_ENCAP, UDP_NO_CHECK6_*, UDP_SEGMENT and
/// UDP_GRO.
fn udp(set: bool, n: i32) -> bool {
    matches!(n, 1 | 100..=104) || !set && matches!(n, 10 | 11)
}

fn ip_get(n: i32) -> bool {
    matches!(n, 1..=8 | 10..=15 | 18..=26 | 32..=34 | 41 | 48..=52)
}

fn ip_set(n: i32) -> bool {
    matches!(n, 1 | 2 | 4..=8 | 10..=13 | 15..=21 | 23..=26 | 32..=51)
}

fn tcp_get(n: i32) -> bool {
    matches!(n, 1..=13 | 16..=21 | 23..=31 | 33..=37 | 40..=46)
}

fn tcp_set(n: i32) -> bool {
    matches!(n, 1..=10 | 12..=14 | 16..=25 | 27 | 29..=34 | 36..=40 | 42 | 44..=46)
}

fn ip6_get(n: i32) -> bool {
    matches!(n, 1..=5 | 8 | 11 | 16..=19 | 22..=26 | 29..=33 | 48 | 49 | 51 | 53..=62 | 66 | 67
        | 70 | 72..=78)
}

fn ip6_set(n: i32) -> bool {
    matches!(n, 1..=6 | 8 | 11 | 16 | 19..=21 | 23..=35 | 42..=51 | 53..=60 | 62 | 66 | 67 | 70
        | 72..=78)
}
