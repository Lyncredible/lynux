//! IP header fields of received UDP datagrams that smoltcp does not keep:
//! TTL (hop limit) and TOS (traffic class), for IP_RECVTTL, IP_RECVTOS,
//! IPV6_RECVHOPLIMIT and IPV6_RECVTCLASS. Recorded as frames arrive and
//! matched on receive by namespace, addresses, ports and a payload hash.
use crate::sync::SpinLock;
use alloc::collections::VecDeque;
use smoltcp::wire::{IpAddress, Ipv4Address, Ipv6Address};

struct Entry {
    ns: u64,
    dst: IpAddress,
    dport: u16,
    src: IpAddress,
    sport: u16,
    hash: u32,
    ttl: u8,
    tos: u8,
}

/// Recent datagrams; the oldest go first (unread or dropped ones age out).
static RECENT: SpinLock<VecDeque<Entry>> = SpinLock::new(VecDeque::new());
const MAX: usize = 1024;

/// FNV-1a over the payload and its length.
fn hash(payload: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5 ^ payload.len() as u32;
    for &b in payload {
        h = (h ^ b as u32).wrapping_mul(0x0100_0193);
    }
    h
}

/// Notes a received Ethernet frame if it carries a whole UDP datagram.
pub fn record(ns: u64, f: &[u8]) {
    let be16 = |b: &[u8]| u16::from_be_bytes([b[0], b[1]]);
    if f.len() < 14 {
        return;
    }
    let ip = &f[14..];
    let (src, dst, ttl, tos, udp) = match be16(&f[12..14]) {
        0x0800 if ip.len() >= 20 && ip[0] >> 4 == 4 => {
            let ihl = (ip[0] & 0xf) as usize * 4;
            // Fragments are reassembled by smoltcp: not matched.
            if ip[9] != 17 || be16(&ip[6..8]) & 0x3fff != 0 || ip.len() < ihl + 8 {
                return;
            }
            let src = Ipv4Address::new(ip[12], ip[13], ip[14], ip[15]);
            let dst = Ipv4Address::new(ip[16], ip[17], ip[18], ip[19]);
            (
                IpAddress::Ipv4(src),
                IpAddress::Ipv4(dst),
                ip[8],
                ip[1],
                &ip[ihl..],
            )
        }
        0x86dd if ip.len() >= 48 && ip[0] >> 4 == 6 && ip[6] == 17 => {
            let v6 = |b: &[u8]| {
                let mut a = [0u8; 16];
                a.copy_from_slice(b);
                IpAddress::Ipv6(Ipv6Address::from(a))
            };
            let tclass = (ip[0] << 4) | (ip[1] >> 4);
            (v6(&ip[8..24]), v6(&ip[24..40]), ip[7], tclass, &ip[40..])
        }
        _ => return,
    };
    let len = (be16(&udp[4..6]) as usize).clamp(8, udp.len());
    let e = Entry {
        ns,
        dst,
        dport: be16(&udp[2..4]),
        src,
        sport: be16(&udp[0..2]),
        hash: hash(&udp[8..len]),
        ttl,
        tos,
    };
    let mut q = RECENT.lock();
    if q.len() >= MAX {
        q.pop_front();
    }
    q.push_back(e);
}

/// The (TTL, TOS) of the oldest matching datagram, removed unless `peek`.
/// `dst`: its destination, when known.
pub fn take(
    ns: u64,
    dst: Option<IpAddress>,
    dport: u16,
    src: IpAddress,
    sport: u16,
    payload: &[u8],
    peek: bool,
) -> Option<(u8, u8)> {
    let h = hash(payload);
    let mut q = RECENT.lock();
    let i = q.iter().position(|e| {
        e.ns == ns
            && e.dport == dport
            && e.sport == sport
            && e.hash == h
            && same(e.src, src)
            && dst.is_none_or(|d| same(e.dst, d))
    })?;
    let r = (q[i].ttl, q[i].tos);
    if !peek {
        q.remove(i);
    }
    Some(r)
}

/// Addresses equal, an IPv4 one also as its v4-mapped IPv6 form.
fn same(a: IpAddress, b: IpAddress) -> bool {
    let v4 = |x: IpAddress| match x {
        IpAddress::Ipv4(v) => Some(v),
        IpAddress::Ipv6(v) => v.to_ipv4_mapped(),
    };
    a == b || v4(a).is_some_and(|x| v4(b) == Some(x))
}
