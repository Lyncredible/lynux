//! Control messages of datagram sockets: what they set for one datagram, and,
//! for raw and ping sockets, what they tell of one received (Linux
//! ip_cmsg_send, ip6_datagram_send_ctl, ip_cmsg_recv_offset,
//! ip6_datagram_recv_ctl).
use super::NetNs;
use super::icmp::parse_ip;
use super::socket::*;
use crate::errno::*;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};
use core::sync::atomic::{AtomicU32, Ordering};
use smoltcp::wire::IpAddress;

/// What one datagram goes out with.
#[derive(Clone)]
pub struct SendCtl {
    pub tos: u8,
    /// The TTL / hop limit, 0 included (IPv6).
    pub ttl: u8,
    /// `ttl` came from an IP_TTL or IPV6_HOPLIMIT control message (multicast
    /// takes it over IP_MULTICAST_TTL and IPV6_MULTICAST_HOPS).
    pub mc_ttl: bool,
    /// The source address IP_PKTINFO / IPV6_PKTINFO chose.
    pub src: Option<IpAddress>,
    /// IP_PKTINFO chose none: one is picked, whatever the socket's.
    pub any: bool,
    /// The interface they chose (0: none).
    pub oif: u32,
    /// IPV6_DONTFRAG, if given.
    pub dontfrag: Option<bool>,
    /// UDP_SEGMENT: send it in datagrams of this size (0: as one).
    pub gso: u16,
    /// The mark and priority.
    pub sent: super::rxmeta::Sent,
}

impl SendCtl {
    /// A raw or ping socket's: header fields, interface, mark and priority.
    pub fn new(head: super::sockopt::Header, oif: u32, sent: super::rxmeta::Sent) -> SendCtl {
        SendCtl {
            tos: head.tos,
            ttl: head.ttl,
            mc_ttl: false,
            src: None,
            any: false,
            oif,
            dontfrag: None,
            gso: 0,
            sent,
        }
    }

    /// Change it as control messages `extra` say, for an IPv6 destination if
    /// `v6`. `oif` as given by the address and socket: IPv6's has to agree.
    pub fn read(&mut self, ns: &NetNs, v6: bool, extra: &[(i32, i32, Vec<u8>)]) -> KResult<()> {
        let link = |idx: u32| idx == 0 || ns.links.lock().iter().any(|l| l.index == idx);
        for (level, ty, d) in extra {
            let int = || match d.len() {
                4 => Ok(i32::from_ne_bytes(d[..4].try_into().unwrap())),
                _ => Err(EINVAL),
            };
            match (v6, *level, *ty) {
                (false, 0, IP_TOS) => {
                    let v = if d.len() == 1 { d[0] as i32 } else { int()? };
                    if !(0..=255).contains(&v) {
                        return Err(EINVAL);
                    }
                    self.tos = v as u8;
                    self.sent.prio = super::sockopt::tos_to_prio(v as u8);
                }
                (false, 0, IP_TTL) => {
                    let v = int()?;
                    if !(1..=255).contains(&v) {
                        return Err(EINVAL);
                    }
                    self.ttl = v as u8;
                    self.mc_ttl = true;
                }
                // struct in_pktinfo: ifindex, spec_dst (the source), addr.
                (false, 0, IP_PKTINFO) => {
                    if d.len() != 12 {
                        return Err(EINVAL);
                    }
                    let idx = u32::from_ne_bytes(d[..4].try_into().unwrap());
                    if !link(idx) {
                        return Err(ENODEV);
                    }
                    if idx != 0 {
                        self.oif = idx;
                    }
                    let a = Ipv4Addr::from(<[u8; 4]>::try_from(&d[4..8]).unwrap());
                    (self.src, self.any) = (None, true);
                    if !a.is_unspecified() {
                        // A loopback source only goes out a loopback interface.
                        if a.is_loopback() && idx != 0 && !ns.is_loopback_link(idx) {
                            return Err(EINVAL);
                        }
                        (self.src, self.any) = (Some(IpAddress::Ipv4(a)), false);
                    }
                }
                // -1 goes out as 0xff, as Linux 7.0 sends it.
                (true, IPPROTO_IPV6, IPV6_TCLASS) => {
                    let v = int()?;
                    if !(-1..=255).contains(&v) {
                        return Err(EINVAL);
                    }
                    self.tos = v as u8;
                }
                // -1: the socket's.
                (true, IPPROTO_IPV6, IPV6_HOPLIMIT) => match int()? {
                    -1 => {}
                    v @ 0..=255 => (self.ttl, self.mc_ttl) = (v as u8, true),
                    _ => return Err(EINVAL),
                },
                // struct in6_pktinfo: the source, ifindex.
                (true, IPPROTO_IPV6, IPV6_PKTINFO) => {
                    if d.len() != 20 {
                        return Err(EINVAL);
                    }
                    let idx = u32::from_ne_bytes(d[16..20].try_into().unwrap());
                    if idx != 0 && self.oif != 0 && idx != self.oif {
                        return Err(EINVAL);
                    }
                    if !link(idx) {
                        return Err(ENODEV);
                    }
                    self.oif = if idx != 0 { idx } else { self.oif };
                    let a = Ipv6Addr::from(<[u8; 16]>::try_from(&d[..16]).unwrap());
                    if !a.is_unspecified() {
                        // Loopback and link-local sources must be on the
                        // interface given (ipv6_chk_addr's strict check).
                        let strict = a.is_loopback() || a.is_unicast_link_local();
                        let ok = if strict && self.oif != 0 {
                            ns.owner(IpAddress::Ipv6(a)) == Some(self.oif)
                        } else {
                            ns.is_local(IpAddress::Ipv6(a))
                        };
                        if !ok {
                            return Err(EINVAL);
                        }
                        self.src = Some(IpAddress::Ipv6(a));
                    }
                }
                (true, IPPROTO_IPV6, IPV6_DONTFRAG) => {
                    self.dontfrag = match int()? {
                        v @ 0..=1 => Some(v == 1),
                        _ => return Err(EINVAL),
                    };
                }
                // The flow information (taken, not sent: smoltcp's flow
                // label is 0).
                (true, IPPROTO_IPV6, IPV6_FLOWINFO) => {
                    if d.len() < 4 {
                        return Err(EINVAL);
                    }
                }
                (_, SOL_SOCKET, ty) => sock_cmsg(ns, ty, d, &mut self.sent)?,
                (false, 0, _) | (true, IPPROTO_IPV6, _) => return Err(EINVAL),
                _ => {}
            }
        }
        Ok(())
    }
}

/// A SOL_SOCKET control message on a send, as Linux's
/// __sock_cmsg_send. Lynux has no SO_TXTIME or SO_TIMESTAMPING state,
/// so SCM_TXTIME and SCM_TS_OPT_ID always find them unset.
pub fn sock_cmsg(ns: &NetNs, ty: i32, d: &[u8], sent: &mut super::rxmeta::Sent) -> KResult<()> {
    use crate::task::cred::{CAP_NET_ADMIN, CAP_NET_RAW, ns_capable};
    let net = || ns_capable(&ns.owner, CAP_NET_RAW) || ns_capable(&ns.owner, CAP_NET_ADMIN);
    let u32_of = || -> KResult<u32> {
        if d.len() != 4 {
            return Err(EINVAL);
        }
        Ok(u32::from_ne_bytes(d[..4].try_into().unwrap()))
    };
    match ty {
        // SO_MARK.
        36 => {
            if !net() {
                return Err(EPERM);
            }
            sent.mark = u32_of()?;
        }
        // SO_TIMESTAMPING_OLD / _NEW: only the TX record flags.
        37 | 65 => {
            const TX_RECORD: u32 = 1 | 2 | 1 << 8 | 1 << 9 | 1 << 18;
            if u32_of()? & !TX_RECORD != 0 {
                return Err(EINVAL);
            }
        }
        // SCM_TXTIME (needs SO_TXTIME), SCM_TS_OPT_ID (needs
        // SOF_TIMESTAMPING_OPT_ID; never on TCP).
        61 | 81 => return Err(EINVAL),
        // SO_PRIORITY: 0..6 without CAP_NET_RAW / CAP_NET_ADMIN.
        12 => {
            let v = u32_of()?;
            if v > 6 && !net() {
                return Err(EPERM);
            }
            sent.prio = v;
        }
        // SCM_DEVMEM_DMABUF.
        79 => {
            u32_of()?;
        }
        _ => return Err(EINVAL),
    }
    Ok(())
}

/// Options that ask for a control message, in the order these come.
const ASKS: [(i32, i32); 24] = [
    (0, IP_PKTINFO),
    (0, 12), // IP_RECVTTL
    (0, 13), // IP_RECVTOS
    (0, 6),  // IP_RECVOPTS
    (0, 7),  // IP_RETOPTS
    (0, 18), // IP_PASSSEC
    (0, IP_RECVORIGDSTADDR),
    (0, 23), // IP_CHECKSUM
    (0, 25), // IP_RECVFRAGSIZE
    (41, IPV6_RECVPKTINFO),
    (41, IPV6_RECVHOPLIMIT),
    (41, IPV6_RECVTCLASS),
    (41, IPV6_FLOWINFO),
    (41, 53), // IPV6_RECVHOPOPTS
    (41, 55), // IPV6_RTHDRDSTOPTS
    (41, 56), // IPV6_RECVRTHDR
    (41, 58), // IPV6_RECVDSTOPTS
    (41, 2),  // IPV6_2292PKTINFO
    (41, 8),  // IPV6_2292HOPLIMIT
    (41, 3),  // IPV6_2292HOPOPTS
    (41, 4),  // IPV6_2292DSTOPTS
    (41, 5),  // IPV6_2292RTHDR
    (41, IPV6_RECVORIGDSTADDR),
    (41, 77), // IPV6_RECVFRAGSIZE
];

/// Which of `ASKS` a raw or ping socket has set.
#[derive(Default)]
pub struct Told(AtomicU32);

/// What there is to tell of a received packet.
#[derive(Clone)]
pub struct Got {
    pub src: IpAddress,
    pub dst: IpAddress,
    /// The interface it came by, and IPv4's address on it.
    pub ifindex: u32,
    pub spec: Ipv4Addr,
    pub ttl: u8,
    tos: u8,
    /// IPv6's class and flow label.
    flow: [u8; 4],
    /// Where a port is in UDP.
    port: [u8; 2],
    /// IP_CHECKSUM's value.
    pub sum: Option<u32>,
}

impl Got {
    pub fn of(packet: &[u8], ifindex: u32) -> Option<Got> {
        let (src, dst, ttl, data) = parse_ip(packet)?;
        let b = |i: usize| packet[i];
        let v6 = matches!(dst, IpAddress::Ipv6(_));
        Some(Got {
            src,
            dst,
            ifindex,
            spec: Ipv4Addr::UNSPECIFIED,
            ttl,
            tos: if v6 { b(0) << 4 | b(1) >> 4 } else { b(1) },
            flow: [b(0) & 15, b(1), b(2), b(3)],
            port: data.get(2..4).map_or([0; 2], |p| [p[0], p[1]]),
            sum: None,
        })
    }
}

impl Told {
    fn bit(level: i32, name: i32) -> Option<u32> {
        let i = ASKS.iter().position(|&a| a == (level, name))?;
        Some(1 << i)
    }

    /// Set option `name` if it is one of these.
    pub fn set(&self, level: i32, name: i32, val: &[u8]) -> Option<KResult<()>> {
        let bit = Self::bit(level, name)?;
        let v = match (val.first_chunk(), level) {
            (Some(b), _) => i32::from_ne_bytes(*b),
            (None, 0) if !val.is_empty() => val[0] as i32,
            _ => return Some(Err(EINVAL)),
        };
        match v != 0 {
            true => self.0.fetch_or(bit, Ordering::Relaxed),
            false => self.0.fetch_and(!bit, Ordering::Relaxed),
        };
        Some(Ok(()))
    }

    pub fn get(&self, level: i32, name: i32) -> Option<i32> {
        let bit = Self::bit(level, name)?;
        Some((self.0.load(Ordering::Relaxed) & bit != 0) as i32)
    }

    /// The control messages about `g`. Options and extension headers, and
    /// fragments' sizes, aren't told.
    pub fn tell(&self, g: &Got) -> Vec<(i32, i32, Vec<u8>)> {
        let on = self.0.load(Ordering::Relaxed);
        let int = |v: u8| (v as i32).to_ne_bytes().to_vec();
        let mut out = Vec::new();
        for (i, &(level, name)) in ASKS.iter().enumerate() {
            if on & 1 << i == 0 {
                continue;
            }
            let (ty, d) = match (g.dst, level, name) {
                (IpAddress::Ipv4(a), 0, IP_PKTINFO) => {
                    let mut d = g.ifindex.to_ne_bytes().to_vec();
                    d.extend_from_slice(&g.spec.octets());
                    d.extend_from_slice(&a.octets());
                    (name, d)
                }
                (IpAddress::Ipv4(_), 0, 12) => (IP_TTL, int(g.ttl)),
                (IpAddress::Ipv4(_), 0, 13) => (IP_TOS, alloc::vec![g.tos]),
                (IpAddress::Ipv4(a), 0, IP_RECVORIGDSTADDR) => {
                    // struct sockaddr_in.
                    let mut d = 2u16.to_ne_bytes().to_vec();
                    d.extend_from_slice(&g.port);
                    d.extend_from_slice(&a.octets());
                    d.extend_from_slice(&[0; 8]);
                    (name, d)
                }
                (IpAddress::Ipv4(_), 0, 23) => match g.sum {
                    Some(s) => (name, s.to_ne_bytes().to_vec()),
                    None => continue,
                },
                (IpAddress::Ipv6(a), 41, IPV6_RECVPKTINFO | 2) => {
                    let mut d = a.octets().to_vec();
                    d.extend_from_slice(&g.ifindex.to_ne_bytes());
                    (if name == 2 { 2 } else { IPV6_PKTINFO }, d)
                }
                (IpAddress::Ipv6(_), 41, IPV6_RECVHOPLIMIT) => (IPV6_HOPLIMIT, int(g.ttl)),
                (IpAddress::Ipv6(_), 41, 8) => (name, int(g.ttl)),
                (IpAddress::Ipv6(_), 41, IPV6_RECVTCLASS) => (IPV6_TCLASS, int(g.tos)),
                (IpAddress::Ipv6(_), 41, IPV6_FLOWINFO) if g.flow != [0; 4] => {
                    (name, g.flow.to_vec())
                }
                (IpAddress::Ipv6(a), 41, IPV6_RECVORIGDSTADDR) => {
                    // struct sockaddr_in6.
                    let mut d = 10u16.to_ne_bytes().to_vec();
                    d.extend_from_slice(&g.port);
                    d.extend_from_slice(&[0; 4]);
                    d.extend_from_slice(&a.octets());
                    let near = a.is_unicast_link_local() || a.is_multicast();
                    d.extend_from_slice(&(if near { g.ifindex } else { 0 }).to_ne_bytes());
                    (name, d)
                }
                _ => continue,
            };
            out.push((level, ty, d));
        }
        out
    }
}
