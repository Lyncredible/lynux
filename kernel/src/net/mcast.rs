//! Multicast for UDP sockets (net/ipv4/igmp.c, ip_sockglue.c, for IPv6
//! mcast.c and ipv6_sockglue.c):
//! group membership per socket, IP_MULTICAST_{TTL,LOOP,IF,ALL}, and
//! delivery of a datagram to every matching socket (smoltcp hands a
//! datagram to one socket only, so multicast UDP never reaches it).
//!
//! A host joins a group on an interface while any of its sockets is a
//! member there (224.0.0.1, all-hosts, always). A datagram for a group the
//! host joined on the arriving interface goes to each socket bound to its
//! port, with no address or that group, not connected elsewhere, and either
//! a member on that interface or IP_MULTICAST_ALL (the default).
//! A membership may be limited to some sources, or refuse some (Linux
//! ip_mc_source, ip_mc_msfilter). No IGMP or MLD reports are sent.
//!
//! For IPv6 it is the same, but a member on any interface hears the group.
//! An AF_INET6 socket also takes IPv4's, unless it is limited to IPv6.

use super::icmperr::Errors;
use super::socket::{
    AF_INET, AF_INET6, IP_MSFILTER, IP_MULTICAST_IF, IP_MULTICAST_LOOP, IP_MULTICAST_TTL,
    MCAST_MSFILTER, int_opt,
};
use crate::errno::*;
use crate::sync::SpinLock;
use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};
use smoltcp::iface::Device;
use smoltcp::wire::{IpAddress, IpEndpoint, IpVersion};

/// net.ipv4.igmp_max_memberships.
pub const MAX_MEMBERSHIPS: usize = 20;
/// net.ipv4.igmp_max_msf.
pub const MAX_SOURCES: usize = 10;
/// Bytes queued per socket before further datagrams are dropped.
const QUEUE_BYTES: usize = 128 * 1024;
const IPV6_MULTICAST_IF: i32 = 17;
const IPV6_MULTICAST_HOPS: i32 = 18;
const IPV6_MULTICAST_LOOP: i32 = 19;
const IPV6_ADD_MEMBERSHIP: i32 = 20;
const IPV6_DROP_MEMBERSHIP: i32 = 21;
const IPV6_MULTICAST_ALL: i32 = 29;
const IP_MULTICAST_ALL: i32 = 49;
const MCAST_JOIN_GROUP: i32 = 42;
const MCAST_LEAVE_GROUP: i32 = 45;
const IP_ADD_MEMBERSHIP: i32 = 35;
const IP_DROP_MEMBERSHIP: i32 = 36;
const IP_UNBLOCK_SOURCE: i32 = 37;
const IP_BLOCK_SOURCE: i32 = 38;
const IP_ADD_SOURCE_MEMBERSHIP: i32 = 39;
const IP_DROP_SOURCE_MEMBERSHIP: i32 = 40;
const MCAST_BLOCK_SOURCE: i32 = 43;
const MCAST_UNBLOCK_SOURCE: i32 = 44;
const MCAST_JOIN_SOURCE_GROUP: i32 = 46;
const ALL_HOSTS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 1);

pub struct Dgram {
    pub data: Vec<u8>,
    pub from: IpEndpoint,
    /// The group it was sent to.
    pub to: IpAddress,
    /// Its IP header's TTL and TOS.
    pub hops: (u8, u8),
    /// The interface it arrived on.
    pub ifindex: u32,
    pub sent: super::rxmeta::Sent,
}

/// A membership.
pub struct Group {
    pub addr: Ipv4Addr,
    pub ifindex: u32,
    /// Only `srcs` are wanted, else all but them.
    pub include: bool,
    /// None: never set, or cleared by a filter without sources.
    pub srcs: Option<Vec<Ipv4Addr>>,
}

impl Group {
    fn is(&self, addr: Ipv4Addr, ifindex: u32) -> bool {
        self.addr == addr && self.ifindex == ifindex
    }
    fn wants(&self, src: Ipv4Addr) -> bool {
        self.srcs.as_ref().is_some_and(|s| s.contains(&src)) == self.include
    }
}

pub struct State {
    /// Mirrors of the socket's bound port, address and peer.
    pub port: u16,
    pub bound: Option<IpAddress>,
    pub remote: Option<IpEndpoint>,
    /// The IP version it takes, if not both.
    pub only: Option<IpVersion>,
    pub ttl: u8,
    pub mc_loop: bool,
    pub all: bool,
    /// IP_MULTICAST_IF: interface index and address (0 and unspecified:
    /// by route).
    pub ifindex: u32,
    pub ifaddr: Ipv4Addr,
    pub groups: Vec<Group>,
    /// IPv6 options (AF_INET6 sockets): IPV6_MULTICAST_HOPS, _LOOP, _IF
    /// and _ALL.
    pub hops6: u8,
    pub loop6: bool,
    pub oif6: u32,
    pub all6: bool,
    /// IPv6 memberships: (group, interface index).
    pub groups6: Vec<(Ipv6Addr, u32)>,
    pub q: VecDeque<Dgram>,
    qbytes: usize,
    /// UDP_GRO
    pub gro: bool,
}

impl Default for State {
    fn default() -> State {
        State {
            port: 0,
            bound: None,
            remote: None,
            only: None,
            ttl: 1,
            mc_loop: true,
            all: true,
            ifindex: 0,
            ifaddr: Ipv4Addr::UNSPECIFIED,
            groups: Vec::new(),
            hops6: 1,
            loop6: true,
            oif6: 0,
            all6: true,
            groups6: Vec::new(),
            q: VecDeque::new(),
            qbytes: 0,
            gro: false,
        }
    }
}

impl State {
    pub fn group(&mut self, addr: Ipv4Addr, ifindex: u32) -> Option<&mut Group> {
        self.groups.iter_mut().find(|g| g.is(addr, ifindex))
    }

    /// Become a member, of no source yet if `include`.
    pub fn join(&mut self, addr: Ipv4Addr, ifindex: u32, include: bool) -> KResult<()> {
        if self.group(addr, ifindex).is_some() {
            return Err(EADDRINUSE);
        }
        if self.groups.len() >= MAX_MEMBERSHIPS {
            return Err(ENOBUFS);
        }
        self.groups.push(Group {
            addr,
            ifindex,
            include,
            srcs: None,
        });
        Ok(())
    }

    fn leave(&mut self, addr: Ipv4Addr, ifindex: u32) -> KResult<()> {
        let n = self.groups.len();
        self.groups.retain(|g| !g.is(addr, ifindex));
        (self.groups.len() < n).then_some(()).ok_or(EADDRNOTAVAIL)
    }

    /// ip_mc_source: add or remove source `src` of a membership, as one
    /// wanted (`include`) or refused.
    pub fn source(
        &mut self,
        addr: Ipv4Addr,
        ifindex: u32,
        src: Ipv4Addr,
        add: bool,
        include: bool,
    ) -> KResult<()> {
        let g = self.group(addr, ifindex).ok_or(EINVAL)?;
        if g.include != include {
            // Only a membership without a source list changes sides.
            if g.srcs.is_some() {
                return Err(EINVAL);
            }
            g.include = include;
        }
        if add {
            let l = g.srcs.get_or_insert_default();
            if l.len() >= MAX_SOURCES {
                return Err(ENOBUFS);
            }
            if l.contains(&src) {
                return Err(EADDRNOTAVAIL);
            }
            l.push(src);
            return Ok(());
        }
        let l = g.srcs.as_mut().ok_or(EADDRNOTAVAIL)?;
        let i = l.iter().position(|&s| s == src).ok_or(EADDRNOTAVAIL)?;
        if l.len() == 1 && include {
            // No source wanted: not a member.
            return self.leave(addr, ifindex);
        }
        l.remove(i);
        Ok(())
    }

    /// ip_mc_msfilter: replace a membership's sources.
    pub fn set_filter(
        &mut self,
        addr: Ipv4Addr,
        ifindex: u32,
        include: bool,
        srcs: Vec<Ipv4Addr>,
    ) -> KResult<()> {
        if include && srcs.is_empty() {
            return self.leave(addr, ifindex);
        }
        let g = self.group(addr, ifindex).ok_or(EINVAL)?;
        g.include = include;
        g.srcs = Some(srcs).filter(|s| !s.is_empty());
        Ok(())
    }

    pub fn pop(&mut self) -> Option<Dgram> {
        let d = self.q.pop_front()?;
        self.qbytes -= d.data.len();
        Some(d)
    }

    /// Bytes in the queue.
    pub fn queued(&self) -> usize {
        self.qbytes
    }
}

/// A socket's multicast state. Kept apart from the socket so the receive
/// path (under the stack lock) can reach it without the socket's locks.
pub struct Mc {
    ns: u64,
    /// A UDP socket; others get nothing from here.
    udp: bool,
    device: Device,
    errors: Weak<Errors>,
    pub st: SpinLock<State>,
}

static ALL: SpinLock<Vec<Weak<Mc>>> = SpinLock::new(Vec::new());

impl Mc {
    /// IP_MSFILTER and MCAST_MSFILTER read: `val` names the membership and
    /// has room for some of its sources; the bytes that replace it.
    pub fn filter(&self, ns: &super::NetNs, name: i32, val: &[u8]) -> KResult<Vec<u8>> {
        let int = |o: usize| u32::from_le_bytes(val[o..o + 4].try_into().unwrap());
        let ip = |o: usize| Ipv4Addr::new(val[o], val[o + 1], val[o + 2], val[o + 3]);
        let old = name == IP_MSFILTER;
        let (mode, count, list) = if old { (8, 12, 16) } else { (136, 140, 144) };
        if val.len() < list {
            return Err(EINVAL);
        }
        if !old && u16::from_le_bytes([val[8], val[9]]) != AF_INET {
            return Err(EINVAL);
        }
        let (g, a, i) = match old {
            true => (ip(0), ip(4), 0),
            false => (ip(12), Ipv4Addr::UNSPECIFIED, int(0)),
        };
        if !g.is_multicast() {
            return Err(EINVAL);
        }
        let d = match old {
            true => ns.mc_dev(g, a, i).ok_or(ENODEV)?,
            false => i,
        };
        let mut m = self.st.lock();
        let g = m.group(g, d).ok_or(EADDRNOTAVAIL)?;
        let srcs = g.srcs.as_deref().unwrap_or_default();
        let mut out = val[..list].to_vec();
        out[mode..mode + 4].copy_from_slice(&(g.include as u32).to_le_bytes());
        out[count..count + 4].copy_from_slice(&(srcs.len() as u32).to_le_bytes());
        for s in srcs.iter().take(int(count) as usize) {
            if old {
                out.extend_from_slice(&s.octets());
            } else {
                let at = out.len();
                out.resize(at + 128, 0);
                out[at..at + 2].copy_from_slice(&AF_INET.to_le_bytes());
                out[at + 4..at + 8].copy_from_slice(&s.octets());
            }
        }
        Ok(out)
    }

    /// Of a UDP socket if `udp`, an AF_INET6 one if `v6`.
    pub fn new(ns: u64, udp: bool, v6: bool, device: Device, errors: &Arc<Errors>) -> Arc<Mc> {
        let m = Arc::new(Mc {
            ns,
            udp,
            device,
            errors: Arc::downgrade(errors),
            // inet6_create leaves IP_MULTICAST_ALL off.
            st: SpinLock::new(State {
                all: !v6,
                ..State::default()
            }),
        });
        let mut all = ALL.lock();
        all.retain(|w| w.strong_count() > 0);
        all.push(Arc::downgrade(&m));
        m
    }

    /// IPv6 multicast options of an AF_INET6 socket, as Linux's
    /// ipv6_setsockopt and ipv6_sock_mc_join / _drop. Memberships are kept
    /// (and listed in /proc/net/igmp6).
    pub fn set6(&self, ns: &super::NetNs, stream: bool, name: i32, val: &[u8]) -> KResult<()> {
        let int = || -> KResult<i32> {
            if val.len() < 4 {
                return Err(EINVAL);
            }
            Ok(i32::from_le_bytes(val[..4].try_into().unwrap()))
        };
        let (join, group, ifindex) = match name {
            IPV6_MULTICAST_LOOP => {
                let v = int()?;
                if v != 0 && v != 1 {
                    return Err(EINVAL);
                }
                self.st.lock().loop6 = v == 1;
                return Ok(());
            }
            IPV6_MULTICAST_HOPS => {
                if stream {
                    return Err(ENOPROTOOPT);
                }
                let v = int()?;
                if !(-1..=255).contains(&v) {
                    return Err(EINVAL);
                }
                self.st.lock().hops6 = if v == -1 { 1 } else { v as u8 };
                return Ok(());
            }
            IPV6_MULTICAST_ALL => {
                let v = int()?;
                self.st.lock().all6 = v != 0;
                return Ok(());
            }
            IPV6_MULTICAST_IF => {
                if stream {
                    return Err(ENOPROTOOPT);
                }
                let v = ns.group_if(val)?;
                self.st.lock().oif6 = v;
                return Ok(());
            }
            IPV6_ADD_MEMBERSHIP | IPV6_DROP_MEMBERSHIP => {
                // struct ipv6_mreq.
                if val.len() < 20 {
                    return Err(EINVAL);
                }
                if stream {
                    return Err(EPROTO);
                }
                let g: [u8; 16] = val[..16].try_into().unwrap();
                let i = u32::from_le_bytes(val[16..20].try_into().unwrap());
                (name == IPV6_ADD_MEMBERSHIP, Ipv6Addr::from(g), i)
            }
            // MCAST_JOIN_GROUP / MCAST_LEAVE_GROUP: struct group_req.
            _ => {
                if val.len() < 136 {
                    return Err(EINVAL);
                }
                if u16::from_le_bytes([val[8], val[9]]) != AF_INET6 {
                    return Err(EADDRNOTAVAIL);
                }
                let i = u32::from_le_bytes(val[..4].try_into().unwrap());
                let g: [u8; 16] = val[16..32].try_into().unwrap();
                (name == MCAST_JOIN_GROUP, Ipv6Addr::from(g), i)
            }
        };
        if !group.is_multicast() {
            return Err(EINVAL);
        }
        let mut m = self.st.lock();
        // Linux's list is newest first: a leave with ifindex 0 drops the
        // newest matching join.
        let pos = m
            .groups6
            .iter()
            .rposition(|&(g, d)| g == group && (ifindex == 0 || d == ifindex));
        if !join {
            m.groups6.remove(pos.ok_or(EADDRNOTAVAIL)?);
            return Ok(());
        }
        if pos.is_some() {
            return Err(EADDRINUSE);
        }
        // sock_kmalloc of 56 bytes each within optmem_max (131072), before
        // the interface lookup.
        if m.groups6.len() >= 2340 {
            return Err(ENOMEM);
        }
        // Not holding this socket's state for the interfaces' lock, nor while
        // joining6 looks at the others'; a concurrent join of the same group
        // is caught after.
        drop(m);
        // ip6_mc_find_dev: the interface, or by route (an up interface
        // other than lo: the ff00::/8 route).
        let dev = {
            let links = ns.links.lock();
            if ifindex != 0 {
                links.iter().find(|l| l.index == ifindex).map(|l| l.index)
            } else {
                links
                    .iter()
                    .find(|l| l.up && l.flags & super::IFF_LOOPBACK == 0)
                    .map(|l| l.index)
            }
        }
        .ok_or(ENODEV)?;
        joining6(ns.id, dev, group);
        let mut m = self.st.lock();
        if m.groups6.iter().any(|&(g, d)| g == group && d == dev) {
            return Err(EADDRINUSE);
        }
        m.groups6.push((group, dev));
        Ok(())
    }

    pub fn get6(&self, name: i32) -> KResult<Vec<u8>> {
        let m = self.st.lock();
        Ok(match name {
            IPV6_MULTICAST_HOPS => int_opt(m.hops6 as i32),
            IPV6_MULTICAST_LOOP => int_opt(m.loop6 as i32),
            IPV6_MULTICAST_IF => int_opt(m.oif6 as i32),
            IPV6_MULTICAST_ALL => int_opt(m.all6 as i32),
            _ => return Err(ENOPROTOOPT),
        })
    }
}

impl Mc {
    /// The options for the sources of an IPv4 membership.
    fn source4(&self, ns: &super::NetNs, name: i32, val: &[u8]) -> KResult<()> {
        let ip = |o: usize| Ipv4Addr::new(val[o], val[o + 1], val[o + 2], val[o + 3]);
        let int = |o: usize| u32::from_le_bytes(val[o..o + 4].try_into().unwrap());
        // A sockaddr_storage with an IPv4 address.
        let ss = |o: usize| match u16::from_le_bytes([val[o], val[o + 1]]) {
            AF_INET => Ok(ip(o + 4)),
            _ => Err(EADDRNOTAVAIL),
        };
        let dev = |g: Ipv4Addr, a: Ipv4Addr, i: u32| {
            if !g.is_multicast() {
                return Err(EINVAL);
            }
            ns.mc_dev(g, a, i).ok_or(ENODEV)
        };
        const NONE: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
        if matches!(name, IP_MSFILTER | MCAST_MSFILTER) {
            // Where the mode, the count and the list are, and an entry's size.
            let (mode, count, list, size) = match name {
                IP_MSFILTER => (8, 12, 16, 4),
                _ => (136, 140, 144, 128),
            };
            if val.len() < list {
                return Err(EINVAL);
            }
            let n = int(count) as usize;
            if n > MAX_SOURCES {
                return Err(ENOBUFS);
            }
            if list + n * size > val.len() {
                return Err(EINVAL);
            }
            let (g, a, i) = match name {
                IP_MSFILTER => (ip(0), ip(4), 0),
                _ => (ss(8)?, NONE, int(0)),
            };
            let srcs = (0..n).map(|k| match size {
                4 => Ok(ip(list + 4 * k)),
                _ => ss(list + 128 * k),
            });
            let srcs = srcs.collect::<KResult<Vec<_>>>()?;
            if !g.is_multicast() || int(mode) > 1 {
                return Err(EINVAL);
            }
            let d = dev(g, a, i)?;
            return (self.st.lock()).set_filter(g, d, int(mode) == 1, srcs);
        }
        let old = name <= IP_DROP_SOURCE_MEMBERSHIP;
        if val.len() != if old { 12 } else { 264 } {
            return Err(EINVAL);
        }
        let (g, a, i, src) = match old {
            true => (ip(0), ip(4), 0, ip(8)),
            false => (ss(8)?, NONE, int(0), ss(136)?),
        };
        let join = matches!(name, IP_ADD_SOURCE_MEMBERSHIP | MCAST_JOIN_SOURCE_GROUP);
        let (add, include) = match name {
            IP_BLOCK_SOURCE | MCAST_BLOCK_SOURCE => (true, false),
            IP_UNBLOCK_SOURCE | MCAST_UNBLOCK_SOURCE => (false, false),
            _ => (join, true),
        };
        let d = dev(g, a, i)?;
        let mut m = self.st.lock();
        if join {
            match m.join(g, d, true) {
                Err(EADDRINUSE) | Ok(()) => {}
                r => return r,
            }
        }
        m.source(g, d, src, add, include)
    }

    /// IPv4 multicast options (do_ip_setsockopt).
    pub fn set4(&self, ns: &super::NetNs, stream: bool, name: i32, val: &[u8]) -> KResult<()> {
        if matches!(name, 37..=41 | 43 | 44 | 46..=48) {
            return self.source4(ns, name, val);
        }
        // An int, or a single byte (ip_sockglue's short options).
        let int = || -> KResult<i32> {
            match val.len() {
                0 => Err(EINVAL),
                1..=3 => Ok(val[0] as i32),
                _ => Ok(i32::from_le_bytes(val[..4].try_into().unwrap())),
            }
        };
        let (join, group, addr, ifindex) = match name {
            IP_MULTICAST_TTL => {
                if stream {
                    return Err(EINVAL);
                }
                let v = match int()? {
                    -1 => 1,
                    v => v,
                };
                if !(0..=255).contains(&v) {
                    return Err(EINVAL);
                }
                self.st.lock().ttl = v as u8;
                return Ok(());
            }
            IP_MULTICAST_LOOP => {
                self.st.lock().mc_loop = int()? != 0;
                return Ok(());
            }
            IP_MULTICAST_ALL => {
                let v = int()?;
                if v != 0 && v != 1 {
                    return Err(EINVAL);
                }
                self.st.lock().all = v == 1;
                return Ok(());
            }
            IP_MULTICAST_IF => {
                if stream || val.len() < 4 {
                    return Err(EINVAL);
                }
                // ip_mreqn, ip_mreq (imr_interface) or an in_addr.
                let (addr, ifindex) = if val.len() >= 8 {
                    let (_, a, i) = mreqn(val);
                    (a, i)
                } else {
                    (Ipv4Addr::new(val[0], val[1], val[2], val[3]), 0)
                };
                let dev = if ifindex == 0 && addr.is_unspecified() {
                    0
                } else {
                    ns.mc_dev(Ipv4Addr::UNSPECIFIED, addr, ifindex)
                        .ok_or(EADDRNOTAVAIL)?
                };
                let mut m = self.st.lock();
                m.ifindex = dev;
                m.ifaddr = addr;
                return Ok(());
            }
            IP_ADD_MEMBERSHIP | IP_DROP_MEMBERSHIP => {
                if stream {
                    return Err(EPROTO);
                }
                if val.len() < 8 {
                    return Err(EINVAL);
                }
                let (g, a, i) = mreqn(val);
                (name == IP_ADD_MEMBERSHIP, g, a, i)
            }
            // MCAST_JOIN_GROUP / MCAST_LEAVE_GROUP: struct group_req.
            _ => {
                if stream {
                    return Err(EPROTO);
                }
                if val.len() < 136 || u16::from_le_bytes([val[8], val[9]]) != AF_INET {
                    return Err(EINVAL);
                }
                let i = u32::from_le_bytes(val[..4].try_into().unwrap());
                let g = Ipv4Addr::new(val[12], val[13], val[14], val[15]);
                (name == MCAST_JOIN_GROUP, g, Ipv4Addr::UNSPECIFIED, i)
            }
        };
        let dev = ns.mc_dev(group, addr, ifindex);
        let mut m = self.st.lock();
        if join {
            if !group.is_multicast() {
                return Err(EINVAL);
            }
            let dev = dev.ok_or(ENODEV)?;
            m.join(group, dev, false)?;
        } else {
            let i = m
                .groups
                .iter()
                .position(|g| g.addr == group && dev.is_none_or(|x| x == g.ifindex))
                .ok_or(EADDRNOTAVAIL)?;
            m.groups.remove(i);
        }
        Ok(())
    }

    pub fn get4(&self, name: i32) -> KResult<Vec<u8>> {
        let m = self.st.lock();
        Ok(match name {
            IP_MULTICAST_IF => m.ifaddr.octets().to_vec(),
            IP_MULTICAST_TTL => int_opt(m.ttl as i32),
            IP_MULTICAST_LOOP => int_opt(m.mc_loop as i32),
            IP_MULTICAST_ALL => int_opt(m.all as i32),
            _ => return Err(ENOPROTOOPT),
        })
    }

    /// The interface packets to `dest` leave by, and whether they are looped
    /// back, if it is a group or broadcast address.
    pub fn group(
        &self,
        ns: &super::NetNs,
        dest: IpAddress,
        flow: &super::rules::Flow,
    ) -> KResult<Option<(u32, bool)>> {
        Ok(match dest {
            IpAddress::Ipv6(g) if g.is_multicast() => {
                Some((ns.way6(flow)?.oif, self.st.lock().loop6))
            }
            IpAddress::Ipv4(g) if g.is_multicast() => {
                Some((ns.route_of(flow)?.oif, self.st.lock().mc_loop))
            }
            IpAddress::Ipv4(_) if ns.is_broadcast(dest) => Some((ns.route_of(flow)?.oif, true)),
            _ => None,
        })
    }

    /// Whether a raw socket hears a packet from `src` to `dst` that came by
    /// interface `ifindex`: Some if `dst` is a group (inet6_mc_check,
    /// ip_mc_sf_allow).
    pub fn hears(&self, src: IpAddress, dst: IpAddress, ifindex: u32) -> Option<bool> {
        let st = self.st.lock();
        match (src, dst) {
            (_, IpAddress::Ipv6(g)) if g.is_multicast() => {
                Some(st.all6 || st.groups6.iter().any(|x| x.0 == g))
            }
            (IpAddress::Ipv4(src), IpAddress::Ipv4(g)) if g.is_multicast() => {
                let mine = st.groups.iter().find(|x| x.is(g, ifindex));
                Some(mine.map_or(st.all, |x| x.wants(src)))
            }
            _ => None,
        }
    }
}

/// Whether `name` is an IPv4 option for `Mc::set4`.
pub fn is_opt4(name: i32) -> bool {
    matches!(name, 32..=49)
}

/// Whether `name` is an IPv6 option for `Mc::set6` and `get6`.
pub fn is_opt6(name: i32) -> bool {
    matches!(
        name,
        IPV6_MULTICAST_IF
            ..=IPV6_DROP_MEMBERSHIP | IPV6_MULTICAST_ALL | MCAST_JOIN_GROUP | MCAST_LEAVE_GROUP
    )
}

fn members(ns: u64) -> Vec<Arc<Mc>> {
    ALL.lock()
        .iter()
        .filter_map(|w| w.upgrade())
        .filter(|m| m.ns == ns)
        .collect()
}

/// When each IPv6 group was created on an interface (Linux lists an
/// interface's groups by that): (ns, ifindex, group) -> order.
static CREATED6: SpinLock<alloc::collections::BTreeMap<(u64, u32, Ipv6Addr), u64>> =
    SpinLock::new(alloc::collections::BTreeMap::new());
static ORDER6: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Before a socket joins `group` on `ifindex`: a group no socket is in
/// is created anew.
pub fn joining6(ns: u64, ifindex: u32, group: Ipv6Addr) {
    let used = members(ns)
        .iter()
        .any(|m| m.st.lock().groups6.contains(&(group, ifindex)));
    let n = ORDER6.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let mut c = CREATED6.lock();
    if used {
        c.entry((ns, ifindex, group)).or_insert(n);
    } else {
        c.insert((ns, ifindex, group), n);
    }
}

/// The IPv6 groups sockets joined on interface `ifindex`, newest first,
/// with how many sockets are members.
pub fn host_groups6(ns: u64, ifindex: u32) -> Vec<(Ipv6Addr, u32)> {
    let mut out: Vec<(Ipv6Addr, u32)> = Vec::new();
    for m in members(ns) {
        for &(g, i) in m.st.lock().groups6.iter() {
            if i != ifindex {
                continue;
            }
            match out.iter_mut().find(|e| e.0 == g) {
                Some(e) => e.1 += 1,
                None => out.push((g, 1)),
            }
        }
    }
    let mut c = CREATED6.lock();
    c.retain(|&(n, i, g), _| n != ns || i != ifindex || out.iter().any(|e| e.0 == g));
    out.sort_by_key(|e| core::cmp::Reverse(c.get(&(ns, ifindex, e.0)).copied().unwrap_or(0)));
    out
}

/// The groups joined on interface `ifindex`, newest first, with how many
/// sockets are members (all-hosts last, with one user, while it is up).
pub fn host_groups(ns: u64, ifindex: u32, up: bool) -> Vec<(Ipv4Addr, usize)> {
    let mut out: Vec<(Ipv4Addr, usize)> = Vec::new();
    for m in members(ns) {
        for (g, i) in m.st.lock().groups.iter().map(|g| (g.addr, g.ifindex)) {
            if i != ifindex {
                continue;
            }
            match out.iter_mut().find(|e| e.0 == g) {
                Some(e) => e.1 += 1,
                None => out.push((g, 1)),
            }
        }
    }
    out.reverse();
    // An up interface joined all-hosts when it came up, before any socket,
    // so it is listed last and counts that membership as one more user.
    if up {
        let n = out
            .iter()
            .position(|e| e.0 == ALL_HOSTS)
            .map_or(0, |i| out.remove(i).1);
        out.push((ALL_HOSTS, n + 1));
    }
    out
}

/// The sources sockets named for the groups on interface `ifindex`, with
/// how many want each and how many refuse it.
pub fn host_sources(ns: u64, ifindex: u32) -> Vec<(Ipv4Addr, Ipv4Addr, u32, u32)> {
    let socks = members(ns);
    let mut out = Vec::new();
    for (addr, _) in host_groups(ns, ifindex, false) {
        let first = out.len();
        for m in &socks {
            let mut st = m.st.lock();
            let Some(g) = st.group(addr, ifindex) else {
                continue;
            };
            for &src in g.srcs.iter().flatten() {
                let i = match out[first..].iter().position(|e: &(_, _, _, _)| e.1 == src) {
                    Some(i) => first + i,
                    None => {
                        out.push((addr, src, 0, 0));
                        out.len() - 1
                    }
                };
                out[i].2 += g.include as u32;
                out[i].3 += !g.include as u32;
            }
        }
    }
    out
}

/// Whether the host is a member of `group` on interface `ifindex`, for
/// datagrams from `src` (ip_check_mc_rcu).
fn joined(socks: &[Arc<Mc>], group: Ipv4Addr, ifindex: u32, src: Option<Ipv4Addr>) -> bool {
    group == ALL_HOSTS
        || socks.iter().any(|m| {
            let st = m.st.lock();
            let mut g = st.groups.iter();
            g.any(|g| g.is(group, ifindex) && src.is_none_or(|s| g.wants(s)))
        })
}

/// The same for IPv6, by an interface with these addresses
/// (ipv6_chk_mcast_addr).
fn joined6(socks: &[Arc<Mc>], group: Ipv6Addr, ifindex: u32, own: &[[u8; 16]]) -> bool {
    let g = group.octets();
    let asked = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff];
    matches!(group.segments(), [0xff01 | 0xff02, 0, 0, 0, 0, 0, 0, 1])
        || g[..13] == asked && own.iter().any(|a| a[13..] == g[13..])
        || (socks.iter()).any(|m| m.st.lock().groups6.contains(&(group, ifindex)))
}

/// A datagram to a group or a broadcast address.
pub struct Sent<'a> {
    pub from: IpEndpoint,
    pub to: IpAddress,
    pub port: u16,
    /// The interface it arrived on, or is looped back from.
    pub ifindex: u32,
    pub data: &'a [u8],
    /// Its IP header's TTL and TOS.
    pub hops: (u8, u8),
    pub sent: super::rxmeta::Sent,
}

/// Deliver `d` (a broadcast one needs no membership). `own`: this host's IPv6
/// addresses. Returns the number of sockets it was for; None: this host isn't
/// a member.
fn deliver(ns: u64, d: Sent, own: &[[u8; 16]]) -> Option<usize> {
    let socks = members(ns);
    let src = match d.from.addr {
        IpAddress::Ipv4(a) => a,
        _ => Ipv4Addr::UNSPECIFIED,
    };
    let host = match d.to {
        IpAddress::Ipv4(g) => !g.is_multicast() || joined(&socks, g, d.ifindex, Some(src)),
        IpAddress::Ipv6(g) => joined6(&socks, g, d.ifindex, own),
    };
    if !host {
        return None;
    }
    let mut n = 0;
    for m in &socks {
        let mut st = m.st.lock();
        let ok = m.udp
            && st.port == d.port
            && (m.device.get() == 0 || m.device.get() == d.ifindex)
            && st.only.is_none_or(|v| v == d.to.version())
            && st.bound.is_none_or(|b| b == d.to)
            && st.remote.is_none_or(|r| r == d.from)
            && match d.to {
                IpAddress::Ipv4(g) if !g.is_multicast() => true,
                IpAddress::Ipv4(g) => {
                    (st.groups.iter().find(|x| x.is(g, d.ifindex))).map_or(st.all, |x| x.wants(src))
                }
                IpAddress::Ipv6(g) => st.all6 || st.groups6.iter().any(|x| x.0 == g),
            };
        if !ok {
            continue;
        }
        n += 1;
        if st.qbytes + d.data.len() > QUEUE_BYTES {
            continue;
        }
        st.qbytes += d.data.len();
        let mut sent = d.sent;
        if !st.gro {
            sent.train = (0, 0);
        }
        // Parts of one send are received together (UDP_GRO).
        if let Some(last) = st.q.back_mut()
            && sent.train.0 != 0
            && last.sent.train == sent.train
        {
            last.data.extend_from_slice(d.data);
            continue;
        }
        st.q.push_back(Dgram {
            data: d.data.to_vec(),
            from: d.from,
            to: d.to,
            hops: d.hops,
            ifindex: d.ifindex,
            sent,
        });
        if let Some(e) = m.errors.upgrade() {
            e.head.tell(super::DATA_READY);
        }
    }
    if n > 0 {
        super::wake();
    }
    Some(n)
}

/// Where a packet sent to group or broadcast address `to` goes
/// (ip6_finish_output2, ip_mc_output): to this host, and on the wire. `by`:
/// the interface it leaves by, and whether the socket loops it back.
pub fn ways(s: &super::Stack, to: IpAddress, by: (u32, bool), hops: u8) -> (bool, bool) {
    let lo = by.0 == 1;
    let socks = || members(s.dev.tx.ns_id);
    let (here, far) = match to {
        IpAddress::Ipv6(g) => {
            let here = (by.1 || lo) && joined6(&socks(), g, by.0, &s.dev.tx.local6);
            (here, g.octets()[1] & 15 > 1 && !(here && hops == 0))
        }
        IpAddress::Ipv4(g) if g.is_multicast() => {
            let member = joined(&socks(), g, by.0, None);
            ((by.1 || lo) && member, !(member && hops == 0))
        }
        IpAddress::Ipv4(_) => (true, hops > 0),
    };
    (here, far && !lo)
}

/// Send a raw or ping socket's packet; `group` as from `Mc::group`.
pub fn send_raw(
    s: &mut super::Stack,
    h: smoltcp::iface::SocketHandle,
    pkt: &[u8],
    meta: smoltcp::phy::PacketMeta,
    group: Option<(u32, bool)>,
) -> Result<(), smoltcp::socket::raw::SendError> {
    let ((here, wire), dev) = match (group, super::icmp::parse_ip(pkt)) {
        // The caller's own header (IPV6_HDRINCL) may say another address.
        (Some(by), Some((_, IpAddress::Ipv6(g), ..))) if !g.is_multicast() => ((false, true), by.0),
        (Some(by), Some((_, to, hops, _))) => (ways(s, to, by, hops), by.0),
        _ => ((false, true), 0),
    };
    if wire {
        let u = s.sockets.get_mut::<smoltcp::socket::raw::Socket>(h);
        u.send_slice_as(pkt, meta)?;
    }
    // What goes out of lo comes back by it, whoever listens.
    if here || dev == 1 && !wire {
        let sent = super::rxmeta::Sent {
            mark: meta.mark,
            prio: meta.priority,
            train: (0, 0),
            csum: super::rxmeta::Csum::Proto,
        };
        s.dev.loop_group(pkt, dev, sent);
    }
    Ok(())
}

/// Send this host's sockets a copy of the UDP datagram `d` it sends to a group
/// or broadcast address, as a packet; IPv4's says not to fragment it if
/// `whole`.
pub fn loop_udp(s: &mut super::Stack, d: &Sent, whole: bool) {
    use smoltcp::wire::{Ipv4Packet, UdpPacket};
    let len = 8 + d.data.len();
    let mut p = Vec::with_capacity(40 + len);
    let (ttl, tos) = d.hops;
    match (d.from.addr, d.to) {
        (IpAddress::Ipv4(from), IpAddress::Ipv4(to)) => {
            let id = super::virtio::next_id() as u16;
            let total = (20 + len) as u16;
            p.extend_from_slice(&[0x45, tos]);
            p.extend_from_slice(&total.to_be_bytes());
            p.extend_from_slice(&id.to_be_bytes());
            p.extend_from_slice(&[if whole { 0x40 } else { 0 }, 0, ttl, 17, 0, 0]);
            p.extend_from_slice(&from.octets());
            p.extend_from_slice(&to.octets());
            Ipv4Packet::new_unchecked(&mut p[..]).fill_checksum();
        }
        (IpAddress::Ipv6(from), IpAddress::Ipv6(to)) => {
            p.extend_from_slice(&[0x60 | tos >> 4, tos << 4, 0, 0]);
            p.extend_from_slice(&(len as u16).to_be_bytes());
            p.extend_from_slice(&[17, ttl]);
            p.extend_from_slice(&from.octets());
            p.extend_from_slice(&to.octets());
        }
        _ => return,
    }
    let at = p.len();
    for w in [d.from.port, d.port, len as u16, 0] {
        p.extend_from_slice(&w.to_be_bytes());
    }
    p.extend_from_slice(d.data);
    UdpPacket::new_unchecked(&mut p[at..]).fill_checksum(&d.from.addr, &d.to);
    s.dev.loop_group(&p, d.ifindex, d.sent);
}

/// Send packet `pkt` with a header of its caller's (IP_HDRINCL) to `dest`,
/// wherever that header says it goes. `src`, `proto`: for the way there.
pub fn send_whole(
    s: &mut super::Stack,
    h: smoltcp::iface::SocketHandle,
    pkt: &[u8],
    (src, dest, proto): (IpAddress, IpAddress, u8),
    mut meta: smoltcp::phy::PacketMeta,
    way: Whole,
) -> Result<(), smoltcp::socket::raw::SendError> {
    let v6 = matches!(dest, IpAddress::Ipv6(_));
    let sent = super::rxmeta::Sent {
        mark: meta.mark,
        prio: meta.priority,
        train: (0, 0),
        csum: super::rxmeta::Csum::Proto,
    };
    let (by, to) = match way {
        Whole::Here => {
            // Sent by lo, received by the interface that has the address.
            let by_lo = !s.iface.off_lo().contains(&dest);
            s.dev.loop_as(pkt, v6, 1, sent, Some(by_lo));
            return Ok(());
        }
        Whole::Out(to) => (None, to),
        Whole::Group(by, to) => (Some(by), to),
    };
    let own = |o: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[o..o + 16]).unwrap());
    let (here, wire) = match by {
        None => (false, true),
        // IPv6 goes by the header here; ::1 isn't heard from elsewhere.
        Some(by) if v6 => match own(24) {
            g if !g.is_multicast() => (false, true),
            g => {
                let (here, wire) = ways(s, g.into(), by, pkt[7]);
                (here && !own(8).is_loopback(), wire)
            }
        },
        Some(by) => ways(s, dest, by, pkt[8]),
    };
    if let (true, Some(to)) = (wire, to) {
        let mut p = Vec::with_capacity(40 + pkt.len());
        let len = pkt.len() as u16;
        match (src, to) {
            (IpAddress::Ipv4(from), IpAddress::Ipv4(to)) => {
                p.extend_from_slice(&[0x45, 0]);
                p.extend_from_slice(&(20 + len).to_be_bytes());
                p.extend_from_slice(&[0, 0, 0x40, 0, 64, proto, 0, 0]);
                p.extend_from_slice(&from.octets());
                p.extend_from_slice(&to.octets());
            }
            (IpAddress::Ipv6(from), IpAddress::Ipv6(to)) => {
                p.extend_from_slice(&[0x60, 0, 0, 0]);
                p.extend_from_slice(&len.to_be_bytes());
                p.extend_from_slice(&[proto, 64]);
                p.extend_from_slice(&from.octets());
                p.extend_from_slice(&to.octets());
            }
            _ => return Ok(()),
        }
        p.extend_from_slice(pkt);
        meta.whole = true;
        let u = s.sockets.get_mut::<smoltcp::socket::raw::Socket>(h);
        u.send_slice_as(&p, meta)?;
    }
    if here {
        let on = by.map_or(1, |b| b.0);
        s.dev.loop_as(pkt, v6, on, sent, Some(on == 1));
    }
    Ok(())
}

/// Where `send_whole` sends a packet.
#[derive(Clone, Copy)]
pub enum Whole {
    /// To this host.
    Here,
    /// Out, by the way to this address.
    Out(Option<IpAddress>),
    /// To a group or broadcast address: as from `Mc::group`, and as `Out`.
    Group((u32, bool), Option<IpAddress>),
}

/// Who is still to get a received frame.
pub enum For {
    All,
    Raws,
    Nobody,
}

/// `intercept` for IPv6. UDP behind extension headers is left to the stack.
fn intercept6(
    ns: u64,
    ip: &[u8],
    ifindex: u32,
    sent: super::rxmeta::Sent,
    own: &[[u8; 16]],
) -> For {
    let len = u16::from_be_bytes([ip[4], ip[5]]) as usize;
    let addr = |o: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&ip[o..o + 16]).unwrap());
    let (src, dst) = (addr(8), addr(24));
    if ip[0] >> 4 != 6 || !dst.is_multicast() || src.is_multicast() {
        return For::All;
    }
    if !joined6(&members(ns), dst, ifindex, own) {
        return For::Nobody;
    }
    if ip[6] != 17 {
        return For::All;
    }
    let Some(udp) = ip.get(40..40 + len).filter(|u| u.len() >= 8) else {
        return For::Raws;
    };
    let word = |o: usize| u16::from_be_bytes([udp[o], udp[o + 1]]);
    // Without a checksum it isn't valid (udp6_csum_init).
    let sum = smoltcp::wire::UdpPacket::new_unchecked(udp);
    let ulen = word(4) as usize;
    if ulen < 8
        || ulen > udp.len()
        || word(6) == 0
        || !sum.verify_checksum(&src.into(), &dst.into())
    {
        return For::Raws;
    }
    let d = Sent {
        from: IpEndpoint::new(src.into(), word(0)),
        to: dst.into(),
        port: word(2),
        ifindex,
        data: &udp[8..ulen],
        hops: (ip[7], ip[0] << 4 | ip[1] >> 4),
        sent,
    };
    deliver(ns, d, own);
    For::Raws
}

/// An Ethernet frame received: what is for a group this host isn't
/// in is for nobody, and an unfragmented UDP datagram to one or to a broadcast
/// address is delivered here, but a broadcast one that no socket took.
/// `ifindex`: the interface it arrived on.
/// `broadcast`: the subnets' broadcast addresses. `own`: this host's IPv6
/// addresses.
pub fn intercept(
    ns: u64,
    f: &[u8],
    ifindex: u32,
    sent: super::rxmeta::Sent,
    broadcast: &[Ipv4Addr],
    own: &[[u8; 16]],
) -> For {
    const ETH: usize = 14;
    if f.len() >= ETH + 40 && f[12..14] == [0x86, 0xdd] {
        return intercept6(ns, &f[ETH..], ifindex, sent, own);
    }
    if f.len() < ETH + 20 || f[12..14] != [0x08, 0x00] {
        return For::All;
    }
    let ip = &f[ETH..];
    let ihl = (ip[0] & 0xf) as usize * 4;
    let total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if ip[0] >> 4 != 4 {
        return For::All;
    }
    let dst = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
    let src = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
    if dst.is_multicast() && !joined(&members(ns), dst, ifindex, Some(src)) {
        return For::Nobody;
    }
    if ip[9] != 17 || ihl < 20 || total < ihl + 8 || total > ip.len() {
        return For::All;
    }
    let all = dst.is_broadcast() || broadcast.contains(&dst);
    if !dst.is_multicast() && !all {
        return For::All;
    }
    // Fragments: left to the stack's reassembly (and then dropped).
    if u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0 {
        return For::All;
    }
    let udp = &ip[ihl..total];
    let ulen = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    let sum = smoltcp::wire::UdpPacket::new_unchecked(udp);
    if ulen < 8 || ulen > udp.len() || !sum.verify_checksum(&src.into(), &dst.into()) {
        return For::Raws;
    }
    let sport = u16::from_be_bytes([udp[0], udp[1]]);
    let dport = u16::from_be_bytes([udp[2], udp[3]]);
    let d = Sent {
        from: IpEndpoint::new(IpAddress::Ipv4(src), sport),
        to: dst.into(),
        port: dport,
        ifindex,
        data: &udp[8..ulen],
        hops: (ip[8], ip[1]),
        sent,
    };
    let n = deliver(ns, d, own).unwrap_or(0);
    match n > 0 || !all {
        true => For::Raws,
        false => For::All,
    }
}

/// struct ip_mreqn from IP_ADD_MEMBERSHIP / IP_DROP_MEMBERSHIP /
/// IP_MULTICAST_IF option bytes: (multiaddr, address, ifindex).
pub fn mreqn(val: &[u8]) -> (Ipv4Addr, Ipv4Addr, u32) {
    let a = |o: usize| Ipv4Addr::new(val[o], val[o + 1], val[o + 2], val[o + 3]);
    let ifindex = if val.len() >= 12 {
        u32::from_le_bytes(val[8..12].try_into().unwrap())
    } else {
        0
    };
    (a(0), a(4), ifindex)
}
