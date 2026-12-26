//! IPv6 scope ids. An address of link scope says nothing without its
//! interface; a bind or connect to one binds the socket to that interface
//! (sk_bound_dev_if, also set by SO_BINDTODEVICE).

use super::rules::Flow;
use super::socket::SockAddr;
use super::sockopt::{BINDTOIFINDEX, Opts};
use super::{IFF_LOOPBACK, NetNs};
use crate::errno::*;
use core::net::{Ipv4Addr, Ipv6Addr};
use smoltcp::wire::IpAddress;

/// Whether an address needs an interface (__ipv6_addr_needs_scope_id).
pub fn needs_scope(a: Ipv6Addr) -> bool {
    match a.octets() {
        [0xff, s, ..] => matches!(s & 15, 1 | 2),
        _ => a.is_unicast_link_local(),
    }
}

/// The scope id of `a` if it counts, else 0.
pub fn scope_of(a: &SockAddr) -> u32 {
    match a {
        SockAddr::Inet6(ip, _, s) if needs_scope(*ip) => *s,
        _ => 0,
    }
}

/// Connecting or sending to the unspecified address means this host.
pub fn or_loopback(ip: IpAddress) -> IpAddress {
    match ip {
        IpAddress::Ipv4(a) if a.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
        IpAddress::Ipv6(a) if a.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
        ip => ip,
    }
}

fn with_scope(a: SockAddr, index: impl FnOnce(Ipv6Addr) -> u32) -> SockAddr {
    match a {
        SockAddr::Inet6(ip, port, _) if needs_scope(ip) => SockAddr::Inet6(ip, port, index(ip)),
        a => a,
    }
}

impl Opts {
    /// The interface the socket is bound to; 0: none.
    pub fn dev(&self) -> u32 {
        self.get(BINDTOIFINDEX).unwrap_or(0) as u32
    }

    pub fn set_dev(&self, index: u32) {
        self.put(BINDTOIFINDEX, index as i64);
    }

    /// Before a bind or `connect` to `a`: take over its scope id. `group`:
    /// IPV6_MULTICAST_IF.
    pub fn take_scope(&self, a: &SockAddr, connect: bool, group: u32) -> KResult<()> {
        let SockAddr::Inet6(ip, ..) = *a else {
            return Ok(());
        };
        if !needs_scope(ip) {
            return Ok(());
        }
        let (dev, scope) = (self.dev(), scope_of(a));
        if scope != 0 {
            if connect && dev != 0 && dev != scope {
                return Err(EINVAL);
            }
            self.set_dev(scope);
        } else if connect && dev == 0 && ip.is_multicast() {
            self.set_dev(group);
        }
        match self.dev() {
            0 => Err(EINVAL),
            _ => Ok(()),
        }
    }

    /// `a` with the scope id that getsockname and getpeername give it.
    pub fn scoped(&self, a: SockAddr) -> SockAddr {
        with_scope(a, |_| self.dev())
    }
}

impl NetNs {
    /// The sender `a` of something received, with the interface it came in
    /// on: that of the address if it is this host's, else the one that isn't
    /// lo.
    pub fn sender(&self, a: SockAddr) -> SockAddr {
        with_scope(a, |ip| {
            let own = self.owner(IpAddress::Ipv6(ip));
            own.unwrap_or_else(|| {
                let links = self.links.lock();
                let l = links.iter().find(|l| l.up && l.flags & IFF_LOOPBACK == 0);
                l.map_or(0, |l| l.index)
            })
        })
    }

    /// The interface of a packet that came by lo, or not.
    pub fn iif(&self, by_lo: bool) -> u32 {
        let links = self.links.lock();
        let l = links.iter().find(|l| l.up && l.flags & IFF_LOOPBACK == 0);
        l.filter(|_| !by_lo).map_or(1, |l| l.index)
    }

    /// The value of IPV6_MULTICAST_IF: an interface, or 0.
    pub fn group_if(&self, val: &[u8]) -> KResult<u32> {
        let v = val.get(..4).ok_or(EINVAL)?;
        let v = u32::from_le_bytes(v.try_into().unwrap());
        if v != 0 && !self.links.lock().iter().any(|l| l.index == v) {
            return Err(ENODEV);
        }
        Ok(v)
    }

    /// The address to send from to `a` out of `oif` (0: any).
    pub fn source6(&self, f: &Flow) -> KResult<IpAddress> {
        let src = self.way6(f)?.src;
        src.map(IpAddress::Ipv6).ok_or(EADDRNOTAVAIL)
    }
}
