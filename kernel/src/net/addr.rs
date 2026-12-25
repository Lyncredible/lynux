//! Interface addresses, as Linux's in_ifaddr lists (net/ipv4/devinet.c):
//! their order, labels, secondary addresses, and the ioctls that set them.

use super::{IFF_BROADCAST, Link, NetNs};
use crate::errno::*;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::Ipv4Addr;
use smoltcp::wire::{IpAddress, IpCidr};

pub const SCOPE_UNIVERSE: u8 = 0;
pub const SCOPE_LINK: u8 = 253;
pub const SCOPE_HOST: u8 = 254;

#[derive(Clone, PartialEq)]
pub struct Addr {
    pub cidr: IpCidr,
    pub scope: u8,
    /// IPv4: "eth0", or an alias's "eth0:1".
    pub label: String,
    /// IPv4: 0.0.0.0 for none.
    pub broadcast: Ipv4Addr,
    /// IPv4: the other end (ifa_address); the address itself if there is
    /// none.
    pub peer: Ipv4Addr,
    /// IPv4: an earlier address has the same subnet.
    pub secondary: bool,
}

impl core::ops::Deref for Addr {
    type Target = IpCidr;
    fn deref(&self) -> &IpCidr {
        &self.cidr
    }
}

impl Addr {
    pub fn new(cidr: IpCidr, label: &str) -> Addr {
        let peer = match cidr.address() {
            IpAddress::Ipv4(a) => a,
            _ => Ipv4Addr::UNSPECIFIED,
        };
        let scope = match cidr.address() {
            IpAddress::Ipv4(a) if a.is_loopback() => SCOPE_HOST,
            IpAddress::Ipv6(a) if a.is_loopback() => SCOPE_HOST,
            IpAddress::Ipv6(a) if a.is_unicast_link_local() => SCOPE_LINK,
            _ => SCOPE_UNIVERSE,
        };
        Addr {
            cidr,
            scope,
            label: String::from(label),
            broadcast: Ipv4Addr::UNSPECIFIED,
            peer,
            secondary: false,
        }
    }

    /// An IPv4 one's address and prefix length.
    pub fn v4(&self) -> Option<(Ipv4Addr, u8)> {
        match self.cidr {
            IpCidr::Ipv4(c) => Some((c.address(), c.prefix_len())),
            _ => None,
        }
    }

    /// The broadcast address of its subnet (none for a /31 or /32).
    pub fn subnet_broadcast(&self) -> Option<Ipv4Addr> {
        let (a, p) = self.v4()?;
        (p < 31).then(|| (a.to_bits() | u32::MAX >> p).into())
    }

    /// The broadcast addresses it stands for: its subnet's and its own.
    pub fn broadcasts(&self) -> impl Iterator<Item = Ipv4Addr> {
        let own = (!self.broadcast.is_unspecified()).then_some(self.broadcast);
        self.subnet_broadcast().into_iter().chain(own)
    }

    /// Same prefix length, and both ends on one subnet.
    pub fn same_subnet(&self, o: &Addr) -> bool {
        match (self.v4(), o.v4()) {
            (Some((_, p)), Some((_, q))) => {
                p == q && (self.peer.to_bits() ^ o.peer.to_bits()) & mask(p) == 0
            }
            _ => false,
        }
    }
}

pub fn mask(prefix: u8) -> u32 {
    u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0)
}

/// __inet_insert_ifa: a primary address goes behind the primaries of its
/// scope or a narrower one, a secondary one last.
pub fn insert(list: &mut Vec<Addr>, mut new: Addr) -> KResult<()> {
    let Some((a, _)) = new.v4() else {
        list.push(new);
        return Ok(());
    };
    if a.is_unspecified() {
        return Ok(());
    }
    new.secondary = false;
    let mut at = 0;
    for (i, o) in list.iter().enumerate().filter(|(_, o)| o.v4().is_some()) {
        if !o.secondary && new.scope <= o.scope {
            at = i + 1;
        }
        if o.same_subnet(&new) {
            if o.address() == new.address() {
                return Err(EEXIST);
            }
            if o.scope != new.scope {
                return Err(EINVAL);
            }
            new.secondary = true;
        }
    }
    if new.secondary {
        at = list.len();
    }
    list.insert(at, new);
    Ok(())
}

/// __inet_del_ifa: a primary address takes its secondaries along.
pub fn remove(list: &mut Vec<Addr>, i: usize) -> Addr {
    let old = list.remove(i);
    if old.v4().is_some() && !old.secondary {
        list.retain(|o| !(o.secondary && o.same_subnet(&old)));
    }
    old
}

/// inet_abc_len: the prefix length of an address's class.
fn class_len(a: Ipv4Addr) -> Option<u8> {
    match a.octets()[0] {
        _ if a.is_broadcast() => Some(0),
        0 => Some(0),
        1..=127 => Some(8),
        128..=191 => Some(16),
        192..=223 => Some(24),
        224..=239 => None,
        _ => Some(32),
    }
}

pub enum Set {
    Addr,
    Mask,
    Broadcast,
    Peer,
}

impl NetNs {
    /// SIOCSIF{ADDR,NETMASK,BRDADDR,DSTADDR} on the address `label`.
    pub fn set_v4(&self, index: u32, label: &str, what: Set, v: Ipv4Addr) -> KResult<()> {
        let r = {
            let mut links = self.links.lock();
            let total: usize = links.iter().map(|l| l.addrs.len()).sum();
            let l = links.iter_mut().find(|l| l.index == index).ok_or(ENODEV)?;
            let at = find(l, label);
            let old = at.map(|i| l.addrs[i].clone());
            let brd = l.flags & IFF_BROADCAST != 0;
            let mut a = match (&what, old) {
                (Set::Addr, old) => {
                    let p = class_len(v).ok_or(EINVAL)?;
                    if old.is_some_and(|o| o.address() == v.into()) {
                        return Ok(());
                    }
                    if at.is_none() && total >= MAX_ADDRS {
                        return Err(ENOBUFS);
                    }
                    let mut a = Addr::new(IpCidr::new(v.into(), p), label);
                    if brd {
                        a.broadcast = a.subnet_broadcast().unwrap_or(Ipv4Addr::UNSPECIFIED);
                    }
                    a
                }
                (_, None) => return Err(EADDRNOTAVAIL),
                (Set::Mask, Some(mut a)) => {
                    let p = v.to_bits().leading_ones() as u8;
                    if mask(p) != v.to_bits() {
                        return Err(EINVAL);
                    }
                    let own = a.subnet_broadcast() == Some(a.broadcast);
                    a.cidr = IpCidr::new(a.address(), p);
                    if brd && own && p < 31 {
                        a.broadcast = a.subnet_broadcast().unwrap_or(a.broadcast);
                    }
                    a
                }
                (Set::Broadcast, Some(mut a)) => {
                    a.broadcast = v;
                    a
                }
                (Set::Peer, Some(mut a)) => {
                    class_len(v).ok_or(EINVAL)?;
                    a.peer = v;
                    a
                }
            };
            a.secondary = false;
            if let Some(i) = at {
                if l.addrs[i].cidr == a.cidr
                    && l.addrs[i].broadcast == a.broadcast
                    && l.addrs[i].peer == a.peer
                {
                    return Ok(());
                }
                remove(&mut l.addrs, i);
                if l.addrs.iter().all(|a| a.v4().is_none()) {
                    // As Linux, which deletes the old one first.
                    self.fib.lock().lose(l.index);
                }
            }
            // On failure the old one is gone all the same, as on Linux.
            insert(&mut l.addrs, a)
        };
        self.sync_addrs();
        r
    }

    /// An alias brought down is deleted (SIOCSIFFLAGS).
    pub fn drop_alias(&self, index: u32, label: &str) -> KResult<()> {
        {
            let mut links = self.links.lock();
            let l = links.iter_mut().find(|l| l.index == index).ok_or(ENODEV)?;
            let i = find(l, label).ok_or(EADDRNOTAVAIL)?;
            remove(&mut l.addrs, i);
        }
        self.sync_addrs();
        Ok(())
    }
}

/// The first IPv4 address labelled so.
pub fn find(l: &Link, label: &str) -> Option<usize> {
    l.addrs
        .iter()
        .position(|a| a.v4().is_some() && a.label == label)
}

/// The most addresses the stack holds.
pub const MAX_ADDRS: usize = 32;
