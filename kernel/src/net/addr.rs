//! Interface addresses, as Linux's in_ifaddr lists (net/ipv4/devinet.c):
//! their order, labels, secondary addresses, and the ioctls that set them.

use super::addrconf::Dad;
use super::rtnotify::{self, Cause};
use super::{IFF_BROADCAST, Link, NetNs};
use crate::errno::*;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};
use smoltcp::wire::{IpAddress, IpCidr};

pub const SCOPE_UNIVERSE: u8 = 0;
pub const SCOPE_SITE: u8 = 200;
pub const SCOPE_LINK: u8 = 253;
pub const SCOPE_HOST: u8 = 254;

pub const FOREVER: u32 = u32::MAX;

/// IFA_F_*.
pub const SECONDARY: u32 = 1;
pub const NODAD: u32 = 2;
pub const DADFAILED: u32 = 8;
pub const DEPRECATED: u32 = 0x20;
pub const TENTATIVE: u32 = 0x40;
pub const PERMANENT: u32 = 0x80;
pub const NOPREFIXROUTE: u32 = 0x200;

/// How long an address is valid and preferred, in seconds from `since`.
#[derive(Clone, Copy, PartialEq)]
pub struct Life {
    pub valid: u32,
    pub preferred: u32,
    /// Milliseconds since boot.
    pub since: u64,
}

pub(super) fn now_ms() -> u64 {
    crate::arch::time::monotonic_ns() / 1_000_000
}

impl Life {
    pub fn new(valid: u32, preferred: u32) -> Life {
        Life {
            valid,
            preferred,
            since: now_ms(),
        }
    }

    /// When it ends, in milliseconds since boot (u64::MAX: never).
    pub(super) fn end(&self) -> u64 {
        match self.valid {
            FOREVER => u64::MAX,
            v => self.since + v as u64 * 1000,
        }
    }

    /// The seconds left of being preferred and valid.
    pub fn left(&self) -> (u32, u32) {
        let gone = (now_ms().saturating_sub(self.since) / 1000) as u32;
        let left = |t| match t {
            FOREVER => FOREVER,
            t => t.saturating_sub(gone),
        };
        (left(self.preferred), left(self.valid))
    }
}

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
    /// IPv6: the other end.
    pub peer6: Option<Ipv6Addr>,
    pub life: Life,
    /// When it was made, in milliseconds since boot.
    pub made: u64,
    /// The IFA_F_* flags it was given, less those that `flags` works out.
    pub given: u32,
    /// IFA_RT_PRIORITY: its subnet route's metric.
    pub metric: u32,
    /// IFA_PROTO.
    pub proto: u8,
    /// IPv6: whether other hosts were asked for it.
    pub dad: Dad,
    /// IPv6: made from an advertised prefix, whose route isn't its own.
    pub auto: bool,
    /// IPv4: it was there with its interface up, which gave it more than the
    /// route to itself (fib_add_ifaddr). lo's subnets then stay local.
    pub routed: bool,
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
            IpAddress::Ipv6(a) if a.segments()[0] & 0xffc0 == 0xfec0 => SCOPE_SITE,
            _ => SCOPE_UNIVERSE,
        };
        let life = Life::new(FOREVER, FOREVER);
        Addr {
            cidr,
            scope,
            label: String::from(label),
            broadcast: Ipv4Addr::UNSPECIFIED,
            peer,
            secondary: false,
            peer6: None,
            made: life.since,
            life,
            given: 0,
            metric: 0,
            proto: 0,
            dad: Dad::Done,
            auto: false,
            routed: false,
        }
    }

    /// Its IFA_F_* flags.
    pub fn flags(&self) -> u32 {
        let mut f = self.given;
        if self.secondary {
            f |= SECONDARY;
        }
        if self.life.valid == FOREVER && !self.auto {
            f |= PERMANENT;
        }
        f |= match self.dad {
            Dad::Done => 0,
            Dad::Failed => TENTATIVE | DADFAILED,
            _ => TENTATIVE,
        };
        // An IPv4 address valid for ever stays preferred, unless it never was.
        let preferred = match self.life.valid {
            FOREVER if self.v4().is_some() => self.life.preferred,
            _ => self.life.left().0,
        };
        if preferred == 0 {
            f |= DEPRECATED;
        }
        f
    }

    /// Whether it can be used: no other host has it.
    pub fn usable(&self) -> bool {
        self.dad == Dad::Done
    }

    /// When something is to be done about it, in ms since boot.
    fn due(&self) -> u64 {
        match self.dad {
            Dad::Ask { at, .. } => at.min(self.life.end()),
            _ => self.life.end(),
        }
    }

    /// Take over what NLM_F_REPLACE changes: how long it lasts, metric and
    /// origin; for IPv6 also flags and peer.
    pub fn update(&mut self, new: &Addr) {
        self.life = new.life;
        self.metric = new.metric;
        self.proto = new.proto;
        if self.v4().is_none() {
            self.given = new.given;
            // No longer the advertisements' once it lasts.
            self.auto &= new.life.valid != FOREVER;
            self.peer6 = new.peer6;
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

    /// IPv4: whether it brings routes for its subnet along, not only for itself:
    /// not for 0.0.0.0/8 or if it is a group (fib_add_ifaddr, fib_create_info).
    pub fn spreads(&self) -> bool {
        let net = |(_, p): (Ipv4Addr, u8)| self.peer.to_bits() & mask(p) >> 24 << 24;
        self.v4().is_some_and(|a| net(a) != 0) && self.address().is_unicast()
    }

    /// The broadcast addresses it stands for: its subnet's and its own.
    pub fn broadcasts(&self) -> impl Iterator<Item = Ipv4Addr> {
        let own = (!self.broadcast.is_unspecified()).then_some(self.broadcast);
        let subnet = self.subnet_broadcast().filter(|_| self.spreads());
        subnet.into_iter().chain(own)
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
/// scope or a narrower one, a secondary one last. IPv6 (ipv6_link_dev_addr):
/// before those of its scope and narrower ones.
pub(super) fn insert(list: &mut Vec<Addr>, mut new: Addr) -> KResult<()> {
    let Some((a, _)) = new.v4() else {
        let later = |o: &Addr| o.v4().is_none() && o.scope >= new.scope;
        let at = list.iter().position(later).unwrap_or(list.len());
        list.insert(at, new);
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
                // As Linux, which deletes the old one first.
                self.take_addr(l, i, Cause::default());
            }
            // On failure the old one is gone all the same, as on Linux.
            self.put_addr(l, a, Cause::default())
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
            self.take_addr(l, i, Cause::default());
        }
        self.sync_addrs();
        Ok(())
    }
}

impl NetNs {
    /// Whether an address's time is over.
    pub(super) fn addrs_due(&self) -> bool {
        now_ms() >= self.addrs_end.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Remove the addresses whose time is over, and check for duplicates of
    /// new ones (timer interrupt).
    pub(super) fn expire_addrs(&self) {
        {
            let (mut claims, mut adverts) = self.with(|s| {
                let t = &mut s.dev.tx;
                (
                    core::mem::take(&mut t.claims),
                    core::mem::take(&mut t.adverts),
                )
            });
            let Some(mut links) = self.links.try_lock() else {
                self.with(|s| {
                    s.dev.tx.claims.append(&mut claims);
                    adverts.append(&mut s.dev.tx.adverts);
                    adverts.truncate(super::ra::MAX);
                    s.dev.tx.adverts = core::mem::take(&mut adverts);
                });
                return;
            };
            let now = now_ms();
            self.expire_routes6(now);
            for l in links.iter_mut() {
                while let Some(i) = l.addrs.iter().position(|a| a.life.end() <= now) {
                    self.take_addr(l, i, Cause::default());
                }
                if l.flags & IFF_BROADCAST != 0 {
                    self.fail_dad(l, &claims);
                    for f in &adverts {
                        self.take_advert(l, f);
                    }
                }
                self.step_dad(l);
                self.step_solicit(l);
            }
        }
        self.sync_addrs();
    }

    /// Add an address to `l`. `sync_addrs` is to follow.
    pub(super) fn put_addr(&self, l: &mut Link, mut a: Addr, by: Cause) -> KResult<()> {
        a.routed = l.up;
        let was = rtnotify::routes_of(l);
        let (cidr, peer, n) = (a.cidr, a.peer, l.addrs.len());
        insert(&mut l.addrs, a)?;
        // 0.0.0.0 isn't kept.
        if l.addrs.len() > n {
            let new = |o: &&Addr| o.cidr == cidr && o.peer == peer;
            if let Some(a) = l.addrs.iter().find(new) {
                self.note_put(l, a, was, by);
            }
        }
        Ok(())
    }

    /// Remove the `i`th address of `l` (a primary one takes its secondaries
    /// along, __inet_del_ifa), and with its last IPv4 one its routes.
    /// `sync_addrs` is to follow.
    pub(super) fn take_addr(&self, l: &mut Link, mut i: usize, by: Cause) {
        let old = l.addrs[i].clone();
        let v4 = old.v4().is_some();
        let one = |l: &mut Link, i: usize| {
            let was = rtnotify::routes_of(l);
            let gone = l.addrs.remove(i);
            self.note_take(l, &gone, was, by);
        };
        if v4 && !old.secondary {
            let along = |o: &Addr| o.secondary && o.same_subnet(&old);
            while let Some(k) = l.addrs.iter().position(along) {
                one(l, k);
                i -= (k < i) as usize;
            }
        }
        one(l, i);
        if v4 && l.addrs.iter().all(|a| a.v4().is_none()) {
            self.fib.lock().lose(l.index);
        }
    }

    /// Something ends at `t`. The caller has the links locked.
    pub(super) fn note_end(&self, t: u64) {
        (self.addrs_end).fetch_min(t, core::sync::atomic::Ordering::Relaxed);
    }

    /// When the next address ends.
    pub(super) fn note_ends(&self, links: &[Link]) {
        let ends = links.iter().flat_map(|l| &l.addrs).map(|a| a.due());
        let asks = links
            .iter()
            .filter_map(|l| l.solicit.as_ref())
            .map(|s| s.at);
        let first = ends.chain(asks).min().unwrap_or(u64::MAX);
        let first = first.min(self.routes6_end());
        (self.addrs_end).store(first, core::sync::atomic::Ordering::Relaxed);
    }
}

/// The primary address of `a`'s subnet on `l`, maybe itself.
pub(super) fn primary(l: &Link, a: &Addr) -> Option<Ipv4Addr> {
    let first = |o: &&Addr| !o.secondary && o.same_subnet(a);
    let p = l.addrs.iter().filter(|_| a.secondary).find(first);
    Some(p.unwrap_or(a).v4()?.0)
}

/// Whether `ip` is in a subnet of lo's, all of which is local but for groups
/// and the like.
pub(super) fn on_lo(links: &[Link], ip: Ipv4Addr) -> bool {
    let lo = links.iter().filter(|l| l.flags & super::IFF_LOOPBACK != 0);
    let has = |a: &Addr| a.routed && a.spreads() && a.contains_addr(&ip.into());
    IpAddress::Ipv4(ip).is_unicast() && lo.flat_map(|l| &l.addrs).any(has)
}

/// The first IPv4 address labelled so.
pub fn find(l: &Link, label: &str) -> Option<usize> {
    l.addrs
        .iter()
        .position(|a| a.v4().is_some() && a.label == label)
}

/// The most addresses the stack holds.
pub const MAX_ADDRS: usize = 32;
