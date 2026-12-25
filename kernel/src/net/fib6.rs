//! IPv6 routes, as Linux's (net/ipv6/ip6_fib.c, route.c): every table,
//! local ones included. The kernel's own come and go with addresses and
//! interfaces (`NetNs::sync_routes6`). Routes to one prefix with the same
//! metric and a gateway each are the hops of one multipath route; the
//! destination decides which one packets take.

use super::addr::{Addr, NOPREFIXROUTE};
use super::fib::{How, LOCAL, MAIN, MULTICAST, PROTO_BOOT, UNICAST};
use super::netlink::{Hop, Route};
use super::nlcheck::{Fail, Metrics, says};
use super::rtnotify::Cause;
use super::rules::{FIND_SADDR, Flow, Rule, Rules, within};
use super::{IFF_LOOPBACK, Link, NetNs};
use crate::errno::*;
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::net::Ipv6Addr;
use smoltcp::wire::{IpAddress, IpCidr, Ipv6Cidr};

const LOCAL_TABLE: u32 = 255;
const PROTO_KERNEL: u8 = 2;
/// IP6_RT_PRIO_USER, IP6_RT_PRIO_ADDRCONF.
const USER_METRIC: u32 = 1024;
const OWN_METRIC: u32 = 256;
/// RTN_MAX.
const TYPES: u8 = 11;
const BLACKHOLE: u8 = 6;
const UNREACHABLE: u8 = 7;
const PROHIBIT: u8 = 8;
const THROW: u8 = 9;
const ANYCAST: u8 = 4;
/// RTPROT_RA.
const PROTO_RA: u8 = 9;

/// The most routes per namespace: a dump must fit a netlink socket's queue.
const MAX_ROUTES: usize = 1024;
/// The most tables: empty ones go to make room.
const MAX_TABLES: usize = 256;
/// The most routers, and the most prefixes, from advertisements.
const MAX_RA: usize = 64;

#[derive(Clone, PartialEq)]
pub struct Entry {
    pub table: u32,
    /// Its host bits are zero.
    pub dst: Ipv6Cidr,
    pub metric: u32,
    pub ty: u8,
    pub proto: u8,
    pub gw: Option<Ipv6Addr>,
    pub oif: u32,
    pub src: Option<Ipv6Addr>,
    /// RTNH_F_ONLINK; RTF_HOST is the same bit, and Linux mixes them up.
    pub onlink: bool,
    /// RTF_REJECT: takes no packets. By its type, or because it leads to lo.
    pub refuse: bool,
    /// By a router advertisement (RTF_ADDRCONF).
    pub ra: bool,
    /// When it goes, in ms since boot.
    pub expires: Option<u64>,
    /// RTA_PREF.
    pub pref: u8,
    pub metrics: Metrics,
    /// As a hop of a multipath route: one less than its share.
    pub weight: u8,
}

fn bits(plen: u8) -> u128 {
    u128::MAX.checked_shl(128 - plen as u32).unwrap_or(0)
}

/// `ip`/`plen` without the host bits.
fn network(ip: Ipv6Addr, plen: u8) -> Ipv6Cidr {
    Ipv6Cidr::new((ip.to_bits() & bits(plen)).into(), plen)
}

/// Where a prefix is in the list: by table as Linux hashes them, then as it
/// walks a table's tree, what a prefix contains before the prefix itself.
type Place = (u32, u32, u128, Reverse<u8>);

fn place(table: u32, dst: &Ipv6Cidr) -> Place {
    let plen = dst.prefix_len();
    let end = dst.address().to_bits() | !bits(plen);
    (table & 0xff, table, end, Reverse(plen))
}

impl Entry {
    pub fn new(ip: Ipv6Addr, plen: u8) -> Entry {
        Entry {
            table: MAIN,
            dst: network(ip, plen),
            metric: USER_METRIC,
            ty: UNICAST,
            proto: PROTO_BOOT,
            gw: None,
            oif: 0,
            src: None,
            onlink: false,
            refuse: false,
            ra: false,
            expires: None,
            pref: 0,
            metrics: Metrics::default(),
            weight: 0,
        }
    }

    fn place(&self) -> Place {
        place(self.table, &self.dst)
    }

    /// Whether `o` is a hop of the same multipath route.
    fn sibling(&self, o: &Entry) -> bool {
        let hop = |e: &Entry| e.gw.is_some() && !e.ra;
        hop(self) && hop(o) && (self.place(), self.metric) == (o.place(), o.metric)
    }

    /// Whether its time is over. One made by hand still shows for a while.
    fn expired(&self) -> bool {
        self.expires.is_some_and(|t| t <= super::addr::now_ms())
    }

    /// When it goes. Linux's collector comes by every 30 s.
    fn end(&self) -> Option<u64> {
        self.expires.map(|t| if self.ra { t } else { t + 30_000 })
    }

    /// As netlink tells of it once it is gone.
    fn past(&self) -> Route {
        Route {
            expires: None,
            ..self.route(Vec::new())
        }
    }

    /// Its RTF_* flags.
    pub fn flags(&self) -> u32 {
        const UP: u32 = 1;
        const GATEWAY: u32 = 2;
        const REJECT: u32 = 0x200;
        const NONEXTHOP: u32 = 0x20_0000;
        const DEFAULT: u32 = 0x1_0000;
        const ADDRCONF: u32 = 0x4_0000;
        const PREFIX_RT: u32 = 0x8_0000;
        const RTF_ANYCAST: u32 = 0x10_0000;
        const EXPIRES: u32 = 0x40_0000;
        const RTF_LOCAL: u32 = 0x8000_0000;
        if self.refuse {
            return REJECT | NONEXTHOP;
        }
        let mut f = UP | (self.onlink as u32) << 2;
        if self.gw.is_some() {
            f |= GATEWAY;
        }
        if self.ra {
            f |= ADDRCONF
                | if self.gw.is_some() {
                    DEFAULT
                } else {
                    PREFIX_RT
                };
        }
        if self.expires.is_some() {
            f |= EXPIRES;
        }
        if self.ty == ANYCAST {
            f |= RTF_ANYCAST | NONEXTHOP;
        }
        if self.ty == LOCAL {
            f |= RTF_LOCAL;
            if self.proto == PROTO_KERNEL {
                f |= NONEXTHOP;
            }
        }
        f
    }

    /// As netlink tells of it, with the `hops` of a multipath route.
    pub(super) fn route(&self, hops: Vec<Hop>) -> Route {
        Route {
            family: 10,
            table: self.table,
            proto: self.proto,
            scope: 0,
            ty: self.ty,
            flags: match self.onlink && hops.is_empty() {
                true => 4,
                false => 0,
            },
            dst: (self.dst.prefix_len() != 0).then_some(IpCidr::Ipv6(self.dst)),
            gw: self.gw.map(IpAddress::Ipv6),
            src: self.src.map(IpAddress::Ipv6),
            oif: self.oif,
            metric: self.metric,
            hops,
            expires: self.expires,
            pref: self.pref,
            metrics: self.metrics.clone(),
            from: None,
            iif: 0,
            tos: 0,
        }
    }
}

/// What a route to be deleted must match; 0 or None: anything.
pub struct Match {
    pub table: u32,
    pub dst: Ipv6Cidr,
    pub metric: u32,
    pub proto: u8,
    pub gw: Option<Ipv6Addr>,
    pub oif: u32,
    /// All hops of a multipath route, unless `gw` names one.
    pub all: bool,
}

/// The routes, sorted by place and metric.
#[derive(Clone, Default)]
pub struct Fib6 {
    list: Vec<Entry>,
    /// The kernel's own routes, as last put in.
    own: Vec<Entry>,
    /// The other tables made for routes; they stay as long as there is room.
    tables: Vec<u32>,
    /// How many routes were removed (fib_discarded_routes).
    gone: usize,
}

impl Entry {
    pub(super) fn for_stack(&self) -> smoltcp::iface::Route {
        smoltcp::iface::Route {
            cidr: IpCidr::Ipv6(self.dst),
            via_router: self.gw.unwrap_or(Ipv6Addr::UNSPECIFIED).into(),
            direct: self.gw.is_none(),
            discard: self.refuse || matches!(self.ty, LOCAL | ANYCAST),
            weight: self.weight as u32 + 1,
            source: self.src.map(IpAddress::Ipv6),
            preferred_until: None,
            expires_at: None,
        }
    }
}

impl Fib6 {
    pub fn iter(&self) -> impl Iterator<Item = &Entry> {
        self.list.iter()
    }

    /// Every table there is, in order.
    pub fn tables(&self) -> Vec<u32> {
        let mut v = self.tables.clone();
        v.extend([MAIN, LOCAL_TABLE]);
        v.sort_by_key(|t| (t & 0xff, *t));
        v.dedup();
        v
    }

    /// rt6_stats: the nodes of the tables' trees but for their roots, those
    /// with routes, the routes, and the removed ones.
    pub fn stats(&self) -> [usize; 4] {
        let (mut nodes, mut with) = (0, 0);
        for t in self.tables() {
            let mut own: Vec<(u128, u8)> = (self.list.iter())
                .filter(|e| e.table == t && e.dst.prefix_len() != 0)
                .map(|e| (e.dst.address().to_bits(), e.dst.prefix_len()))
                .collect();
            own.sort();
            own.dedup();
            with += own.len();
            // Where two branches meet there is a node, too.
            let mut all = own.clone();
            all.extend(own.windows(2).filter_map(|w| {
                let common = (w[0].0 ^ w[1].0).leading_zeros() as u8;
                let plen = common.min(w[0].1).min(w[1].1);
                (plen != 0).then_some((w[0].0 & bits(plen), plen))
            }));
            all.sort();
            all.dedup();
            nodes += all.len();
        }
        [nodes, with, self.list.len(), self.gone]
    }

    fn span(&self, p: Place) -> core::ops::Range<usize> {
        self.list.partition_point(|e| e.place() < p)..self.list.partition_point(|e| e.place() <= p)
    }

    /// All hops of the route that has the `i`th entry, from that one on;
    /// none if it is the only one.
    fn hops(&self, i: usize) -> Vec<Hop> {
        let e = &self.list[i];
        let of = |k: usize| {
            let o = &self.list[k];
            o.gw.filter(|_| o.sibling(e)).map(|gw| Hop {
                oif: o.oif,
                flags: o.onlink as u8 * 4,
                weight: o.weight,
                gw: Some(gw.into()),
            })
        };
        let span = self.span(e.place());
        let v: Vec<Hop> = (i..span.end).chain(span.start..i).filter_map(of).collect();
        if v.len() > 1 { v } else { Vec::new() }
    }

    /// The routes for a dump, multipath ones once; only those of advertised
    /// prefixes if `prefix`.
    pub(super) fn dump(&self, prefix: bool) -> Vec<Route> {
        let first = |&i: &usize| {
            let e = &self.list[i];
            let mut before = self.list[self.span(e.place()).start..i].iter();
            !before.any(|o| e.sibling(o))
        };
        (0..self.list.len())
            .filter(first)
            .filter(|&i| !prefix || self.list[i].ra && self.list[i].gw.is_none())
            .map(|i| self.list[i].route(self.hops(i)))
            .collect()
    }

    /// The best route to `dst` through `oif` (0: any) in `table`.
    fn best(&self, table: u32, dst: Ipv6Addr, oif: u32) -> Option<&Entry> {
        // Longer prefixes come before those that contain them.
        let fits = |e: &&Entry| {
            e.table == table
                && e.dst.contains_addr(&dst)
                && (oif == 0 || e.oif == oif)
                && !e.expired()
        };
        let e = self.list.iter().find(fits)?;
        let e = self.preferred(e, fits);
        let ways: Vec<&Entry> = self.ways(e).into_iter().filter(fits).collect();
        let share = ways.iter().map(|e| e.weight as u32 + 1);
        match ways.len() {
            0 | 1 => Some(e),
            _ => Some(ways[smoltcp::iface::spread(&dst.into(), share)]),
        }
    }

    /// The hops of the multipath route that `e` is one of, else `e`.
    fn ways<'a>(&'a self, e: &'a Entry) -> Vec<&'a Entry> {
        let all = self.list[self.span(e.place())].iter();
        let v: Vec<&Entry> = all.filter(|o| e.sibling(o)).collect();
        if v.is_empty() { alloc::vec![e] } else { v }
    }

    /// Of the routes like `e` that `fits` finds, the first of the highest
    /// router preference (rt6_score_route).
    fn preferred<'a>(&'a self, e: &'a Entry, fits: impl Fn(&&'a Entry) -> bool) -> &'a Entry {
        // RTA_PREF: 0 is medium, 1 high, 3 low.
        let rank = |e: &Entry| match e.pref {
            0 => 1,
            1 => 2,
            _ => 0,
        };
        let alike = |o: &&Entry| (o.dst, o.table, o.metric) == (e.dst, e.table, e.metric);
        let all = self.list[self.span(e.place())].iter();
        let all = all.filter(alike).filter(fits);
        all.fold(e, |a, b| if rank(b) > rank(a) { b } else { a })
    }

    /// The route in `table` that a packet to `dst` takes, or why it is
    /// refused (ip6_rt_type_to_error). None: look further.
    fn within(&self, table: u32, dst: Ipv6Addr, oif: u32) -> KResult<Option<&Entry>> {
        match self.best(table, dst, oif) {
            Some(e) => match e.ty {
                BLACKHOLE => Err(EINVAL),
                UNREACHABLE => Err(EHOSTUNREACH),
                PROHIBIT => Err(EACCES),
                THROW => Ok(None),
                _ => Ok(Some(e)),
            },
            None => Ok(None),
        }
    }

    /// The same by the first policy rules.
    fn lookup(&self, dst: Ipv6Addr, oif: u32) -> KResult<&Entry> {
        for table in [LOCAL_TABLE, MAIN] {
            if let Some(e) = self.within(table, dst, oif)? {
                return Ok(e);
            }
        }
        Err(ENETUNREACH)
    }

    /// Have a table there (fib6_new_table).
    pub(super) fn make(&mut self, table: u32) -> KResult<()> {
        if matches!(table, MAIN | LOCAL_TABLE) || self.tables.contains(&table) {
            return Ok(());
        }
        if self.tables.len() >= MAX_TABLES {
            let used = |t: &u32| self.list.iter().any(|e| e.table == *t);
            self.tables.retain(used);
        }
        if self.tables.len() >= MAX_TABLES {
            return Err(ENOMEM);
        }
        self.tables.push(table);
        Ok(())
    }

    /// fib6_add_rt2node, after the checks of the route itself. Gives its
    /// place in the list and the NLM_F_* flags to tell of it with.
    /// The kernel's `own` always have room.
    fn insert(&mut self, new: Entry, how: How, own: bool) -> KResult<(usize, u16)> {
        const REPLACE: u16 = 0x100;
        const EXCL: u16 = 0x200;
        const CREATE: u16 = 0x400;
        const APPEND: u16 = 0x800;
        let mut flags = CREATE | EXCL | if how.append { APPEND } else { 0 };
        let span = self.span(new.place());
        let mut at = span.end;
        // To be replaced: one that also has, or hasn't, a gateway; else any.
        let (mut like, mut other) = (None, None);
        for i in span.clone() {
            let o = &self.list[i];
            if o.metric > new.metric {
                at = i;
                break;
            }
            if o.metric < new.metric {
                continue;
            }
            if how.excl {
                return Err(EEXIST);
            }
            flags &= !EXCL;
            if how.replace {
                // An advertised one isn't a hop of others.
                let hop = |e: &Entry| e.gw.is_some() && !e.ra;
                if hop(o) == hop(&new) {
                    like = like.or(Some(i));
                } else {
                    other = other.or(Some(i));
                }
            } else if (o.oif, o.gw) == (new.oif, new.gw) {
                // The one there lasts as long as either, and is no longer
                // the advertisements' if it was added otherwise.
                let o = &mut self.list[i];
                if o.expires.is_some() {
                    o.expires = new.expires;
                    o.ra &= new.ra || new.expires.is_some();
                }
                return Err(EEXIST);
            }
        }
        if let Some(i) = like.or(other) {
            let old = core::mem::replace(&mut self.list[i], new);
            // The other hops go too; they come after the first.
            for k in (i + 1..span.end).rev() {
                if self.list[k].sibling(&old) {
                    self.list.remove(k);
                }
            }
            return Ok((i, REPLACE));
        }
        if how.replace && !how.create {
            return Err(ENOENT);
        }
        if !own && self.list.len() >= MAX_ROUTES {
            return Err(ENOMEM);
        }
        self.make(new.table)?;
        self.list.insert(at, new);
        Ok((at, flags))
    }

    /// ip6_route_del. Gives what to tell of.
    fn remove(&mut self, m: &Match, lo: u32) -> KResult<Route> {
        let span = self.span(place(m.table, &m.dst));
        let fits = |e: &Entry| {
            (m.oif == 0 || m.oif == e.oif)
                && (m.gw.is_none() || m.gw == e.gw)
                && (m.metric == 0 || m.metric == e.metric)
                && (m.proto == 0 || m.proto == e.proto)
        };
        let Some(i) = span.clone().find(|&i| fits(&self.list[i])) else {
            // The root of a tree without a default route holds a null one.
            let null = span.is_empty()
                && m.dst.prefix_len() == 0
                && self.tables().contains(&m.table)
                && (m.oif == 0 || m.oif == lo)
                && m.gw.is_none()
                && matches!(m.metric, 0 | u32::MAX)
                && matches!(m.proto, 0 | PROTO_KERNEL);
            return Err(if null { ENOENT } else { ESRCH });
        };
        let whole = m.all && m.gw.is_none();
        let hops = if whole { self.hops(i) } else { Vec::new() };
        let n = self.list.len();
        let old = self.list.remove(i);
        if whole {
            self.list.retain(|e| !e.sibling(&old));
        }
        self.gone += n - self.list.len();
        Ok(match hops.is_empty() {
            true => old.past(),
            false => old.route(hops),
        })
    }

    /// When the first route goes out of use, or is to be removed.
    fn next_end(&self) -> u64 {
        let next = |e: &Entry| e.expires.filter(|_| !e.expired()).or(e.end());
        self.list.iter().filter_map(next).min().unwrap_or(u64::MAX)
    }

    /// The best route per prefix, for the stack.
    pub(super) fn for_stack(&self) -> Vec<smoltcp::iface::Route> {
        let mut out: Vec<smoltcp::iface::Route> = Vec::new();
        let mut near: Vec<Ipv6Cidr> = Vec::new();
        for table in [LOCAL_TABLE, MAIN] {
            let mut last = None;
            for e in (self.list.iter()).filter(|e| e.table == table && !e.expired()) {
                // The stack knows its addresses, and has one link for groups.
                // A local table's THROW leaves it to main.
                if e.dst.address().is_multicast()
                    || e.ty == THROW && table != MAIN
                    || e.ty == LOCAL && e.proto == PROTO_KERNEL
                    || last.replace(e.dst) == Some(e.dst)
                    || table == MAIN && near.iter().any(|n| n.contains_subnet(&e.dst))
                {
                    continue;
                }
                if table != MAIN {
                    near.push(e.dst);
                }
                let e = self.preferred(e, |o| !o.expired());
                let live = self.ways(e).into_iter().filter(|e| !e.expired());
                out.extend(live.map(Entry::for_stack));
            }
        }
        out
    }
}

fn v6s(l: &Link) -> impl Iterator<Item = (Ipv6Addr, &Addr)> {
    l.addrs.iter().filter_map(|a| match a.address() {
        IpAddress::Ipv6(ip) => Some((ip, a)),
        _ => None,
    })
}

/// When the last address that `l` made from advertised prefix `dst` ends;
/// None if there is none.
fn auto_end(l: &Link, dst: &Ipv6Cidr) -> Option<u64> {
    v6s(l)
        .filter(|(ip, a)| a.auto && network(*ip, a.prefix_len()) == *dst)
        .map(|(_, a)| a.life.end())
        .max()
}

fn is_lo(l: &Link) -> bool {
    l.flags & IFF_LOOPBACK != 0
}

fn lo(links: &[Link]) -> u32 {
    links.iter().find(|l| is_lo(l)).map_or(0, |l| l.index)
}

/// The kernel's routes for the up interfaces: multicast, and for each
/// address its subnet and itself, which also a down interface has (addrconf_add_mroute, addrconf_prefix_route,
/// addrconf_f6i_alloc).
pub(super) fn own_routes(links: &[Link]) -> Vec<Entry> {
    let mut v: Vec<Entry> = Vec::new();
    for l in links.iter().filter(|l| l.ipv6) {
        let own = |ip, plen| Entry {
            proto: PROTO_KERNEL,
            metric: OWN_METRIC,
            oif: l.index,
            ..Entry::new(ip, plen)
        };
        if !is_lo(l) && l.up {
            v.push(Entry {
                table: LOCAL_TABLE,
                ty: MULTICAST,
                ..own(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8)
            });
        }
        for (ip, a) in v6s(l) {
            let mut e = own(ip, a.prefix_len());
            if a.metric != 0 {
                e.metric = a.metric;
            }
            e.refuse = is_lo(l);
            let shared = |o: &Entry| (o.table, o.dst, o.oif) == (e.table, e.dst, e.oif);
            if l.up
                && !(ip.is_loopback() && is_lo(l))
                && a.given & NOPREFIXROUTE == 0
                && !a.auto
                && !v.iter().any(shared)
            {
                v.push(e);
            }
            if !a.usable() {
                continue;
            }
            v.push(Entry {
                table: LOCAL_TABLE,
                ty: LOCAL,
                metric: 0,
                ..own(ip, 128)
            });
            // addrconf_join_anycast: a router's address for the subnet.
            let subnet = Entry {
                table: LOCAL_TABLE,
                ty: ANYCAST,
                metric: 0,
                ..own(network(ip, a.prefix_len()).address(), 128)
            };
            let router = l.up && l.forwarding && !is_lo(l) && a.prefix_len() < 127;
            if router && !subnet.dst.address().is_unspecified() && !v.contains(&subnet) {
                v.push(subnet);
            }
        }
    }
    v
}

/// Whether `ip` is an address of this host. A link-local one, or ::1, only
/// on interface `oif` (ipv6_chk_addr).
fn is_own(links: &[Link], ip: Ipv6Addr, oif: u32) -> bool {
    let near = ip.is_unicast_link_local() || ip.is_loopback();
    (links.iter()).any(|l| (!near || l.index == oif) && v6s(l).any(|(o, a)| o == ip && a.usable()))
}

/// The same, but `ip` may still be in the check for duplicates.
fn is_given(links: &[Link], ip: Ipv6Addr, oif: u32) -> bool {
    let near = ip.is_unicast_link_local() || ip.is_loopback();
    (links.iter()).any(|l| (!near || l.index == oif) && v6s(l).any(|(o, _)| o == ip))
}

/// The scope of an address, as __ipv6_addr_src_scope.
fn scope(ip: Ipv6Addr) -> i32 {
    match ip.octets() {
        [0xff, s, ..] => (s & 15) as i32,
        _ if ip.is_unicast_link_local() || ip.is_loopback() => 2,
        [0xfe, 0xc0..=0xff, ..] => 5,
        _ => 14,
    }
}

/// The policy label of an address (ip6addrlbl_init_table).
fn label(ip: Ipv6Addr) -> u32 {
    let s = ip.segments();
    match s {
        _ if ip.is_loopback() => 0,
        [0, 0, 0, 0, 0, 0xffff, ..] => 4,
        [0, 0, 0, 0, 0, 0, ..] => 3,
        [0x2001, 0, ..] => 6,
        [0x2001, 0x10..=0x1f, ..] => 7,
        [0x2002, ..] => 2,
        [0x3ffe, ..] => 12,
        [0xfec0..=0xfeff, ..] => 11,
        [0xfc00..=0xfdff, ..] => 5,
        _ => 1,
    }
}

/// The address to send from to `dst` out of `oif` (ipv6_dev_get_saddr).
fn select(links: &[Link], oif: u32, dst: Ipv6Addr) -> Option<Ipv6Addr> {
    let near = dst.is_multicast() || dst.is_unicast_link_local();
    let want = scope(dst);
    let mut best = None;
    for l in (links.iter()).filter(|l| !near || l.index == oif) {
        for (ip, a) in v6s(l).filter(|(_, a)| a.usable()) {
            let s = scope(ip);
            let common = (ip.to_bits() ^ dst.to_bits()).leading_zeros();
            let score = (
                ip == dst,
                if s >= want { -s } else { s - 128 },
                a.flags() & super::addr::DEPRECATED == 0,
                l.index == oif,
                label(ip) == label(dst),
                common.min(a.prefix_len() as u32),
            );
            // The first of equals.
            if best.is_none_or(|(b, _)| score > b) {
                best = Some((score, ip));
            }
        }
    }
    best.map(|(_, ip)| ip)
}

/// Check a new route's gateway and give its interface (ip6_validate_gw).
fn check_gw(links: &[Link], fib: &Fib6, e: &Entry, gw: Ipv6Addr) -> Result<u32, Fail> {
    let own = || Err(says(EINVAL, "Gateway can not be a local address"));
    let mut oif = e.oif;
    if oif != 0 && is_given(links, gw, oif) {
        return own();
    }
    if !gw.is_unicast_link_local() {
        if gw.is_multicast() || gw.is_unspecified() {
            return Err(says(EINVAL, "Invalid gateway address"));
        }
        if e.onlink {
            if let Some(r) = fib.best(MAIN, gw, oif)
                && !r.refuse
                && !r.dst.address().is_unspecified()
                && r.ty != UNICAST
            {
                let m = "Nexthop has invalid gateway or device mismatch";
                return Err(says(EINVAL, m));
            }
        } else {
            let near = |r: &&Entry| !r.refuse && r.gw.is_none();
            let r = match fib.best(e.table, gw, oif).filter(near) {
                Some(r) => r,
                None => (fib.lookup(gw, oif).ok().filter(near)).ok_or(EHOSTUNREACH)?,
            };
            oif = r.oif;
        }
    }
    let none = || says(EINVAL, "Egress device not specified");
    let l = links.iter().find(|l| l.index == oif).ok_or_else(none)?;
    if is_lo(l) {
        let m = "Egress device can not be loopback device for this route";
        return Err(says(EINVAL, m));
    }
    if is_given(links, gw, oif) {
        return own();
    }
    Ok(oif)
}

/// Check a new route and complete it (ip6_route_info_create, fib6_nh_init).
fn check(links: &[Link], fib: &Fib6, e: &mut Entry) -> Result<(), Fail> {
    let down = || Err(says(ENETDOWN, "Nexthop device is not up"));
    let link = |i: u32| links.iter().find(|l| l.index == i);
    if e.ty > TYPES {
        return Err(says(EINVAL, "Invalid route type"));
    }
    if e.ty == 0 {
        e.ty = UNICAST;
    }
    if e.oif != 0 && link(e.oif).is_none() {
        return Err(ENODEV.into());
    }
    let none = || says(ENODEV, "Nexthop device required for onlink");
    if e.onlink && !link(e.oif).ok_or_else(none)?.up {
        return down();
    }
    e.refuse |= matches!(e.ty, BLACKHOLE | UNREACHABLE | PROHIBIT | THROW);
    if e.refuse {
        e.oif = lo(links);
        e.gw = None;
    } else {
        if let Some(gw) = e.gw {
            e.oif = check_gw(links, fib, e, gw)?;
        }
        let l = link(e.oif).ok_or(ENODEV)?;
        if !l.ipv6 {
            return Err(says(EACCES, "IPv6 is disabled on nexthop device"));
        }
        if !l.up {
            return down();
        }
        e.refuse = is_lo(l) && e.ty != LOCAL && !e.dst.address().is_loopback();
    }
    match e.src {
        Some(s) if !is_own(links, s, e.oif) => Err(says(EINVAL, "Invalid source address")),
        _ => Ok(()),
    }
}

/// The route of `f` by `rules`.
pub(super) fn follow(links: &[Link], rules: &Rules, fib: &Fib6, f: &Flow) -> KResult<Entry> {
    let dst = f.to6();
    let look = |r: &Rule| {
        let e = fib.within(r.table, dst, f.oif)?;
        // The source it would get is what counts (fib6_rule_saddr).
        let from = |e: &&Entry| {
            let any = r.flags & FIND_SADDR == 0 || r.src.1 == 0 || f.src != 0;
            let own = || select(links, e.oif, dst);
            any || own().is_some_and(|s| within(r.src, s.to_bits(), 128))
        };
        let e = e.filter(|e| !r.suppresses(e.dst.prefix_len()));
        Ok(e.filter(from).cloned())
    };
    rules.walk(links, f, look)?.ok_or(ENETUNREACH)
}

/// Route `e` as one to `dst` takes it.
fn sent(links: &[Link], dst: Ipv6Addr, mut e: Entry) -> Entry {
    e.src = e.src.or_else(|| select(links, e.oif, dst));
    if e.ty == LOCAL {
        e.oif = lo(links);
    }
    e
}

impl NetNs {
    /// The route to `dst` out of interface `oif` (0: any), with the source
    /// address to use, if there is any (ip6_route_output, ip6_route_get_saddr).
    pub fn route6(&self, dst: Ipv6Addr, oif: u32) -> KResult<Entry> {
        let links = self.links.lock();
        let e = self.fib6.lock().lookup(dst, oif)?.clone();
        Ok(sent(&links, dst, e))
    }

    /// The route of a table that `f` follows by the policy rules.
    pub(super) fn find6(&self, f: &Flow) -> KResult<Entry> {
        let links = self.links.lock();
        let rules = self.rules.lock();
        let rules = rules.iter().find(|r| r.fam() == 10).unwrap();
        follow(&links, rules, &self.fib6.lock(), f)
    }

    /// `route6` by the policy rules.
    pub(super) fn route6_by(&self, f: &Flow) -> KResult<Entry> {
        let e = self.find6(f)?;
        Ok(sent(&self.links.lock(), f.to6(), e))
    }

    /// `route6` for a packet without a source address, which Linux looks for
    /// first (ip6_dst_lookup_tail): EADDRNOTAVAIL if there is none at all.
    pub fn way6(&self, f: &Flow) -> KResult<Entry> {
        self.route6_by(f).map_err(|e| {
            let links = self.links.lock();
            match links.iter().any(|l| v6s(l).any(|(_, a)| a.usable())) {
                true => e,
                false => EADDRNOTAVAIL,
            }
        })
    }

    pub fn add_route6(&self, mut e: Entry, how: How, by: Cause) -> Result<(), Fail> {
        {
            // Kept, so that the interface can't go down meanwhile.
            let links = self.links.lock();
            let mut fib = self.fib6.lock();
            check(&links, &fib, &mut e)?;
            let done = fib.insert(e, how, false);
            // Even a refused one may have given another a new time.
            self.note_end(fib.next_end());
            let (i, flags) = done.map_err(|e| match e {
                ENOENT => says(e, "Can not replace route - no match found"),
                e => e.into(),
            })?;
            let r = fib.list[i].route(fib.hops(i));
            self.note_route(true, flags, &r, by);
        }
        self.push_routes();
        self.send_notes();
        Ok(())
    }

    /// Add the hops of a multipath route, all or none
    /// (ip6_route_multipath_add).
    pub fn add_ways6(&self, mut ways: Vec<Entry>, how: How, by: Cause) -> Result<(), Fail> {
        // Checking each takes a while.
        if ways.len() > MAX_ROUTES {
            return Err(ENOMEM.into());
        }
        {
            let links = self.links.lock();
            let mut fib = self.fib6.lock();
            for i in 0..ways.len() {
                check(&links, &fib, &mut ways[i])?;
                let e = &ways[i];
                if e.gw.is_none() {
                    let m = "Device only routes can not be added for IPv6 using the multipath API.";
                    return Err(says(EINVAL, m));
                }
                if ways[..i].iter().any(|o| (o.oif, o.gw) == (e.oif, e.gw)) {
                    return Err(EEXIST.into());
                }
            }
            let replaced = how.replace;
            let mut added: Vec<Entry> = Vec::new();
            let mut failed = None;
            for (k, e) in ways.into_iter().enumerate() {
                // Only the first replaces, or minds that there is one.
                let how = match k {
                    0 => how,
                    _ => How {
                        create: true,
                        excl: false,
                        replace: false,
                        append: how.append,
                    },
                };
                match fib.insert(e.clone(), how, false) {
                    Ok(_) => added.push(e),
                    Err(e) => {
                        failed = Some(e);
                        break;
                    }
                }
            }
            self.note_end(fib.next_end());
            let Some(new) = added.first() else {
                return Err(match failed.unwrap_or(EINVAL) {
                    ENOENT => says(ENOENT, "Can not replace route - no match found"),
                    e => e.into(),
                });
            };
            // Told of from its first new hop on, even if some are to go again.
            // Appended ones are, from the route's first.
            let first = (fib.list.iter())
                .position(|e| e == new || how.append && e.sibling(new))
                .ok_or(ESRCH)?;
            let hops = fib.hops(first);
            // NLM_F_REPLACE; CREATE, maybe with APPEND.
            let flags = match (replaced, how.append) {
                (true, _) => 0x100,
                (_, true) => 0xc00,
                _ => 0x400,
            };
            self.note_route(true, flags, &fib.list[first].route(hops), by);
            if let Some(e) = failed {
                for e in &added {
                    fib.list.retain(|o| o != e);
                    self.note_route(false, 0, &e.past(), by);
                }
                fib.gone += added.len();
                drop(fib);
                drop(links);
                self.push_routes();
                self.send_notes();
                return Err(e.into());
            }
        }
        self.push_routes();
        self.send_notes();
        Ok(())
    }

    pub fn del_route6(&self, m: &Match, by: Cause) -> Result<(), Fail> {
        {
            let links = self.links.lock();
            let mut fib = self.fib6.lock();
            let r = match fib.remove(m, lo(&links)) {
                Err(e) if !fib.tables().contains(&m.table) => {
                    return Err(says(e, super::fib::NO_TABLE));
                }
                r => r?,
            };
            drop(fib);
            self.note_route(false, 0, &r, by);
        }
        self.push_routes();
        self.send_notes();
        Ok(())
    }

    /// Whether subnet route `r` of an address needn't be told of: when it is
    /// added, as there is one already; when removed, as it stays for an
    /// advertised address of `l`.
    pub(super) fn quiet6(&self, l: &Link, r: &Route, new: bool) -> bool {
        let Some(IpCidr::Ipv6(dst)) = r.dst.filter(|_| r.ty == UNICAST) else {
            return false;
        };
        if !new {
            return auto_end(l, &dst).is_some_and(|t| t > super::addr::now_ms());
        }
        let fib = self.fib6.lock();
        let key = (r.table, dst, r.metric, r.oif);
        let same = |e: &Entry| e.gw.is_none() && (e.table, e.dst, e.metric, e.oif) == key;
        fib.list.iter().any(same)
    }

    /// Whether a route is there, as one of its own.
    pub(super) fn has_route6(&self, r: &Route) -> bool {
        let fib = self.fib6.lock();
        fib.list.iter().any(|e| e.route(Vec::new()) == *r)
    }

    /// Interface `oif` goes down: take its routes, hop by hop (fib6_ifdown).
    pub(super) fn take_routes6(&self, oif: u32) -> Vec<Route> {
        let mut fib = self.fib6.lock();
        let by = fib.list.iter().filter(|e| e.oif == oif);
        let v: Vec<Route> = by.map(|e| e.route(Vec::new())).collect();
        fib.list.retain(|e| e.oif != oif);
        // Put in again by the next `sync_routes6` that finds it up.
        fib.own.retain(|e| e.oif != oif);
        fib.gone += v.len();
        v
    }

    /// Router `gw` on `oif` is a default one for `life` seconds (0: no more).
    pub(super) fn ra_default(
        &self,
        oif: u32,
        gw: Ipv6Addr,
        life: u32,
        metric: u32,
        pref: u8,
        hop_limit: u8,
    ) {
        let new = Entry {
            metric,
            proto: PROTO_RA,
            gw: Some(gw),
            oif,
            ra: true,
            expires: Some(super::addr::now_ms() + life as u64 * 1000),
            pref,
            metrics: Metrics::hop_limit(hop_limit),
            ..Entry::new(Ipv6Addr::UNSPECIFIED, 0)
        };
        self.ra_route(new, life != 0);
    }

    /// `ip`/`plen` is on link `oif` for `valid` seconds (u32::MAX: for ever).
    pub(super) fn ra_prefix(&self, oif: u32, ip: Ipv6Addr, plen: u8, valid: u32) {
        let until = super::addr::now_ms() + valid as u64 * 1000;
        let new = Entry {
            metric: OWN_METRIC,
            proto: PROTO_KERNEL,
            oif,
            ra: true,
            expires: (valid != u32::MAX).then_some(until),
            ..Entry::new(ip, plen)
        };
        self.ra_route(new, valid != 0);
    }

    /// Bring the route an advertisement gave in line with `new`; remove it
    /// unless it is to `stay`.
    fn ra_route(&self, new: Entry, stay: bool) {
        let mut fib = self.fib6.lock();
        let same = |o: &Entry| {
            o.ra && (o.table, o.dst, o.oif, o.gw) == (new.table, new.dst, new.oif, new.gw)
        };
        if let Some(i) = fib.list.iter().position(same) {
            if stay && fib.list[i].metric == new.metric {
                fib.list[i] = new;
                return;
            }
            let old = fib.list.remove(i);
            fib.gone += 1;
            self.note_route(false, 0, &old.past(), Cause::default());
        }
        let how = How {
            create: true,
            excl: false,
            replace: false,
            append: false,
        };
        let r = new.route(Vec::new());
        let alike = |e: &&Entry| e.ra && e.gw.is_some() == new.gw.is_some();
        let room = fib.list.iter().filter(alike).count() < MAX_RA;
        if stay
            && room
            && let Ok((_, flags)) = fib.insert(new, how, false)
        {
            self.note_route(true, flags, &r, Cause::default());
        }
    }

    /// Remove the routes that `gone` finds.
    fn drop_routes6(&self, gone: impl Fn(&Entry) -> bool) {
        let mut fib = self.fib6.lock();
        let mut i = 0;
        while i < fib.list.len() {
            if gone(&fib.list[i]) {
                let old = fib.list.remove(i);
                fib.gone += 1;
                self.note_route(false, 0, &old.past(), Cause::default());
            } else {
                i += 1;
            }
        }
    }

    /// Remove the routes whose time is over.
    pub(super) fn expire_routes6(&self, now: u64) {
        self.drop_routes6(|e| e.end().is_some_and(|t| t <= now));
    }

    /// `oif` is a router now: it follows no others (rt6_purge_dflt_routers).
    pub(super) fn drop_ra_defaults(&self, oif: u32) {
        self.drop_routes6(|e| e.ra && e.gw.is_some() && e.oif == oif);
    }

    /// When the first route goes, in ms since boot.
    pub(super) fn routes6_end(&self) -> u64 {
        self.fib6.lock().next_end()
    }

    /// For tests: the seconds left of the advertised default and prefix
    /// route on `oif` (u32::MAX: no end).
    pub(super) fn ra_lives(&self, oif: u32) -> (Option<u32>, Option<u32>) {
        let fib = self.fib6.lock();
        let now = super::addr::now_ms();
        let left = |router: bool| {
            let mut own = fib.list.iter().filter(|e| e.ra && e.oif == oif);
            let e = own.find(|e| e.gw.is_some() == router)?;
            Some(
                e.expires
                    .map_or(u32::MAX, |t| (t.saturating_sub(now)).div_ceil(1000) as u32),
            )
        };
        (left(true), left(false))
    }

    /// Whether a socket on `dev` (0: any) may bind to `ip`.
    pub fn check_own6(&self, ip: Ipv6Addr, dev: u32) -> KResult<()> {
        let links = self.links.lock();
        if dev != 0 && !links.iter().any(|l| l.index == dev) {
            return Err(ENODEV);
        }
        let near = ip.is_unicast_link_local();
        match ip.is_multicast() || !near || is_own(&links, ip, dev) {
            true => Ok(()),
            false => Err(EADDRNOTAVAIL),
        }
    }

    /// Bring the routes in line with the interfaces and their addresses.
    pub(super) fn sync_routes6(&self, links: &[Link]) {
        let mut fib = self.fib6.lock();
        let own = own_routes(links);
        let old = core::mem::take(&mut fib.own);
        let n = fib.list.len();
        for o in old.iter().filter(|o| !own.contains(o)) {
            // As long as an advertised address needs it
            // (check_cleanup_prefix_route).
            let l = links.iter().find(|l| l.index == o.oif && l.up && l.ipv6);
            if let Some(t) = l.and_then(|l| auto_end(l, &o.dst))
                && o.ty == UNICAST
            {
                for e in fib.list.iter_mut().filter(|e| *e == o) {
                    e.expires = (t != u64::MAX).then_some(t);
                }
                continue;
            }
            fib.list.retain(|e| e != o);
        }
        fib.gone += n - fib.list.len();
        // rt6_remove_prefsrc.
        for e in fib.list.iter_mut() {
            e.src = e.src.filter(|s| is_own(links, *s, e.oif));
        }
        for n in own.iter().filter(|n| !old.contains(n)) {
            let how = How {
                create: true,
                excl: false,
                replace: false,
                append: false,
            };
            let _ = fib.insert(n.clone(), how, true);
        }
        fib.own = own;
    }
}

/// struct in6_rtmsg of SIOCADDRT and SIOCDELRT.
const RTMSG: usize = 80;
const RTF_GATEWAY: u32 = 2;
const RTF_HOST: u32 = 4;
const RTF_REJECT: u32 = 0x200;

/// SIOCADDRT and SIOCDELRT on an IPv6 socket (rtmsg_to_fib6_config).
pub fn ioctl(ns: &NetNs, add: bool, arg: u64) -> KResult<u64> {
    if !crate::task::cred::ns_capable(&ns.owner, crate::task::cred::CAP_NET_ADMIN) {
        return Err(EPERM);
    }
    let r: [u8; RTMSG] = crate::uaccess::read(arg)?;
    let ip = |o: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&r[o..o + 16]).unwrap());
    let int = |o: usize| u32::from_le_bytes(r[o..o + 4].try_into().unwrap());
    let short = |o: usize| u16::from_le_bytes([r[o], r[o + 1]]);
    let (ty, plen, src_len) = (int(48), short(52), short(54));
    let (metric, flags, oif) = (int(56), int(72), int(76));
    let gw = (flags & RTF_GATEWAY != 0).then(|| ip(32));
    if !add {
        if plen > 128 {
            return Err(ESRCH);
        }
        let m = Match {
            table: MAIN,
            dst: network(ip(0), plen as u8),
            metric,
            proto: 0,
            gw,
            oif,
            all: false,
        };
        ns.del_route6(&m, Cause::default())?;
        return Ok(0);
    }
    if plen > 128 || src_len != 0 {
        return Err(EINVAL);
    }
    let mut e = Entry::new(ip(0), plen as u8);
    if metric != 0 {
        e.metric = metric;
    }
    e.ty = u8::try_from(ty).map_err(|_| EINVAL)?;
    e.gw = gw;
    e.oif = oif;
    e.onlink = flags & RTF_HOST != 0;
    e.refuse = flags & RTF_REJECT != 0;
    let how = How {
        create: true,
        excl: false,
        replace: false,
        append: false,
    };
    ns.add_route6(e, how, Cause::default())?;
    Ok(0)
}
