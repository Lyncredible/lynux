//! IPv4 routes, as Linux's fib (net/ipv4/fib_frontend.c, fib_semantics.c,
//! fib_trie.c): the tables other than local, whose routes follow from the
//! interface addresses. The kernel's own subnet routes come and go with
//! addresses and interfaces (`NetNs::sync_routes`), which also takes along
//! the routes that needed them. smoltcp gets the best route per prefix.

use super::addr::{Addr, SCOPE_HOST, SCOPE_LINK, SCOPE_UNIVERSE};
use super::netlink::Hop;
use super::nlcheck::{Fail, Metrics, least_scope, says};
use super::rtnotify::Cause;
use super::rules::{Flow, Policy, Rule, Rules};
use super::{IFF_LOOPBACK, Link, NetNs};
use crate::errno::*;
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::net::Ipv4Addr;
use smoltcp::wire::{IpAddress, IpCidr, Ipv4Cidr};

pub const MAIN: u32 = 254;
const DEFAULT: u32 = 253;

pub const UNICAST: u8 = 1;
pub const LOCAL: u8 = 2;
pub const BROADCAST: u8 = 3;
pub const MULTICAST: u8 = 5;
const BLACKHOLE: u8 = 6;
pub const UNREACHABLE: u8 = 7;
const PROHIBIT: u8 = 8;
const THROW: u8 = 9;

const PROTO_KERNEL: u8 = 2;
pub const PROTO_BOOT: u8 = 3;

/// The most next hops of all routes together per namespace, so that a dump
/// fits a netlink socket's queue (unless the routes have many metrics).
const MAX_ROUTES: usize = 2048;
const MAX_TABLES: usize = 256;

#[derive(Clone, PartialEq)]
pub struct Entry {
    pub table: u32,
    /// Its host bits are zero.
    pub dst: Ipv4Cidr,
    pub tos: u8,
    pub metric: u32,
    pub ty: u8,
    pub scope: u8,
    pub proto: u8,
    pub gw: Option<Ipv4Addr>,
    /// 0: none (the types that refuse).
    pub oif: u32,
    pub src: Option<Ipv4Addr>,
    /// RTNH_F_ONLINK.
    pub onlink: bool,
    /// The gateway was this host itself when the route was made: the
    /// addresses are on the link.
    own_gw: bool,
    pub metrics: Metrics,
    /// All ways of a multipath route; the first is also above.
    pub ways: Vec<Way>,
}

/// One way of a route.
#[derive(Clone, PartialEq)]
pub struct Way {
    pub gw: Option<Ipv4Addr>,
    pub oif: u32,
    pub onlink: bool,
    /// One less than its share of the traffic.
    pub weight: u8,
    own_gw: bool,
    /// Its interface is down.
    dead: bool,
}

impl Way {
    pub fn new(oif: u32, gw: Option<Ipv4Addr>, onlink: bool, weight: u8) -> Way {
        Way {
            gw,
            oif,
            onlink,
            weight,
            own_gw: false,
            dead: false,
        }
    }

    /// The router.
    fn gateway(&self) -> Option<Ipv4Addr> {
        self.gw.filter(|_| !self.own_gw)
    }
}

impl Entry {
    pub fn new(dst: Ipv4Cidr) -> Entry {
        Entry {
            table: MAIN,
            dst,
            tos: 0,
            metric: 0,
            ty: UNICAST,
            scope: SCOPE_UNIVERSE,
            proto: PROTO_BOOT,
            gw: None,
            oif: 0,
            src: None,
            onlink: false,
            own_gw: false,
            metrics: Metrics::default(),
            ways: Vec::new(),
        }
    }

    /// Its ways that are of use, through `oif` if not 0.
    fn live(&self, oif: u32) -> Vec<Way> {
        if self.ways.is_empty() {
            return alloc::vec![Way {
                own_gw: self.own_gw,
                ..Way::new(self.oif, self.gw, self.onlink, 0)
            }];
        }
        let fits = |w: &&Way| !w.dead && (oif == 0 || w.oif == oif);
        self.ways.iter().filter(fits).cloned().collect()
    }

    /// Without a gateway.
    pub(super) fn direct(&self) -> bool {
        self.gw.is_none() && self.ways.iter().all(|w| w.gw.is_none())
    }

    pub(super) fn uses(&self, oif: u32) -> bool {
        match self.ways.is_empty() {
            true => self.oif == oif,
            false => self.ways.iter().any(|w| w.oif == oif && !w.dead),
        }
    }

    /// The way to `dst`, through `oif` if not 0 (fib_select_path).
    pub(super) fn way(&self, dst: Ipv4Addr, oif: u32) -> Way {
        let mut live = self.live(oif);
        let share = live.iter().map(|w| w.weight as u32 + 1);
        let i = match live.len() {
            0 => return Way::new(self.oif, self.gw, self.onlink, 0),
            1 => 0,
            _ => smoltcp::iface::spread(&dst.into(), share),
        };
        live.swap_remove(i)
    }

    /// This route by `w`, for the stack.
    pub(super) fn for_stack(&self, links: &[Link], w: &Way) -> smoltcp::iface::Route {
        let src = match refusal(self.ty) {
            Some(_) => None,
            None => (self.src).or_else(|| select(links, w.oif, w.gw, self.scope)),
        };
        // One of host scope is there without its interface.
        let up = links.iter().any(|l| l.index == w.oif && l.up);
        smoltcp::iface::Route {
            cidr: IpCidr::Ipv4(self.dst),
            via_router: w.gateway().unwrap_or(Ipv4Addr::UNSPECIFIED).into(),
            direct: w.gateway().is_none(),
            discard: self.ty != UNICAST || Some(w.oif) == lo(links) || !up,
            weight: w.weight as u32 + 1,
            source: src.map(IpAddress::Ipv4),
            preferred_until: None,
            expires_at: None,
        }
    }

    /// The ways as netlink tells of them.
    pub(super) fn hops(&self) -> Vec<Hop> {
        let hop = |w: &Way| Hop {
            oif: w.oif,
            // RTNH_F_ONLINK; DEAD and LINKDOWN
            flags: (w.onlink as u8 * 4) | (w.dead as u8 * 0x11),
            weight: w.weight,
            gw: w.gw.map(IpAddress::Ipv4),
        };
        self.ways.iter().map(hop).collect()
    }

    /// Order in a table: address, longer prefixes, higher TOS, metric.
    fn key(&self) -> (u32, u32, Reverse<u8>, Reverse<u8>, u32) {
        (
            self.table,
            self.dst.address().to_bits(),
            Reverse(self.dst.prefix_len()),
            Reverse(self.tos),
            self.metric,
        )
    }
}

/// Why a type of route refuses (fib_props).
fn refusal(ty: u8) -> Option<Errno> {
    match ty {
        BLACKHOLE => Some(EINVAL),
        UNREACHABLE => Some(EHOSTUNREACH),
        PROHIBIT => Some(EACCES),
        _ => None,
    }
}

const HOST_BITS: &str = "Invalid prefix for given prefix length";
pub(super) const NO_TABLE: &str = "FIB table does not exist";

/// The routes, sorted by `Entry::key`.
#[derive(Clone, Default)]
pub struct Fib {
    list: Vec<Entry>,
    /// The kernel's own routes, as last put in.
    own: Vec<Entry>,
    /// The tables that ever had a route, but main and local.
    tables: Vec<u32>,
    /// The interfaces that had an address then.
    had: Vec<u32>,
    /// Counts the lists made for the stack.
    made: u64,
}

/// How to add a route (NLM_F_*).
#[derive(Clone, Copy)]
pub struct How {
    pub create: bool,
    pub excl: bool,
    pub replace: bool,
    pub append: bool,
}

/// What a route to be deleted must match; None: anything.
pub struct Match {
    pub table: u32,
    pub dst: Ipv4Cidr,
    pub tos: u8,
    pub metric: u32,
    pub ty: u8,
    pub scope: Option<u8>,
    pub proto: u8,
    pub gw: Option<Ipv4Addr>,
    pub oif: u32,
    pub src: Option<Ipv4Addr>,
    pub metrics: Metrics,
    /// Interface and gateway of its first ways, 0 and None: any.
    pub ways: Vec<(u32, Option<Ipv4Addr>)>,
}

impl Match {
    /// Whether these begin with the ways of `e`, or are none (fib_nh_match).
    fn leads(&self, e: &Entry) -> bool {
        let of = match e.ways.is_empty() {
            true => e.live(0),
            false => e.ways.clone(),
        };
        let same = |((oif, gw), w): (&(u32, Option<Ipv4Addr>), &Way)| {
            (*oif == 0 || *oif == w.oif) && (gw.is_none() || *gw == w.gw)
        };
        self.ways.is_empty() || self.ways.len() >= of.len() && self.ways.iter().zip(&of).all(same)
    }
}

/// The route a packet takes.
#[derive(Clone, Copy)]
pub struct Hit {
    pub ty: u8,
    pub oif: u32,
    pub gw: Option<Ipv4Addr>,
    /// None: no interface has an address.
    pub src: Option<Ipv4Addr>,
}

impl Fib {
    /// Interface `oif` lost its last address, if only for now: all its
    /// routes go (fib_disable_ip).
    pub(super) fn lose(&mut self, oif: u32) {
        self.list.retain_mut(|e| {
            if e.ways.is_empty() {
                return e.oif != oif;
            }
            // Of several ways the others stay.
            for w in e.ways.iter_mut().filter(|w| w.oif == oif) {
                w.dead = true;
            }
            e.ways.iter().any(|w| !w.dead)
        });
        // Put in again by the next `sync_routes`.
        self.own.retain(|e| e.oif != oif);
    }

    pub fn iter(&self) -> impl Iterator<Item = &Entry> {
        self.list.iter()
    }

    /// Whether `a` is a router, or on a link by a route.
    pub(super) fn is_near(&self, a: Ipv4Addr) -> bool {
        self.list.iter().filter(|e| e.ty == UNICAST).any(|e| {
            let on = e.dst.contains_addr(&a);
            (e.live(0).iter()).any(|w| w.gateway().map_or(on, |g| g == a))
        })
    }

    pub fn has_table(&self, table: u32) -> bool {
        matches!(table, MAIN | 255)
            || self.tables.contains(&table)
            || self.list.iter().any(|e| e.table == table)
    }

    /// The lowest table there is none of; it is made (fib_empty_table).
    pub(super) fn unused(&mut self) -> Option<u32> {
        if self.tables.len() >= MAX_TABLES {
            return None;
        }
        let t = (1..DEFAULT).find(|&t| !self.has_table(t))?;
        self.tables.push(t);
        Some(t)
    }

    /// The best route in `table` to `dst` through `oif` (0: any), of a scope
    /// of at least `scope`, for packets with `tos`. None: look further.
    fn within(
        &self,
        table: u32,
        dst: Ipv4Addr,
        oif: u32,
        scope: u8,
        tos: u8,
    ) -> KResult<Option<&Entry>> {
        let mut fits: Vec<&Entry> = (self.list.iter())
            .filter(|e| e.table == table && e.dst.contains_addr(&dst))
            // IPTOS_RT_MASK
            .filter(|e| e.tos == 0 || e.tos == tos & 0x1c)
            .filter(|e| e.scope >= scope)
            .collect();
        // Stable: equal ones stay in order.
        fits.sort_by_key(|e| (Reverse((e.dst.prefix_len(), e.tos)), e.metric));
        for e in fits {
            if let Some(err) = refusal(e.ty) {
                return Err(err);
            }
            if e.ty == THROW {
                break;
            }
            if oif == 0 || e.uses(oif) {
                return Ok(Some(e));
            }
        }
        Ok(None)
    }

    /// The same by the first policy rules, but for the local table.
    fn lookup(&self, dst: Ipv4Addr, oif: u32, scope: u8, tos: u8) -> KResult<Option<&Entry>> {
        for table in [MAIN, DEFAULT] {
            if let Some(e) = self.within(table, dst, oif, scope, tos)? {
                return Ok(Some(e));
            }
        }
        Ok(None)
    }

    /// fib_table_insert, after the checks of the route itself. Gives the
    /// NLM_F_* flags to tell of it with; None: nothing changed.
    fn insert(&mut self, new: Entry, how: How) -> KResult<Option<u16>> {
        const REPLACE: u16 = 0x100;
        const EXCL: u16 = 0x200;
        const CREATE: u16 = 0x400;
        const APPEND: u16 = 0x800;
        let mut flags = CREATE | EXCL;
        let key = new.key();
        let from = self.list.partition_point(|e| e.key() < key);
        let to = self.list.partition_point(|e| e.key() <= key);
        if from < to {
            if how.excl {
                return Err(EEXIST);
            }
            let same = self.list[from..to].iter().position(|e| *e == new);
            if how.replace {
                return match same {
                    Some(0) => Ok(None),
                    Some(_) => Err(EEXIST),
                    None => {
                        if !self.room(&new, Some(&self.list[from])) {
                            return Err(ENOBUFS);
                        }
                        self.list[from] = new;
                        Ok(Some(REPLACE))
                    }
                };
            }
            if same.is_some() {
                return Err(EEXIST);
            }
            flags = CREATE | if how.append { APPEND } else { 0 };
        }
        if !how.create {
            return Err(ENOENT);
        }
        if !self.room(&new, None) {
            return Err(ENOBUFS);
        }
        self.list.insert(if how.append { to } else { from }, new);
        Ok(Some(flags))
    }

    /// Whether there is room for `new` in place of `old`.
    fn room(&self, new: &Entry, old: Option<&Entry>) -> bool {
        let hops = |e: &Entry| e.ways.len().max(1);
        let all: usize = self.list.iter().map(hops).sum();
        all + hops(new) - old.map_or(0, hops) <= MAX_ROUTES
    }

    /// fib_table_delete.
    fn remove(&mut self, m: &Match) -> KResult<Entry> {
        let i = (self.list.iter())
            .position(|e| {
                (e.table, e.dst, e.tos) == (m.table, m.dst, m.tos)
                    && (m.metric == 0 || m.metric == e.metric)
                    && (m.ty == 0 || m.ty == e.ty)
                    && m.scope.is_none_or(|s| s == e.scope)
                    && (m.proto == 0 || m.proto == e.proto)
                    && (m.gw.is_none() || m.gw == e.gw)
                    && (m.oif == 0 || m.oif == e.oif)
                    && (m.src.is_none() || m.src == e.src)
                    && m.metrics.within(&e.metrics)
                    && m.leads(e)
            })
            .ok_or(ESRCH)?;
        Ok(self.list.remove(i))
    }
}

/// The kernel's route for each address of an up interface but lo: to its
/// subnet, or its peer (fib_add_ifaddr).
pub(super) fn own_routes(links: &[Link]) -> Vec<Entry> {
    let mut v: Vec<Entry> = Vec::new();
    for l in links.iter().filter(|l| l.up && l.flags & IFF_LOOPBACK == 0) {
        for a in &l.addrs {
            let Some((ip, p)) = a.v4() else { continue };
            let none = a.given & super::addr::NOPREFIXROUTE != 0;
            if a.secondary || none || !a.spreads() || p == 32 && a.peer == ip {
                continue;
            }
            let mut e = Entry::new(Ipv4Cidr::new(a.peer, p).network());
            e.scope = SCOPE_LINK;
            e.proto = PROTO_KERNEL;
            e.oif = l.index;
            e.src = Some(ip);
            e.metric = a.metric;
            if !v.iter().any(|o| o.dst == e.dst && o.oif == e.oif) {
                v.push(e);
            }
        }
    }
    v
}

fn v4s(l: &Link) -> impl Iterator<Item = (Ipv4Addr, &Addr)> {
    l.addrs.iter().filter_map(|a| Some((a.v4()?.0, a)))
}

/// inet_select_addr: a source address on interface `oif` for `dst`, of a
/// scope up to `scope`; else another interface's.
fn select(links: &[Link], oif: u32, dst: Option<Ipv4Addr>, scope: u8) -> Option<Ipv4Addr> {
    let own = links.iter().find(|l| l.index == oif);
    let near: Vec<(Ipv4Addr, &Addr)> = (own.into_iter().flat_map(v4s))
        .filter(|(_, a)| !a.secondary && a.scope <= scope)
        .collect();
    let first = near.first().copied();
    let on = |a: &Addr| dst.is_some_and(|d| a.contains_addr(&d.into()));
    let on_subnet = near.iter().find(|(_, a)| on(a)).copied();
    let far = || {
        (links.iter().flat_map(v4s))
            .find(|(_, a)| !a.secondary && a.scope != SCOPE_LINK && a.scope <= scope)
    };
    on_subnet.or(first).or_else(far).map(|(ip, _)| ip)
}

/// What the local table says of `ip`: this host's (with the address to
/// send from), or a broadcast address; and on which interface.
pub(super) fn local(links: &[Link], ip: Ipv4Addr, oif: u32) -> Option<Hit> {
    let on = links.iter().filter(|l| oif == 0 || l.index == oif);
    let hit = |ty, l: &Link, src| Hit {
        ty,
        oif: l.index,
        gw: None,
        src: Some(src),
    };
    // An address stays this host's while its interface is down.
    for l in on.clone() {
        if let Some((_, a)) = v4s(l).find(|(a, _)| *a == ip) {
            return Some(hit(LOCAL, l, super::addr::primary(l, a).unwrap_or(ip)));
        }
    }
    for l in on {
        for (a, rec) in v4s(l) {
            if l.up && rec.broadcasts().any(|b| b == ip) {
                return Some(hit(BROADCAST, l, a));
            }
            // lo's subnets are local throughout.
            if l.flags & IFF_LOOPBACK != 0
                && rec.routed
                && rec.spreads()
                && rec.contains_addr(&ip.into())
            {
                return Some(hit(LOCAL, l, a));
            }
        }
    }
    None
}

/// The length of the local table's prefix by which `h` was found for `dst`.
fn own_len(links: &[Link], dst: Ipv4Addr, h: &Hit) -> u8 {
    if h.ty != LOCAL || links.iter().flat_map(v4s).any(|(a, _)| a == dst) {
        return 32;
    }
    let lo = links.iter().filter(|l| l.flags & IFF_LOOPBACK != 0);
    (lo.flat_map(v4s))
        .filter(|(_, a)| a.routed && a.spreads() && a.contains_addr(&dst.into()))
        .map(|(_, a)| a.prefix_len())
        .max()
        .unwrap_or(32)
}

pub(super) fn lo(links: &[Link]) -> Option<u32> {
    let lo = links.iter().find(|l| l.flags & IFF_LOOPBACK != 0)?;
    Some(lo.index)
}

/// What a lookup comes to (struct fib_result).
pub(super) enum Found {
    /// Of the local table.
    Own(Hit),
    Route(Entry),
}

/// The route of `f` by `rules`.
pub(super) fn follow(links: &[Link], rules: &Rules, fib: &Fib, f: &Flow) -> KResult<Option<Found>> {
    let dst = f.to4();
    rules.walk(links, f, |r: &Rule| {
        if r.table == 255 {
            let h = local(links, dst, f.oif).filter(|h| !r.suppresses(own_len(links, dst, h)));
            return Ok(h.map(Found::Own));
        }
        let e = fib.within(r.table, dst, f.oif, SCOPE_UNIVERSE, f.tos)?;
        let e = e.filter(|e| !r.suppresses(e.dst.prefix_len()));
        Ok(e.cloned().map(Found::Route))
    })
}

impl NetNs {
    /// Look for the route of `f` by the policy rules (fib_lookup).
    pub(super) fn find4(&self, links: &[Link], f: &Flow) -> KResult<Option<Found>> {
        let all = self.rules.lock();
        let rules = all.iter().find(|r| r.fam() == 2).unwrap();
        follow(links, rules, &self.fib.lock(), f)
    }

    /// Whether IPv4's rules were ever changed.
    pub(super) fn custom4(&self) -> bool {
        let all = self.rules.lock();
        all.iter().any(|r| r.fam() == 2 && r.custom)
    }

    /// The route `f` takes as sent from here: `route` by the policy rules.
    pub fn route_of(&self, f: &Flow) -> KResult<Hit> {
        self.route_by(f).map(|r| r.0)
    }

    /// The route to `dst` out of interface `oif` (0: any), as
    /// ip_route_output_key.
    pub fn route(&self, dst: Ipv4Addr, oif: u32) -> KResult<Hit> {
        self.route_as(dst, oif, |links| {
            if let Some(h) = local(links, dst, oif) {
                return Ok(Some(Found::Own(h)));
            }
            let fib = self.fib.lock();
            let e = fib.lookup(dst, oif, SCOPE_UNIVERSE, 0)?;
            Ok(e.cloned().map(Found::Route))
        })
        .map(|r| r.0)
    }

    /// `route` by the policy rules; also what was found.
    pub(super) fn route_by(&self, f: &Flow) -> KResult<(Hit, Option<Found>)> {
        self.route_as(f.to4(), f.oif, |links| self.find4(links, f))
    }

    /// The route to `dst` that `look` finds.
    fn route_as(
        &self,
        dst: Ipv4Addr,
        oif: u32,
        look: impl FnOnce(&[Link]) -> KResult<Option<Found>>,
    ) -> KResult<(Hit, Option<Found>)> {
        let links = self.links.lock();
        if oif != 0 && !links.iter().any(|l| l.index == oif && l.up) {
            return Err(ENETUNREACH);
        }
        let group = dst.is_multicast() || dst.is_broadcast();
        let ty = |t| match t {
            _ if dst.is_broadcast() => BROADCAST,
            _ if dst.is_multicast() => MULTICAST,
            t => t,
        };
        if group && oif != 0 {
            let src = select(&links, oif, None, SCOPE_LINK);
            let h = Hit {
                ty: ty(UNICAST),
                oif,
                gw: None,
                src,
            };
            return Ok((h, None));
        }
        let found = match look(&links) {
            // An interface was given: assumed to be on its link.
            Err(_) if oif != 0 => None,
            r => r?,
        };
        let e = match &found {
            Some(Found::Own(h)) => {
                let mut h = *h;
                if h.ty == LOCAL {
                    h.oif = lo(&links).unwrap_or(h.oif);
                }
                return Ok((h, found));
            }
            Some(Found::Route(e)) => e,
            None if oif == 0 => return Err(ENETUNREACH),
            None => {
                let h = Hit {
                    ty: UNICAST,
                    oif,
                    gw: None,
                    src: select(&links, oif, None, SCOPE_LINK),
                };
                return Ok((h, None));
            }
        };
        let way = e.way(dst, oif);
        let src = e.src.or_else(|| match e.ty {
            LOCAL => Some(dst),
            _ => select(&links, way.oif, way.gw, e.scope),
        });
        if src.is_some_and(|s| s.is_loopback()) && Some(way.oif) != lo(&links) {
            return Err(EINVAL);
        }
        let h = Hit {
            ty: ty(e.ty),
            oif: match e.ty {
                LOCAL => lo(&links).unwrap_or(way.oif),
                _ => way.oif,
            },
            gw: way.gateway().filter(|_| !group),
            src,
        };
        Ok((h, found))
    }

    /// inet_addr_type: what kind of address `ip` is.
    fn addr_type(&self, ip: Ipv4Addr) -> u8 {
        if ip.is_broadcast() {
            return BROADCAST;
        }
        if ip.is_multicast() {
            return MULTICAST;
        }
        let links = self.links.lock();
        if let Some(h) = local(&links, ip, 0) {
            return h.ty;
        }
        match self.fib.lock().lookup(ip, 0, SCOPE_UNIVERSE, 0) {
            Ok(Some(e)) => e.ty,
            _ => UNICAST,
        }
    }

    /// Whether `dst` is this host's or on a link, without a gateway: what
    /// SO_DONTROUTE allows.
    pub fn on_link(&self, dst: Ipv4Addr) -> bool {
        let links = self.links.lock();
        local(&links, dst, 0).is_some()
            || matches!(self.fib.lock().lookup(dst, 0, SCOPE_LINK, 0), Ok(Some(_)))
    }

    /// Check a way of a new route of scope `scope` (fib_check_nh).
    fn check_way(&self, links: &[Link], scope: u8, w: &mut Way) -> Result<(), Fail> {
        let link = |i: u32| links.iter().find(|l| l.index == i);
        let bad_gw = |err| says(err, "Nexthop has invalid gateway");
        let mut down = "Device for nexthop is not up";
        if let Some(gw) = w.gw {
            if w.onlink {
                if scope >= SCOPE_LINK {
                    return Err(says(EINVAL, "Nexthop has invalid scope"));
                }
                down = "Nexthop device is not up";
                let none = || says(ENODEV, "Nexthop device required for onlink");
                let up = link(w.oif).ok_or_else(none)?.up;
                let odd = gw.is_multicast() || gw.is_broadcast();
                if up && (odd || local(links, gw, 0).is_some()) {
                    return Err(bad_gw(EINVAL));
                }
            } else {
                down = "";
                let far = (scope + 1).max(SCOPE_LINK);
                let hit = match local(links, gw, w.oif) {
                    Some(h) => Some((h.ty, h.oif)),
                    None => (self.fib.lock().lookup(gw, w.oif, far, 0))
                        .map_err(bad_gw)?
                        .map(|r| (r.ty, r.oif)),
                };
                let (ty, oif) = hit.ok_or_else(|| bad_gw(ENETUNREACH))?;
                if !matches!(ty, UNICAST | LOCAL) {
                    return Err(bad_gw(EINVAL));
                }
                w.oif = oif;
                w.own_gw = ty == LOCAL;
            }
        } else if w.onlink {
            let m = "Invalid flags for nexthop - PERVASIVE and ONLINK can not be set";
            return Err(says(EINVAL, m));
        }
        if !link(w.oif).ok_or(ENODEV)?.up {
            return Err(says(ENETDOWN, down));
        }
        Ok(())
    }

    /// Check a new route and fill in its interface (fib_create_info).
    fn check_route(&self, e: &mut Entry) -> Result<(), Fail> {
        let links = self.links.lock();
        if least_scope(e.ty)? > e.scope {
            return Err(says(EINVAL, "Invalid scope"));
        }
        if matches!(e.ty, BLACKHOLE | UNREACHABLE | PROHIBIT | THROW) {
            if e.gw.is_some() || e.oif != 0 || !e.ways.is_empty() {
                let m = "Gateway, device and multipath can not be specified for this route type";
                return Err(says(EINVAL, m));
            }
        } else if matches!(e.ty, 0 | 10 | 11) {
            return Err(says(EINVAL, "Invalid route type"));
        } else if e.scope > SCOPE_HOST {
            return Err(says(EINVAL, "Invalid scope"));
        } else if e.scope == SCOPE_HOST {
            if !e.ways.is_empty() {
                let m = "Route with host scope can not have multiple nexthops";
                return Err(says(EINVAL, m));
            }
            if e.gw.is_some() {
                let m = "Route with host scope can not have a gateway";
                return Err(says(EINVAL, m));
            }
            if !links.iter().any(|l| l.index == e.oif) {
                return Err(ENODEV.into());
            }
        } else {
            let mut ways = match e.ways.is_empty() {
                true => e.live(0),
                false => e.ways.clone(),
            };
            for w in &mut ways {
                self.check_way(&links, e.scope, w)?;
            }
            (e.oif, e.gw) = (ways[0].oif, ways[0].gw);
            (e.onlink, e.own_gw) = (ways[0].onlink, ways[0].own_gw);
            if !e.ways.is_empty() {
                e.ways = ways;
            }
        }
        if let Some(src) = e.src {
            let own = e.ty == LOCAL && src == e.dst.address();
            if !own && !matches!(local(&links, src, 0), Some(h) if h.ty == LOCAL) {
                return Err(says(EINVAL, "Invalid prefsrc address"));
            }
        }
        Ok(())
    }

    pub fn add_route(&self, mut e: Entry, how: How, by: Cause) -> Result<(), Fail> {
        {
            // Its table is there from now on, but for those past so many.
            let mut fib = self.fib.lock();
            let known = matches!(e.table, MAIN | 255) || fib.tables.contains(&e.table);
            if !known && fib.tables.len() < MAX_TABLES {
                fib.tables.push(e.table);
            }
        }
        if e.dst.network() != e.dst {
            return Err(says(EINVAL, HOST_BITS));
        }
        // Checking each takes a while.
        if e.ways.len() > MAX_ROUTES {
            return Err(ENOBUFS.into());
        }
        self.check_route(&mut e)?;
        {
            let mut fib = self.fib.lock();
            let done = fib.insert(e.clone(), how)?;
            if let Some(flags) = done {
                self.note_route(true, flags, &super::netlink::fib_route(&e), by);
            }
        }
        self.push_routes();
        self.send_notes();
        Ok(())
    }

    pub fn del_route(&self, m: &Match, by: Cause) -> Result<(), Fail> {
        if m.dst.network() != m.dst {
            return Err(says(EINVAL, HOST_BITS));
        }
        {
            let mut fib = self.fib.lock();
            let e = match fib.remove(m) {
                Err(e) if !fib.has_table(m.table) => return Err(says(e, NO_TABLE)),
                r => r?,
            };
            self.note_route(false, 0, &super::netlink::fib_route(&e), by);
        }
        self.push_routes();
        self.send_notes();
        Ok(())
    }

    /// Bring the routes in line with the interfaces and their addresses:
    /// the kernel's own, and the others that lost what they need.
    pub(super) fn sync_routes(&self) {
        {
            let links = self.links.lock();
            self.sync_routes6(&links);
            let mut fib = self.fib.lock();
            let own = own_routes(&links);
            let old = core::mem::take(&mut fib.own);
            for o in old.iter().filter(|o| !own.contains(o)) {
                fib.list.retain(|e| e != o);
            }
            let has: Vec<u32> = (links.iter())
                .filter(|l| v4s(l).next().is_some())
                .map(|l| l.index)
                .collect();
            let had = core::mem::replace(&mut fib.had, has.clone());
            let bare = |i: u32| had.contains(&i) && !has.contains(&i);
            // fib_sync_down_dev (down, or its last address went),
            // fib_sync_down_addr.
            fib.list.retain_mut(|e| {
                // One of host scope stays when its interface goes down.
                let host = e.scope == SCOPE_HOST;
                let up = |i: u32| {
                    let mut dev = links.iter().filter(|l| l.index == i);
                    dev.any(|l| (l.up || host) && !bare(i))
                };
                // Several ways stay while there is one.
                for w in &mut e.ways {
                    // One without an address waits for a new one.
                    w.dead = !up(w.oif) || w.dead && !has.contains(&w.oif);
                }
                let alive = match e.ways.is_empty() {
                    true => e.oif == 0 || up(e.oif),
                    false => e.ways.iter().any(|w| !w.dead),
                };
                let src = e.src.is_none_or(|s| {
                    s.is_loopback()
                        || e.ty == LOCAL && s == e.dst.address()
                        || links.iter().any(|l| v4s(l).any(|(a, _)| a == s))
                        || local(&links, s, 0).is_some()
                });
                alive && src
            });
            for n in own.iter().filter(|n| !old.contains(n)) {
                let how = How {
                    create: true,
                    excl: false,
                    replace: false,
                    append: true,
                };
                let _ = fib.insert(n.clone(), how);
            }
            fib.own = own;
        }
        self.push_routes();
    }

    /// Give the stack the best route per prefix. What a route sends to lo or
    /// refuses is dropped there, rather than sent by a shorter prefix.
    pub(super) fn push_routes(&self) {
        let (routes, policy, made) = {
            let links = self.links.lock();
            let rules = self.rules.lock();
            let mut fib = self.fib.lock();
            fib.made += 1;
            let route = |cidr| smoltcp::iface::Route {
                cidr: IpCidr::Ipv4(cidr),
                via_router: Ipv4Addr::UNSPECIFIED.into(),
                direct: true,
                discard: true,
                weight: 1,
                source: None,
                preferred_until: None,
                expires_at: None,
            };
            // lo's subnets are in the local table, before all others.
            let los: Vec<(Ipv4Cidr, Ipv4Addr)> = (links.iter())
                .filter(|l| l.up && l.flags & IFF_LOOPBACK != 0)
                .flat_map(v4s)
                .filter_map(|(ip, a)| Some((Ipv4Cidr::new(ip, a.v4()?.1).network(), ip)))
                .collect();
            let mut out: Vec<smoltcp::iface::Route> = Vec::new();
            for (i, &(net, ip)) in los.iter().enumerate() {
                // A subnet's first address is its route's.
                if los[..i].iter().any(|o| o.0 == net) {
                    continue;
                }
                out.push(smoltcp::iface::Route {
                    source: Some(ip.into()),
                    ..route(net)
                });
            }
            // As `fib.list` is sorted, equal prefixes are neighbours.
            let order = |c: &Ipv4Cidr| (c.address().to_bits(), Reverse(c.prefix_len()));
            let mut main: Vec<Ipv4Cidr> = Vec::new();
            for table in [MAIN, DEFAULT] {
                let mut last = None;
                for e in fib.list.iter().filter(|e| e.table == table && e.tos == 0) {
                    let known = table == DEFAULT
                        && main.binary_search_by_key(&order(&e.dst), order).is_ok();
                    if last.replace(e.dst) == Some(e.dst)
                        || known
                        || los.iter().any(|(net, _)| net.contains_subnet(&e.dst))
                    {
                        continue;
                    }
                    if table == MAIN {
                        main.push(e.dst);
                    }
                    for w in e.live(0) {
                        out.push(e.for_stack(&links, &w));
                    }
                }
            }
            let fib6 = self.fib6.lock();
            out.extend(fib6.for_stack());
            let of = |fam| rules.iter().find(|r| r.fam() == fam).unwrap();
            let policy = (of(2).custom || of(10).custom).then(|| {
                alloc::sync::Arc::new(Policy {
                    links: links.clone(),
                    v4: of(2).clone(),
                    v6: of(10).clone(),
                    fib: fib.clone(),
                    fib6: fib6.clone(),
                    root: self.owner.root(),
                }) as alloc::sync::Arc<dyn smoltcp::iface::Policy>
            });
            (out, policy, fib.made)
        };
        self.with(|s| {
            // Not over a newer list.
            if made > s.routes_made {
                s.routes_made = made;
                s.iface.routes_mut().update(|r| *r = routes);
                s.iface.routes_mut().set_policy(policy);
            }
        });
    }
}

/// struct rtentry of SIOCADDRT and SIOCDELRT.
const RTENTRY: usize = 120;
const RTF_GATEWAY: u16 = 2;
const RTF_HOST: u16 = 4;
const RTF_REJECT: u16 = 0x200;

/// SIOCADDRT and SIOCDELRT (rtentry_to_fib_config).
pub fn ioctl(ns: &NetNs, add: bool, arg: u64) -> KResult<u64> {
    if !crate::task::cred::ns_capable(&ns.owner, crate::task::cred::CAP_NET_ADMIN) {
        return Err(EPERM);
    }
    let r: [u8; RTENTRY] = crate::uaccess::read(arg)?;
    let family = |o: usize| u16::from_le_bytes([r[o], r[o + 1]]);
    let ip = |o: usize| Ipv4Addr::new(r[o + 4], r[o + 5], r[o + 6], r[o + 7]);
    const INET: u16 = 2;
    const DST: usize = 8;
    const GATEWAY: usize = 24;
    const MASK: usize = 40;
    let flags = u16::from_le_bytes([r[56], r[57]]);
    if family(DST) != INET {
        return Err(EAFNOSUPPORT);
    }
    let mut plen = 32;
    if flags & RTF_HOST == 0 {
        let mask = ip(MASK).to_bits();
        if family(MASK) != INET && (mask != 0 || family(MASK) != 0) {
            return Err(EAFNOSUPPORT);
        }
        plen = mask.leading_ones() as u8;
        if super::addr::mask(plen) != mask || ip(DST).to_bits() & !mask != 0 {
            return Err(EINVAL);
        }
    }
    let mut e = Entry::new(Ipv4Cidr::new(ip(DST), plen));
    let metric = i16::from_le_bytes([r[80], r[81]]);
    e.metric = match metric {
        0 => 0,
        m => (m as i32 - 1) as u32,
    };
    let mut scope = None;
    if flags & RTF_REJECT != 0 {
        e.ty = UNREACHABLE;
        scope = Some(SCOPE_HOST);
    } else {
        let name = u64::from_le_bytes(r[88..96].try_into().unwrap());
        if name != 0 {
            let mut n = [0u8; 16];
            for (i, b) in n.iter_mut().take(15).enumerate() {
                *b = crate::uaccess::read(name + i as u64)?;
                if *b == 0 {
                    break;
                }
            }
            let end = n.iter().position(|&c| c == 0).unwrap_or(15);
            let label = core::str::from_utf8(&n[..end]).map_err(|_| ENODEV)?;
            let dev = label.split(':').next().unwrap_or("");
            let links = ns.links.lock();
            let l = links.iter().find(|l| l.name == dev).ok_or(ENODEV)?;
            e.oif = l.index;
            if label != dev {
                let i = super::addr::find(l, label).ok_or(ENODEV)?;
                e.src = l.addrs[i].v4().map(|a| a.0);
            }
        }
        if family(GATEWAY) == INET && !ip(GATEWAY).is_unspecified() {
            let gw = ip(GATEWAY);
            e.gw = Some(gw);
            // One of this host's own leaves it at link scope.
            if flags & RTF_GATEWAY != 0 && ns.addr_type(gw) == UNICAST {
                scope = Some(SCOPE_UNIVERSE);
            }
        }
    }
    if !add {
        ns.del_route(
            &Match {
                table: MAIN,
                dst: e.dst,
                tos: 0,
                metric: e.metric,
                ty: e.ty,
                scope,
                proto: 0,
                gw: e.gw,
                oif: e.oif,
                src: e.src,
                metrics: Metrics::default(),
                ways: Vec::new(),
            },
            Cause::default(),
        )?;
        return Ok(0);
    }
    if flags & RTF_GATEWAY != 0 && e.gw.is_none() && e.ty == UNICAST {
        return Err(EINVAL);
    }
    e.scope = scope.unwrap_or(SCOPE_LINK);
    let how = How {
        create: true,
        excl: false,
        replace: false,
        append: false,
    };
    ns.add_route(e, how, Cause::default())?;
    Ok(0)
}
