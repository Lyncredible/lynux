//! rtnetlink's notifications: links, addresses and routes that changed, for
//! sockets in the RTNLGRP_* groups. Noted while the lists are locked, in
//! Linux's order, and sent by `NetNs::send_notes` once they are not.

use super::addr::Addr;
use super::netlink::{self, Hdr, Route};
use super::{Link, NetNs, fib, fib6};
use alloc::vec::Vec;

const RTNLGRP_LINK: u32 = 1;
const RTNLGRP_NEIGH: u32 = 3;
const RTNLGRP_IPV4_IFADDR: u32 = 5;
const RTNLGRP_IPV4_ROUTE: u32 = 7;
const RTNLGRP_IPV4_RULE: u32 = 8;
const RTNLGRP_IPV6_RULE: u32 = 19;
const RTNLGRP_IPV6_IFADDR: u32 = 9;
const RTNLGRP_IPV6_ROUTE: u32 = 11;

const RTM_NEWLINK: u16 = 16;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_NEWNEIGH: u16 = 28;
const RTM_DELNEIGH: u16 = 29;
const RTM_GETNEIGH: u16 = 30;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;

/// NLM_F_CREATE | NLM_F_EXCL: how the kernel's own routes are told of.
const NEW: u16 = 0x600;

/// A group and a message for it.
pub struct Note(u32, Vec<u8>, Option<u32>);

/// The netlink request that made a change; zeros: none did.
#[derive(Clone, Copy, Default)]
pub struct Cause {
    pub seq: u32,
    pub pid: u32,
    /// It asked to be told as well (NLM_F_ECHO).
    pub echo: bool,
}

/// The routes that come with the addresses of `l`: in the local table and,
/// for its subnets, the main one.
pub(super) fn routes_of(l: &Link) -> Vec<Route> {
    let l = core::slice::from_ref(l);
    let mut v = netlink::local_routes(l);
    v.extend(fib::own_routes(l).iter().map(netlink::fib_route));
    let v6 = fib6::own_routes(l);
    v.extend(v6.iter().map(|e| e.route(Vec::new())));
    v
}

/// Where a route comes among those of its address when they are added: the
/// address itself, the subnet, broadcast (fib_add_ifaddr). `named`: the
/// address has a broadcast address set, which then goes before the subnet.
fn rank(r: &Route, named: bool) -> u8 {
    match r.ty {
        fib::BROADCAST if named => 1,
        fib::BROADCAST => 3,
        fib::LOCAL if r.dst.is_some_and(|d| d.prefix_len() == 32) => 0,
        _ => 2,
    }
}

/// The routes in `a` but not in `b`.
fn less(a: Vec<Route>, b: &[Route]) -> Vec<Route> {
    a.into_iter().filter(|r| !b.contains(r)).collect()
}

fn group(r: &Route) -> u32 {
    match r.family {
        2 => RTNLGRP_IPV4_ROUTE,
        _ => RTNLGRP_IPV6_ROUTE,
    }
}

impl NetNs {
    fn note(&self, group: u32, ty: u16, flags: u16, by: Cause, body: &[u8]) {
        let h = Hdr {
            ty,
            flags,
            seq: by.seq,
            pid: by.pid,
        };
        let m = netlink::msg(ty, flags, &h, body);
        let echo = by.echo.then_some(by.pid);
        self.notes.lock().push(Note(group, m, echo));
    }

    /// Send what was noted. Not with `links` or `fib` locked. Once back, the
    /// caller's own are out, even if another thread took them.
    pub(super) fn send_notes(&self) {
        let mut sent = false;
        {
            let _order = self.sending.lock();
            let notes = core::mem::take(&mut *self.notes.lock());
            if notes.is_empty() {
                return;
            }
            // There may be many of neighbours, in the timer interrupt.
            let neighs = notes.iter().any(|n| n.0 == RTNLGRP_NEIGH)
                && netlink::is_heard(self.id, RTNLGRP_NEIGH);
            for Note(group, m, echo) in notes {
                if group == RTNLGRP_NEIGH && !neighs {
                    continue;
                }
                netlink::publish(self.id, group, &m, echo);
                sent = true;
            }
        }
        if sent {
            super::wake();
        }
    }

    /// Link `l` changed: `change` are the IFF_* flags that did.
    pub(super) fn note_link(&self, l: &Link, change: u32) {
        let b = netlink::link_body(self, l, change);
        self.note(RTNLGRP_LINK, RTM_NEWLINK, 0, Cause::default(), &b);
    }

    /// A neighbour changed, is gone or is asked for (__neigh_notify).
    pub(super) fn note_neigh(&self, gone: bool, asks: bool, pid: u32, body: &[u8]) {
        let (ty, flags) = match (gone, asks) {
            (true, _) => (RTM_DELNEIGH, 0),
            (_, true) => (RTM_GETNEIGH, 1), // NLM_F_REQUEST
            _ => (RTM_NEWNEIGH, 0),
        };
        let by = Cause {
            pid,
            ..Cause::default()
        };
        self.note(RTNLGRP_NEIGH, ty, flags, by, body);
    }

    /// A policy rule of family `fam` came or went.
    pub(super) fn note_rule(&self, new: bool, fam: u8, by: Cause, body: &[u8]) {
        let group = match fam {
            2 | 128 => RTNLGRP_IPV4_RULE,
            _ => RTNLGRP_IPV6_RULE,
        };
        let ty = if new { RTM_NEWRULE } else { RTM_DELRULE };
        self.note(group, ty, 0, by, body);
    }

    fn note_addr(&self, l: &Link, a: &Addr, ty: u16, by: Cause) {
        // IPv6's don't say who asked (inet6_ifa_notify).
        let (group, by) = match a.v4() {
            Some(_) => (RTNLGRP_IPV4_IFADDR, by),
            None => (RTNLGRP_IPV6_IFADDR, Cause::default()),
        };
        self.note(group, ty, 0, by, &netlink::addr_body(l, a));
    }

    fn note_auto(&self, new: bool, r: &Route) {
        self.note_route(new, if new { NEW } else { 0 }, r, Cause::default());
    }

    /// A route was added or removed by hand.
    pub(super) fn note_route(&self, new: bool, flags: u16, r: &Route, by: Cause) {
        let ty = if new { RTM_NEWROUTE } else { RTM_DELROUTE };
        self.note(group(r), ty, flags, by, &netlink::route_body(r));
    }

    /// Address `a` of `l` got another lifetime or the like.
    pub(super) fn note_changed(&self, l: &Link, a: &Addr, by: Cause) {
        self.note_addr(l, a, netlink::RTM_NEWADDR, by);
    }

    /// `l`, which had the routes `was`, has others now.
    pub(super) fn note_routes(&self, l: &Link, was: Vec<Route>) {
        let now = routes_of(l);
        for r in was.iter().filter(|r| !now.contains(r)) {
            self.note_auto(false, r);
        }
        for r in &less(now, &was) {
            self.note_auto(true, r);
        }
    }

    /// Address `a` is new on `l`, which had the routes `was`.
    pub(super) fn note_put(&self, l: &Link, a: &Addr, was: Vec<Route>, by: Cause) {
        let mut new = less(routes_of(l), &was);
        let v6 = a.v4().is_none();
        let subnet = |r: &&Route| v6 && r.ty == fib::UNICAST;
        for r in new.iter().filter(subnet) {
            if !self.quiet6(l, r, true) {
                self.note_auto(true, r);
            }
        }
        self.note_addr(l, a, netlink::RTM_NEWADDR, by);
        let named = !a.broadcast.is_unspecified();
        new.sort_by_key(|r| rank(r, named));
        for r in new.iter().filter(|r| !subnet(r)) {
            self.note_auto(true, r);
        }
    }

    /// Address `a` went from `l`, which had the routes `was`.
    pub(super) fn note_take(&self, l: &Link, a: &Addr, was: Vec<Route>, by: Cause) {
        self.note_addr(l, a, netlink::RTM_DELADDR, by);
        let mut gone = less(was, &routes_of(l));
        // IPv4: the address itself last (fib_del_ifaddr).
        gone.sort_by_key(|r| match rank(r, false) {
            0 => 4,
            n => n,
        });
        if a.v4().is_none() {
            gone.sort_by_key(|r| r.ty == fib::UNICAST);
        }
        // Unless it was deleted by hand.
        let told = |r: &&Route| r.family == 2 || self.has_route6(r) && !self.quiet6(l, r, false);
        for r in gone.iter().filter(told) {
            self.note_auto(false, r);
        }
    }

    /// `l` came up with the addresses it has. Linux kept their local routes
    /// meanwhile, so says nothing of those.
    pub(super) fn note_up(&self, l: &mut Link) {
        let mut so_far = l.clone();
        so_far.addrs.clear();
        for r in &routes_of(&so_far) {
            self.note_auto(true, r);
        }
        for a in &l.addrs {
            let was = routes_of(&so_far);
            so_far.addrs.push(Addr {
                routed: true,
                ..a.clone()
            });
            let mut new = less(routes_of(&so_far), &was);
            let named = !a.broadcast.is_unspecified();
            new.sort_by_key(|r| rank(r, named));
            // lo's subnets are new if the address came while it was down.
            let subnet = |r: &Route| !a.routed && r.dst.is_some_and(|d| d.prefix_len() < 32);
            let told = |r: &&Route| r.ty != fib::LOCAL || r.family == 2 && subnet(r);
            for r in new.iter().filter(told) {
                self.note_auto(true, r);
            }
        }
        l.addrs.iter_mut().for_each(|a| a.routed = true);
    }

    /// `l` went down, or has no IPv6 any more. Its IPv6 routes and addresses go
    /// (addrconf_ifdown). Nothing is said of the IPv4 routes, as on Linux.
    pub(super) fn note_down(&self, l: &mut Link) {
        l.solicit = None;
        for r in &self.take_routes6(l.index) {
            self.note_auto(false, r);
        }
        let (v4, v6) = l.addrs.drain(..).partition(|a| a.v4().is_some());
        l.addrs = v4;
        let gone: Vec<Addr> = v6;
        for a in &gone {
            self.note_addr(l, a, netlink::RTM_DELADDR, Cause::default());
        }
    }
}
