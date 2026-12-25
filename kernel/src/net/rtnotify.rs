//! rtnetlink's notifications: links, addresses and routes that changed, for
//! sockets in the RTNLGRP_* groups. Noted while the lists are locked, in
//! Linux's order, and sent by `NetNs::send_notes` once they are not.

use super::addr::Addr;
use super::netlink::{self, Hdr, Route};
use super::{Link, NetNs, fib};
use alloc::vec::Vec;

const RTNLGRP_LINK: u32 = 1;
const RTNLGRP_IPV4_IFADDR: u32 = 5;
const RTNLGRP_IPV4_ROUTE: u32 = 7;
const RTNLGRP_IPV6_IFADDR: u32 = 9;
const RTNLGRP_IPV6_ROUTE: u32 = 11;

const RTM_NEWLINK: u16 = 16;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;

/// NLM_F_CREATE | NLM_F_EXCL: how the kernel's own routes are told of.
const NEW: u16 = 0x600;

/// A group and a message for it.
pub struct Note(u32, Vec<u8>);

/// The netlink request that made a change; zeros: none did.
#[derive(Clone, Copy, Default)]
pub struct Cause {
    pub seq: u32,
    pub pid: u32,
}

/// The routes that come with the addresses of `l`: in the local table and,
/// for its subnets, the main one.
pub(super) fn routes_of(l: &Link) -> Vec<Route> {
    let l = core::slice::from_ref(l);
    let mut v = netlink::local_routes(l);
    v.extend(fib::own_routes(l).iter().map(netlink::fib_route));
    v.extend(netlink::v6_subnets(l));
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

impl NetNs {
    fn note(&self, group: u32, ty: u16, flags: u16, by: Cause, body: &[u8]) {
        let h = Hdr {
            ty,
            flags,
            seq: by.seq,
            pid: by.pid,
        };
        let m = netlink::msg(ty, flags, &h, body);
        self.notes.lock().push(Note(group, m));
    }

    /// Send what was noted. Not with `links` or `fib` locked. Once back, the
    /// caller's own are out, even if another thread took them.
    pub(super) fn send_notes(&self) {
        {
            let _order = self.sending.lock();
            let notes = core::mem::take(&mut *self.notes.lock());
            if notes.is_empty() {
                return;
            }
            for Note(group, m) in notes {
                netlink::publish(self.id, group, &m);
            }
        }
        super::wake();
    }

    /// Link `l` changed: `change` are the IFF_* flags that did.
    pub(super) fn note_link(&self, l: &Link, change: u32) {
        let b = netlink::link_body(self, l, change);
        self.note(RTNLGRP_LINK, RTM_NEWLINK, 0, Cause::default(), &b);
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
        let group = match r.family {
            2 => RTNLGRP_IPV4_ROUTE,
            _ => RTNLGRP_IPV6_ROUTE,
        };
        let (ty, flags) = match new {
            true => (RTM_NEWROUTE, NEW),
            false => (RTM_DELROUTE, 0),
        };
        self.note(group, ty, flags, Cause::default(), &netlink::route_body(r));
    }

    /// A route was added or removed by hand.
    pub(super) fn note_route(&self, new: bool, flags: u16, e: &fib::Entry, by: Cause) {
        let ty = if new { RTM_NEWROUTE } else { RTM_DELROUTE };
        let b = netlink::route_body(&netlink::fib_route(e));
        self.note(RTNLGRP_IPV4_ROUTE, ty, flags, by, &b);
    }

    /// Address `a` of `l` got another lifetime or the like.
    pub(super) fn note_changed(&self, l: &Link, a: &Addr, by: Cause) {
        self.note_addr(l, a, netlink::RTM_NEWADDR, by);
    }

    /// Address `a` is new on `l`, which had the routes `was`.
    pub(super) fn note_put(&self, l: &Link, a: &Addr, was: Vec<Route>, by: Cause) {
        let mut new = less(routes_of(l), &was);
        let v6 = a.v4().is_none();
        let subnet = |r: &&Route| v6 && r.ty == fib::UNICAST;
        for r in new.iter().filter(subnet) {
            self.note_auto(true, r);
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
        for r in &gone {
            self.note_auto(false, r);
        }
    }

    /// `l` came up with the addresses it has. Linux kept their local routes
    /// meanwhile, so says nothing of those.
    pub(super) fn note_up(&self, l: &Link) {
        let mut so_far = l.clone();
        so_far.addrs.clear();
        for a in &l.addrs {
            let was = routes_of(&so_far);
            so_far.addrs.push(a.clone());
            let mut new = less(routes_of(&so_far), &was);
            let named = !a.broadcast.is_unspecified();
            new.sort_by_key(|r| rank(r, named));
            for r in new.iter().filter(|r| r.ty != fib::LOCAL) {
                self.note_auto(true, r);
            }
        }
    }

    /// `l` went down, and had the routes `was`. Its IPv6 addresses go
    /// (addrconf_ifdown). Nothing is said of the IPv4 routes, as on Linux.
    pub(super) fn note_down(&self, l: &mut Link, was: Vec<Route>) {
        for r in was.iter().filter(|r| r.family == 10) {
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
