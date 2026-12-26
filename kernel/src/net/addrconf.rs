//! IPv6 addresses an interface gives itself, and the check that no other
//! host has an address (net/ipv6/addrconf.c): link-local addresses,
//! duplicate address detection, and the conf settings for them. What routers
//! advertise is in `ra`.

use super::addr::{self, Addr, NODAD};
use super::rtnotify::{self, Cause};
use super::{IFF_LOOPBACK, IFF_NOARP, Link, NetNs};
use crate::errno::*;
use alloc::vec::Vec;
use core::net::Ipv6Addr;
use smoltcp::iface::nud;
use smoltcp::wire::{IpAddress, IpCidr};

/// How the check for duplicates of an address stands.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Dad {
    /// Not needed, or passed.
    Done,
    /// To start once the interface is up.
    Wait,
    /// Next, at `at` ms since boot: ask if `left`, else it passed.
    Ask { at: u64, left: u32, nonce: Nonce },
    /// Another host has the address.
    Failed,
}

/// What tells our own questions from others' (RFC 7527); zeros: not used.
pub type Nonce = [u8; 6];

/// Between two questions (RETRANS_TIMER).
const RETRANS_MS: u64 = 1000;
const OPT_LLADDR: u8 = 1;
const OPT_NONCE: u8 = 14;
const PROTO_KERNEL_LL: u8 = 3;

/// The solicited-node group of `ip`.
fn group_of(ip: [u8; 16]) -> [u8; 16] {
    let mut to = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 1, 0xff00, 0).octets();
    to[13..].copy_from_slice(&ip[13..]);
    to
}

/// A neighbour solicitation for `ip` from nobody (ndisc_send_ns).
fn question(mac: [u8; 6], ip: Ipv6Addr, nonce: Nonce) -> Vec<u8> {
    let ip = ip.octets();
    let to = group_of(ip);
    let mut body = alloc::vec![135u8, 0, 0, 0, 0, 0, 0, 0];
    body.extend_from_slice(&ip);
    if nonce != [0; 6] {
        body.extend_from_slice(&[OPT_NONCE, 1]);
        body.extend_from_slice(&nonce);
    }
    let len = (body.len() as u32).to_be_bytes();
    let c = super::icmp::checksum(&[&[0; 16], &to, &len, &[0, 0, 0, 58], &body]);
    body[2..4].copy_from_slice(&c.to_be_bytes());
    let mut f = alloc::vec![0x33, 0x33, to[12], to[13], to[14], to[15]];
    f.extend_from_slice(&mac);
    f.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0, 0, body.len() as u8, 58, 255]);
    f.extend_from_slice(&[0; 16]);
    f.extend_from_slice(&to);
    f.extend_from_slice(&body);
    f
}

/// The address a frame claims, and the nonce: a neighbour advertisement's
/// target, or that of a solicitation from nobody, another host's own check
/// (ndisc_recv_na, ndisc_recv_ns).
pub fn claimed(f: &[u8]) -> Option<(Ipv6Addr, Option<Nonce>)> {
    let ip = f.get(14..54)?;
    if f[12..14] != [0x86, 0xdd] || ip[6] != 58 || ip[7] != 255 {
        return None;
    }
    let len = u16::from_be_bytes([ip[4], ip[5]]) as usize;
    let body = f.get(54..54 + len).filter(|b| b.len() >= 24)?;
    let asks = body[0] == 135 && ip[8..24] == [0; 16];
    if body[1] != 0 || !(asks || body[0] == 136) {
        return None;
    }
    let n = (len as u32).to_be_bytes();
    if super::icmp::checksum(&[&ip[8..40], &n, &[0, 0, 0, 58], body]) != 0 {
        return None;
    }
    let target = <[u8; 16]>::try_from(&body[8..24]).unwrap();
    let mut nonce = None;
    for o in options(&body[24..])? {
        match o[0] {
            OPT_LLADDR if asks => return None,
            OPT_NONCE if asks && o.len() == 8 => nonce = o[2..].try_into().ok(),
            _ => {}
        }
    }
    (!asks || ip[24..40] == group_of(target)).then(|| (target.into(), nonce))
}

/// The options of a neighbour discovery message; None if they are cut short
/// (ndisc_parse_options).
pub fn options(mut b: &[u8]) -> Option<Vec<&[u8]>> {
    let mut v = Vec::new();
    while !b.is_empty() {
        let n = 8 * *b.get(1)? as usize;
        v.push(b.get(..n).filter(|o| !o.is_empty())?);
        b = &b[n..];
    }
    Some(v)
}

/// The interface identifier made from a MAC address (addrconf_ifid_eui48).
pub fn eui64(m: [u8; 6]) -> u64 {
    u64::from_be_bytes([m[0] ^ 2, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]])
}

impl NetNs {
    pub(super) fn conf6(&self, dev: &str, key: &str, def: i64) -> i64 {
        self.sysctl_ints(&alloc::format!("ipv6/conf/{dev}/{key}"), [def])[0]
    }

    /// The first step of the check for an address of `l`, which is up.
    pub(super) fn first(&self, l: &Link) -> Dad {
        let on = l.flags & IFF_NOARP == 0
            && (self.conf6("all", "accept_dad", 0) >= 1
                || self.conf6(l.name, "accept_dad", 1) >= 1);
        if !on {
            return Dad::Ask {
                at: 0,
                left: 0,
                nonce: [0; 6],
            };
        }
        let enhanced =
            self.conf6("all", "enhanced_dad", 1) != 0 || self.conf6(l.name, "enhanced_dad", 1) != 0;
        let mut nonce = [0; 6];
        while enhanced && nonce == [0; 6] {
            nonce.copy_from_slice(&crate::dev::random_u64().to_be_bytes()[..6]);
        }
        Dad::Ask {
            nonce,
            at: addr::now_ms() + crate::dev::random_u64() % 1000,
            left: self.conf6(l.name, "dad_transmits", 1).max(0) as u32,
        }
    }

    /// Add IPv6 address `a` to `l`, by hand. It can be used once it has
    /// passed the check. `sync_addrs` is to follow.
    pub(super) fn put_addr6(&self, l: &mut Link, mut a: Addr, by: Cause) -> KResult<()> {
        if !l.ipv6 {
            return Err(EACCES);
        }
        if l.flags & (IFF_LOOPBACK | IFF_NOARP) == 0 && a.given & NODAD == 0 {
            a.dad = if l.up { self.first(l) } else { Dad::Wait };
        }
        self.put_addr(l, a, by)?;
        self.step_dad(l);
        Ok(())
    }

    /// `l` came up, or its settings changed: its own addresses
    /// (addrconf_init_auto_addrs), and the checks that waited for this.
    pub(super) fn own_addrs(&self, l: &mut Link) {
        if !l.up || !l.ipv6 {
            return;
        }
        if l.flags & IFF_LOOPBACK != 0 {
            for a in super::lo_addrs() {
                if a.v4().is_none() && !l.addrs.iter().any(|o| o.cidr == a.cidr) {
                    let _ = self.put_addr(l, a, Cause::default());
                }
            }
            return;
        }
        for i in 0..l.addrs.len() {
            if l.addrs[i].dad == Dad::Wait {
                l.addrs[i].dad = self.first(l);
            }
        }
        let id = match self.conf6(l.name, "addr_gen_mode", 0) {
            0 => Some(eui64(l.mac)),
            // Mode 2 needs a stable_secret.
            3 => Some(crate::dev::random_u64()),
            _ => None,
        };
        let near = |a: &Addr| a.address().is_link_local6();
        if let Some(id) = id.filter(|_| !l.addrs.iter().any(near)) {
            let ip = Ipv6Addr::from_bits(0xfe80 << 112 | id as u128);
            let mut a = Addr::new(IpCidr::new(ip.into(), 64), l.name);
            a.proto = PROTO_KERNEL_LL;
            a.dad = self.first(l);
            // Linux tells of the address only when it can be used.
            let was = rtnotify::routes_of(l);
            addr::insert(&mut l.addrs, a).expect("IPv6 addresses always fit");
            self.note_routes(l, was);
        }
        self.step_dad(l);
    }

    /// Do what is due in the checks for `l`'s addresses. `sync_addrs` is to
    /// follow.
    pub(super) fn step_dad(&self, l: &mut Link) {
        let now = addr::now_ms();
        for i in 0..l.addrs.len() {
            let IpAddress::Ipv6(ip) = l.addrs[i].address() else {
                continue;
            };
            match l.addrs[i].dad {
                Dad::Ask { at, left: 0, .. } if at <= now => {
                    let was = rtnotify::routes_of(l);
                    l.addrs[i].dad = Dad::Done;
                    self.note_changed(l, &l.addrs[i], Cause::default());
                    self.note_routes(l, was);
                    if ip.is_unicast_link_local() {
                        self.start_solicit(l);
                    }
                }
                Dad::Ask { at, left, nonce } if at <= now => {
                    let f = question(l.mac, ip, nonce);
                    self.asks.lock().push(f);
                    l.addrs[i].dad = Dad::Ask {
                        at: now + RETRANS_MS,
                        left: left - 1,
                        nonce,
                    };
                }
                _ => {}
            }
        }
    }

    /// Other hosts have `claims`: those addresses fail the check, if they
    /// haven't passed it (addrconf_dad_failure).
    pub(super) fn fail_dad(&self, l: &mut Link, claims: &[Ipv6Addr]) {
        for ip in claims {
            let same = |a: &Addr| a.address() == IpAddress::Ipv6(*ip);
            let Some(i) = l.addrs.iter().position(same) else {
                continue;
            };
            if !matches!(l.addrs[i].dad, Dad::Ask { .. }) {
                continue;
            }
            if l.addrs[i].life.valid == addr::FOREVER && !l.addrs[i].auto {
                l.addrs[i].dad = Dad::Failed;
                self.note_changed(l, &l.addrs[i], Cause::default());
                crate::kprintln!("IPv6: {}: IPv6 duplicate address {} detected!", l.name, ip);
            } else {
                self.take_addr(l, i, Cause::default());
            }
        }
    }

    /// conf/DEV/disable_ipv6, forwarding or addr_gen_mode was written;
    /// `fresh`: the last has a new value.
    pub fn conf6_changed(&self, fresh: bool) {
        {
            let mut links = self.links.lock();
            for l in links.iter_mut() {
                let router = self.conf6(l.name, "forwarding", 0) != 0;
                if router != l.forwarding {
                    let was = rtnotify::routes_of(l);
                    l.forwarding = router;
                    self.note_routes(l, was);
                    if router && self.conf6(l.name, "accept_ra", 1) != 2 {
                        self.drop_ra_defaults(l.index);
                    }
                }
                let on = self.conf6(l.name, "disable_ipv6", 0) == 0;
                if on != l.ipv6 {
                    if l.ipv6 {
                        self.note_down(l);
                    }
                    let was = rtnotify::routes_of(l);
                    l.ipv6 = on;
                    self.note_routes(l, was);
                    self.own_addrs(l);
                } else if fresh {
                    self.own_addrs(l);
                }
            }
        }
        self.sync_addrs();
    }
}

pub trait LinkLocal {
    fn is_link_local6(&self) -> bool;
}

impl LinkLocal for IpAddress {
    fn is_link_local6(&self) -> bool {
        matches!(self, IpAddress::Ipv6(a) if a.is_unicast_link_local())
    }
}

/// In-kernel test (`test=dad`): what counts as another host's claim, and
/// that other hosts' checks for our addresses are answered.
pub fn ktest() {
    let ns = super::init_ns();
    let ours = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0x12, 0x3456);
    // The same solicited-node group, or only its last 16 bits.
    let alike = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 1, 0x12, 0x3456);
    let near = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0x34, 0x3456);
    {
        let mut links = ns.links.lock();
        let l = links.iter_mut().find(|l| l.name == "eth0").expect("eth0");
        let a = Addr::new(IpCidr::new(ours.into(), 64), "eth0");
        ns.put_addr(l, a, Cause::default()).unwrap();
        // Nothing of its own to send meanwhile.
        l.addrs.iter_mut().for_each(|a| a.dad = Dad::Done);
    }
    ns.sync_addrs();
    let peer = [0x52, 0x54, 0, 1, 2, 3];
    let theirs = [1, 2, 3, 4, 5, 6];
    let sent = || {
        let n = &ns.stats.link[1].tx_packets;
        n.load(core::sync::atomic::Ordering::Relaxed)
    };
    for (ip, answers) in [(ours, 1), (alike, 0), (near, 0)] {
        let f = question(peer, ip, theirs);
        assert_eq!(claimed(&f), Some((ip, Some(theirs))));
        let was = sent();
        ns.with(|s| s.dev.inject_ip(&f[14..]));
        ns.with(|_| {}); // poll the stack
        assert_eq!(sent() - was, answers, "answers for {ip}");
    }
    let good = question(peer, ours, [0; 6]);
    assert_eq!(claimed(&good), Some((ours, None)));
    // Truncated; then a wrong checksum, hop limit, code or type, not from
    // nobody, another group.
    assert_eq!(claimed(&good[..good.len() - 1]), None);
    let last = good[77] ^ 1;
    for (i, v) in [(77, last), (21, 254), (55, 1), (54, 128), (23, 1), (53, 0)] {
        let mut f = good.clone();
        f[i] = v;
        assert_eq!(claimed(&f), None, "byte {i}");
    }

    // A neighbour stays known, whatever others claim.
    let host = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x99);
    let advert = |ip: Ipv6Addr| {
        let mut b = alloc::vec![136u8, 0, 0, 0, 0x20, 0, 0, 0];
        b.extend_from_slice(&ip.octets());
        b.extend_from_slice(&[2, 1]);
        b.extend_from_slice(&peer);
        let (src, dst) = (host.octets(), ours.octets());
        let c = super::icmp::checksum(&[&src, &dst, &[0, 0, 0, 32, 0, 0, 0, 58], &b]);
        b[2..4].copy_from_slice(&c.to_be_bytes());
        let mut f = alloc::vec![0u8; 12];
        f.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0, 0, 32, 58, 255]);
        f.extend_from_slice(&src);
        f.extend_from_slice(&dst);
        f.extend_from_slice(&b);
        f
    };
    let knows = || ns.with(|s| s.iface.has_neighbor(host.into()));
    let tells = || {
        ns.with(|s| s.dev.inject_ip(&advert(host)[14..]));
        ns.with(|_| {});
    };
    tells();
    assert!(!knows(), "nobody asked");
    ns.with(|s| (s.iface.neighbors()).create(host.into(), 1, None, false, super::now()));
    tells();
    assert!(knows());
    // It may answer a question to it alone without its address.
    let state_of = |s: &mut super::Stack| s.iface.neighbors().get(&host.into()).unwrap().state;
    ns.with(|s| {
        let how = smoltcp::iface::Update::default();
        let t = s.iface.neighbors();
        t.update(&host.into(), None, nud::PROBE, how, super::now())
    })
    .unwrap();
    assert_eq!(ns.with(state_of), nud::PROBE);
    let mut b = alloc::vec![136u8, 0, 0, 0, 0x40, 0, 0, 0];
    b.extend_from_slice(&host.octets());
    let (src, dst) = (host.octets(), ours.octets());
    let c = super::icmp::checksum(&[&src, &dst, &[0, 0, 0, 24, 0, 0, 0, 58], &b]);
    b[2..4].copy_from_slice(&c.to_be_bytes());
    let mut f = alloc::vec![0x60, 0, 0, 0, 0, 24, 58, 255];
    f.extend_from_slice(&src);
    f.extend_from_slice(&dst);
    f.extend_from_slice(&b);
    ns.with(|s| s.dev.inject_ip(&f));
    ns.with(|_| {});
    assert_eq!(ns.with(state_of), nud::REACHABLE);
    // Not even entries that nothing drops are without end.
    let mut t = smoltcp::iface::Neighbors::new(0);
    let mut add = |i: u32| {
        let a = core::net::Ipv4Addr::from(0x0a00_0000 + i);
        t.create(a.into(), 1, None, true, super::now())
    };
    assert_eq!((0..10000).filter(|&i| add(i)).count(), 6144);
    let nonce = [6, 5, 4, 3, 2, 1];
    let ask = Dad::Ask {
        at: u64::MAX,
        left: 1,
        nonce,
    };
    let state = |new: Option<Dad>| {
        let mut links = ns.links.lock();
        let l = links.iter_mut().find(|l| l.name == "eth0").unwrap();
        let is = |a: &&mut Addr| a.address() == IpAddress::Ipv6(alike);
        let a = l.addrs.iter_mut().find(is).unwrap();
        a.dad = new.unwrap_or(a.dad);
        a.dad
    };
    {
        let mut links = ns.links.lock();
        let l = links.iter_mut().find(|l| l.name == "eth0").unwrap();
        let mut a = Addr::new(IpCidr::new(alike.into(), 64), "eth0");
        a.dad = ask;
        ns.put_addr(l, a, Cause::default()).unwrap();
    }
    // What comes from the wire, and whether it is a claim.
    for (f, fails) in [
        (advert(host), false),
        (question(peer, ours, theirs), false),
        (question(peer, alike, nonce), false),
        (question(peer, alike, theirs), true),
        (question(peer, alike, [0; 6]), true),
        (advert(alike), true),
    ] {
        state(Some(ask));
        ns.sync_addrs();
        let n = ns.with(|s| {
            s.dev.tx.note_claim(&f);
            s.dev.tx.claims.len()
        });
        assert_eq!(n, fails as usize);
        ns.expire_addrs();
        assert_eq!(state(None) == Dad::Failed, fails);
        assert!(knows(), "the neighbour cache was flushed");
    }
    super::ra::ktest(&ns);
}
