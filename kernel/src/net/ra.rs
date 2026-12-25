//! What routers advertise (net/ipv6/ndisc.c, addrconf.c): the default route,
//! prefixes with an address in each, and the solicitations that ask for it.
//! Not done: route information, RDNSS (for user space), temporary addresses.

use super::addr::{self, Addr, FOREVER, Life};
use super::addrconf::{Dad, LinkLocal, eui64, options};
use super::rtnotify::Cause;
use super::{IFF_LOOPBACK, Link, NetNs};
use alloc::string::ToString;
use alloc::vec::Vec;
use core::net::Ipv6Addr;
use smoltcp::wire::{IpAddress, IpCidr};

const PROTO_KERNEL_RA: u8 = 2;
/// IFA_F_MANAGETEMPADDR.
const MANAGETEMP: u32 = 0x100;
/// MIN_VALID_LIFETIME: an advertisement can't cut an address's life below
/// this (RFC 4862, 5.5.3), in seconds.
const MIN_VALID: u32 = 7200;
const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
/// Advertisements kept until the next tick.
pub const MAX: usize = 8;

/// The solicitations still to be sent.
#[derive(Clone)]
pub struct Solicit {
    /// The next, in ms since boot.
    pub at: u64,
    /// Until the one after it, in ms.
    wait: u64,
    /// How many more (negative: no end).
    left: i64,
}

/// A checked advertisement.
struct Advert<'a> {
    from: Ipv6Addr,
    to: Ipv6Addr,
    hop_limit: u8,
    /// RTA_PREF.
    pref: u8,
    /// Seconds.
    lifetime: u32,
    options: Vec<&'a [u8]>,
}

/// Whether frame `f` looks like a router advertisement.
pub fn is_advert(f: &[u8]) -> bool {
    f.len() >= 14 + 40 + 16 && f[12..14] == [0x86, 0xdd] && f[20] == 58 && f[54] == 134
}

/// ndisc_rcv, ndisc_router_discovery's checks.
fn parse(f: &[u8]) -> Option<Advert<'_>> {
    if !is_advert(f) {
        return None;
    }
    let ip = &f[14..54];
    let len = u16::from_be_bytes([ip[4], ip[5]]) as usize;
    let body = f.get(54..54 + len).filter(|b| b.len() >= 16)?;
    let addr = |i: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&ip[i..i + 16]).unwrap());
    let (from, to) = (addr(8), addr(24));
    let n = (len as u32).to_be_bytes();
    if ip[7] != 255
        || body[1] != 0
        || !from.is_unicast_link_local()
        || super::icmp::checksum(&[&ip[8..40], &n, &[0, 0, 0, 58], body]) != 0
    {
        return None;
    }
    Some(Advert {
        from,
        to,
        hop_limit: body[4],
        // Reserved counts as medium.
        pref: match body[5] >> 3 & 3 {
            2 => 0,
            p => p,
        },
        lifetime: u16::from_be_bytes([body[6], body[7]]) as u32,
        options: options(&body[16..])?,
    })
}

/// A router solicitation from `ip` (ndisc_send_rs).
fn solicitation(mac: [u8; 6], ip: Ipv6Addr) -> Vec<u8> {
    let to = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2).octets();
    let from = ip.octets();
    let mut body = alloc::vec![133u8, 0, 0, 0, 0, 0, 0, 0, 1, 1];
    body.extend_from_slice(&mac);
    let c = super::icmp::checksum(&[&from, &to, &[0, 0, 0, 16, 0, 0, 0, 58], &body]);
    body[2..4].copy_from_slice(&c.to_be_bytes());
    let mut f = alloc::vec![0x33, 0x33, 0, 0, 0, 2];
    f.extend_from_slice(&mac);
    f.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0, 0, 16, 58, 255]);
    f.extend_from_slice(&from);
    f.extend_from_slice(&to);
    f.extend_from_slice(&body);
    f
}

/// `ms`, give or take a tenth (rfc3315_14_1_backoff_init).
fn about(ms: u64) -> u64 {
    ms * 9 / 10 + crate::dev::random_u64() % (ms / 5 + 1)
}

impl NetNs {
    /// ipv6_accept_ra.
    fn accepts_ra(&self, l: &Link) -> bool {
        let v = self.conf6(l.name, "accept_ra", 1);
        l.flags & IFF_LOOPBACK == 0 && if l.forwarding { v == 2 } else { v != 0 }
    }

    /// The link-local address of `l` can be used: ask for routers
    /// (addrconf_dad_completed).
    pub(super) fn start_solicit(&self, l: &mut Link) {
        let left = self.conf6(l.name, "router_solicitations", -1);
        if left != 0 && self.accepts_ra(l) {
            l.solicit = Some(Solicit {
                at: 0,
                wait: 1000 * self.conf6(l.name, "router_solicitation_interval", 4).max(0) as u64,
                left,
            });
        }
    }

    /// Send the solicitation that is due (addrconf_rs_timer).
    pub(super) fn step_solicit(&self, l: &mut Link) {
        let now = addr::now_ms();
        let Some(s) = l.solicit.clone().filter(|s| s.at <= now) else {
            return;
        };
        l.solicit = None;
        let near = |a: &&Addr| a.usable() && a.address().is_link_local6();
        let from = l.addrs.iter().find(near).map(|a| a.address());
        let Some(IpAddress::Ipv6(ip)) = from.filter(|_| s.left != 0 && self.accepts_ra(l)) else {
            return;
        };
        self.asks.lock().push(solicitation(l.mac, ip));
        let most = 1000 * self.conf6(l.name, "router_solicitation_max_interval", 3600);
        let wait = about(s.wait).max(1);
        l.solicit = Some(Solicit {
            at: now + wait,
            wait: (2 * wait).min(most.max(0) as u64),
            left: if s.left < 0 { s.left } else { s.left - 1 },
        });
    }

    /// Frame `f`, a router advertisement, arrived on `l`
    /// (ndisc_router_discovery). `sync_addrs` is to follow.
    pub(super) fn take_advert(&self, l: &mut Link, f: &[u8]) {
        let Some(a) = parse(f).filter(|_| l.up && l.ipv6 && self.accepts_ra(l)) else {
            return;
        };
        let own = |ip: Ipv6Addr| l.addrs.iter().any(|o| o.address() == ip.into());
        // Not one a bridge passed on for another host.
        let mine = f[0] & 1 != 0 || f[..6] == l.mac;
        if !mine || a.to != ALL_NODES && !own(a.to) {
            return;
        }
        let conf = |key, def| self.conf6(l.name, key, def);
        if own(a.from) && conf("accept_ra_from_local", 0) == 0 {
            return;
        }
        let set = |key: &str, v: u32| {
            let key = alloc::format!("ipv6/conf/{}/{key}", l.name);
            self.sysctl.lock().insert(key, v.to_string());
        };
        let least = conf("accept_ra_min_lft", 0);
        let short = |t: u32| t != 0 && (t as i64) < least;
        if conf("accept_ra_defrtr", 1) != 0 && !short(a.lifetime) {
            let pref = match conf("accept_ra_rtr_pref", 1) {
                0 => 0,
                _ => a.pref,
            };
            let metric = conf("ra_defrtr_metric", 1024) as u32;
            self.ra_default(l.index, a.from, a.lifetime, metric, pref, a.hop_limit);
        }
        if a.hop_limit != 0 && conf("accept_ra_min_hop_limit", 1) <= a.hop_limit as i64 {
            set("hop_limit", a.hop_limit as u32);
        }
        for o in a.options.iter().filter(|o| o[0] == 5 && o.len() == 8) {
            let mtu = u32::from_be_bytes(o[4..].try_into().unwrap());
            if conf("accept_ra_mtu", 1) != 0 && (1280..=l.mtu).contains(&mtu) {
                set("mtu", mtu);
            }
        }
        let prefixes = conf("accept_ra_pinfo", 1) != 0;
        l.solicit = None;
        for o in a
            .options
            .iter()
            .filter(|o| prefixes && o[0] == 3 && o.len() == 32)
        {
            let valid = u32::from_be_bytes(o[4..8].try_into().unwrap());
            if !short(valid) {
                self.take_prefix(l, o);
            }
        }
    }

    /// Prefix information option `o` (addrconf_prefix_rcv).
    fn take_prefix(&self, l: &mut Link, o: &[u8]) {
        let int = |i: usize| u32::from_be_bytes(o[i..i + 4].try_into().unwrap());
        let (plen, on_link, auto) = (o[2], o[3] & 0x80 != 0, o[3] & 0x40 != 0);
        let (valid, preferred) = (int(4), int(8));
        let prefix = Ipv6Addr::from(<[u8; 16]>::try_from(&o[16..]).unwrap());
        if prefix.is_multicast()
            || prefix.is_unicast_link_local()
            || preferred > valid
            || plen > 128
        {
            return;
        }
        if on_link {
            self.ra_prefix(l.index, prefix, plen, valid);
        }
        if !auto || plen != 64 || self.conf6(l.name, "autoconf", 1) == 0 {
            return;
        }
        let ip = Ipv6Addr::from_bits(prefix.to_bits() >> 64 << 64 | eui64(l.mac) as u128);
        let same = |a: &Addr| a.address() == IpAddress::Ipv6(ip);
        if let Some(i) = l.addrs.iter().position(same) {
            let a = &mut l.addrs[i];
            // Not to be cut short by a forged one.
            let least = a.life.left().1.min(MIN_VALID);
            let honor = self.conf6(l.name, "ra_honor_pio_life", 0) != 0;
            let valid = if honor { valid } else { valid.max(least) };
            a.life = Life::new(valid, preferred.min(valid));
            if valid == 0 {
                self.take_addr(l, i, Cause::default());
            } else if l.addrs[i].usable() {
                self.note_changed(l, &l.addrs[i], Cause::default());
            }
            return;
        }
        let most = self.conf6(l.name, "max_addresses", 16);
        let have = l.addrs.iter().filter(|a| a.v4().is_none()).count();
        if valid == 0 || most != 0 && have as i64 >= most || l.addrs.len() >= addr::MAX_ADDRS / 2 {
            return;
        }
        let mut a = Addr::new(IpCidr::new(ip.into(), 64), l.name);
        a.proto = PROTO_KERNEL_RA;
        a.given = MANAGETEMP;
        a.auto = true;
        a.life = Life::new(valid, preferred);
        a.dad = self.first(l);
        // Told of when it can be used.
        addr::insert(&mut l.addrs, a).expect("IPv6 addresses always fit");
        self.step_dad(l);
    }
}

/// Part of the in-kernel test `dad`: advertisements a router might send, and
/// what comes of them. `l` is up, with a usable link-local address.
pub(super) fn ktest(ns: &NetNs) {
    let router = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x77);
    let prefix = Ipv6Addr::new(0x2001, 0xdb8, 5, 0, 0, 0, 0, 0);
    let advert = |life: u16, valid: u32, preferred: u32| {
        let mut b = alloc::vec![134u8, 0, 0, 0, 77, 8];
        b.extend_from_slice(&life.to_be_bytes());
        b.extend_from_slice(&[0; 8]);
        b.extend_from_slice(&[3, 4, 64, 0xc0]);
        b.extend_from_slice(&valid.to_be_bytes());
        b.extend_from_slice(&preferred.to_be_bytes());
        b.extend_from_slice(&[0; 4]);
        b.extend_from_slice(&prefix.octets());
        b.extend_from_slice(&[5, 1, 0, 0]);
        b.extend_from_slice(&1400u32.to_be_bytes());
        let to = ALL_NODES.octets();
        let n = (b.len() as u32).to_be_bytes();
        let c = super::icmp::checksum(&[&router.octets(), &to, &n, &[0, 0, 0, 58], &b]);
        b[2..4].copy_from_slice(&c.to_be_bytes());
        let mut f = alloc::vec![0x33, 0x33, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        f.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0, 0, b.len() as u8, 58, 255]);
        f.extend_from_slice(&router.octets());
        f.extend_from_slice(&to);
        f.extend_from_slice(&b);
        f
    };
    // The address's valid and preferred time, and the times of the default
    // and the prefix route, after `f`.
    let after = |f: &[u8]| {
        {
            let mut links = ns.links.lock();
            let l = links.iter_mut().find(|l| l.name == "eth0").unwrap();
            ns.take_advert(l, f);
            l.addrs.iter_mut().for_each(|a| a.dad = Dad::Done);
        }
        ns.sync_addrs();
        let links = ns.links.lock();
        let l = links.iter().find(|l| l.name == "eth0").unwrap();
        let a = l.addrs.iter().find(|a| a.auto).map(|a| a.life.left());
        (a.map(|(p, v)| (v, p)), ns.ra_lives(l.index))
    };
    let near = |a: Option<u32>, b: Option<u32>| match (a, b) {
        (Some(a), Some(b)) => a <= b && b - a <= 2,
        (a, b) => a == b,
    };
    let expect = |f: &[u8], addr: Option<(u32, u32)>, routes: (Option<u32>, Option<u32>)| {
        let (a, r) = after(f);
        let ok = near(a.map(|a| a.0), addr.map(|a| a.0))
            && near(a.map(|a| a.1), addr.map(|a| a.1))
            && near(r.0, routes.0)
            && near(r.1, routes.1);
        assert!(ok, "{a:?} {r:?}, not {addr:?} {routes:?}");
    };
    let none = (None, None);
    let good = advert(1800, 86400, 14400);
    // Another host's frame, hop limit, code, checksum, sender, a cut option, no length.
    for (i, v) in [
        (0, 0),
        (21, 254),
        (55, 1),
        (60, 1),
        (22, 0x20),
        (71, 9),
        (71, 0),
    ] {
        let mut f = good.clone();
        f[i] = v;
        expect(&f, None, none);
    }
    // Preferred longer than valid: no prefix.
    expect(&advert(1800, 100, 200), None, (Some(1800), None));
    expect(&advert(0, 100, 200), None, none);
    expect(&good, Some((86400, 14400)), (Some(1800), Some(86400)));
    expect(
        &advert(9000, 90000, 0),
        Some((90000, 0)),
        (Some(9000), Some(90000)),
    );
    // Not below two hours, but the route goes at once.
    expect(&advert(0, 10, 5), Some((7200, 5)), (None, Some(10)));
    expect(&advert(0, 0, 0), Some((7200, 0)), none);
    expect(
        &advert(0, FOREVER, FOREVER),
        Some((FOREVER, FOREVER)),
        (None, Some(FOREVER)),
    );
    let set = |k: &str| ns.sysctl_ints(&alloc::format!("ipv6/conf/eth0/{k}"), [0])[0];
    assert_eq!((set("hop_limit"), set("mtu")), (77, 1400));
    // A solicitation is well-formed.
    let s = solicitation([2; 6], router);
    let n = [0, 0, 0, 16, 0, 0, 0, 58];
    assert_eq!(super::icmp::checksum(&[&s[22..54], &n, &s[54..]]), 0);
    // A route whose time is over goes.
    expect(&advert(1, 1, 1), Some((7200, 1)), (Some(1), Some(1)));
    ns.expire_routes6(addr::now_ms() + 1500);
    assert_eq!(ns.ra_lives(2), none);

    // An address by hand in the prefix makes its route last.
    expect(&good, Some((86400, 14400)), (Some(1800), Some(86400)));
    let fixed = Ipv6Addr::from_bits(prefix.to_bits() | 5);
    {
        let mut links = ns.links.lock();
        let l = links.iter_mut().find(|l| l.name == "eth0").unwrap();
        let a = Addr::new(IpCidr::new(fixed.into(), 64), "eth0");
        ns.put_addr(l, a, Cause::default()).unwrap();
    }
    ns.sync_addrs();
    expect(&advert(0, 0, 0), Some((86400 - 79200, 0)), none);
    ns.expire_routes6(u64::MAX);
    let host = Ipv6Addr::from_bits(prefix.to_bits() | 9);
    assert!(ns.route6(host, 0).is_ok_and(|e| e.gw.is_none()));

    // Of two routers the preferred one; no more than so many routes.
    let far = Ipv6Addr::new(0x2001, 0xdb8, 6, 0, 0, 0, 0, 1);
    let gw = |n| Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, n);
    for (n, pref, best) in [(1, 3, 1), (2, 0, 2), (3, 1, 3), (4, 0, 3), (3, 3, 2)] {
        ns.ra_default(2, gw(n), 100, 1024, pref, 0);
        assert_eq!(ns.route6(far, 0).unwrap().gw, Some(gw(best)));
    }
    for n in 0..200 {
        ns.ra_prefix(2, Ipv6Addr::new(0x2001, 0xdb8, 7, n, 0, 0, 0, 0), 64, 100);
    }
    assert_eq!(
        ns.fib6
            .lock()
            .iter()
            .filter(|e| e.ra && e.gw.is_none())
            .count(),
        64
    );

    // The timer knows of a route made with an end.
    let brief = super::fib6::Entry {
        gw: Some(gw(1)),
        oif: 2,
        expires: Some(addr::now_ms()),
        ..super::fib6::Entry::new(Ipv6Addr::new(0x2001, 0xdb8, 9, 0, 0, 0, 0, 0), 48)
    };
    let how = super::fib::How {
        create: true,
        excl: true,
        replace: false,
        append: false,
    };
    (ns.addrs_end).store(u64::MAX, core::sync::atomic::Ordering::Relaxed);
    ns.add_route6(brief, how, Cause::default()).unwrap();
    let end = (ns.addrs_end).load(core::sync::atomic::Ordering::Relaxed);
    assert!(end <= addr::now_ms() + 30_000);

    // Two ways share the destinations as they weigh.
    let way = |n, weight| super::fib6::Entry {
        gw: Some(gw(n)),
        oif: 2,
        weight,
        ..super::fib6::Entry::new(Ipv6Addr::new(0x2001, 0xdb8, 8, 0, 0, 0, 0, 0), 48)
    };
    let how = super::fib::How {
        create: true,
        excl: true,
        replace: false,
        append: false,
    };
    (ns.add_ways6(alloc::vec![way(1, 0), way(2, 2)], how, Cause::default())).unwrap();
    let to = |n| Ipv6Addr::new(0x2001, 0xdb8, 8, 0, 0, 0, 1, n);
    let via = |n| ns.route6(to(n), 0).unwrap().gw;
    let first = (0..3000).filter(|&n| via(n) == Some(gw(1))).count();
    // Shares of 1 and 3.
    assert!((650..850).contains(&first), "{first} of 3000");
    assert!((0..3000).all(|n| via(n) == Some(gw(1)) || via(n) == Some(gw(2))));
}
