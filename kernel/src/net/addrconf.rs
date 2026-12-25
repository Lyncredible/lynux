//! IPv6 addresses an interface gives itself, and the check that no other
//! host has an address (net/ipv6/addrconf.c): link-local addresses,
//! duplicate address detection, and the conf settings for them. Not done:
//! router solicitations and what routers advertise.

use super::addr::{self, Addr, NODAD};
use super::rtnotify::{self, Cause};
use super::{IFF_LOOPBACK, Link, NetNs};
use crate::errno::*;
use alloc::vec::Vec;
use core::net::Ipv6Addr;
use smoltcp::wire::{IpAddress, IpCidr};

/// How the check for duplicates of an address stands.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Dad {
    /// Not needed, or passed.
    Done,
    /// To start once the interface is up.
    Wait,
    /// Next, at `at` ms since boot: ask if `left`, else it passed.
    Ask { at: u64, left: u32 },
    /// Another host has the address.
    Failed,
}

/// Between two questions (RETRANS_TIMER).
const RETRANS_MS: u64 = 1000;
const PROTO_KERNEL_LL: u8 = 3;

/// A neighbour solicitation for `ip` from nobody (ndisc_send_ns), with a
/// nonce (RFC 7527).
fn question(mac: [u8; 6], ip: Ipv6Addr) -> Vec<u8> {
    let ip = ip.octets();
    let mut to = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 1, 0xff00, 0).octets();
    to[13..].copy_from_slice(&ip[13..]);
    let mut body = alloc::vec![135u8, 0, 0, 0, 0, 0, 0, 0];
    body.extend_from_slice(&ip);
    body.extend_from_slice(&[14, 1]);
    body.extend_from_slice(&crate::dev::random_u64().to_be_bytes()[..6]);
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

/// The address a frame claims: a neighbour advertisement's target, or that
/// of a solicitation from nobody, another host's own check.
pub fn claimed(f: &[u8]) -> Option<Ipv6Addr> {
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
    Some(<[u8; 16]>::try_from(&body[8..24]).unwrap().into())
}

/// The interface identifier made from a MAC address (addrconf_ifid_eui48).
fn eui64(m: [u8; 6]) -> u64 {
    u64::from_be_bytes([m[0] ^ 2, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]])
}

impl NetNs {
    fn conf6(&self, dev: &str, key: &str, def: i64) -> i64 {
        self.sysctl_ints(&alloc::format!("ipv6/conf/{dev}/{key}"), [def])[0]
    }

    /// The first step of the check for an address of `l`, which is up.
    fn first(&self, l: &Link) -> Dad {
        let on =
            self.conf6("all", "accept_dad", 0) >= 1 || self.conf6(l.name, "accept_dad", 1) >= 1;
        if !on {
            return Dad::Ask { at: 0, left: 0 };
        }
        Dad::Ask {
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
        if l.flags & IFF_LOOPBACK == 0 && a.given & NODAD == 0 {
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
                Dad::Ask { at, left: 0 } if at <= now => {
                    let was = rtnotify::routes_of(l);
                    l.addrs[i].dad = Dad::Done;
                    self.note_changed(l, &l.addrs[i], Cause::default());
                    self.note_routes(l, was);
                }
                Dad::Ask { at, left } if at <= now => {
                    let f = question(l.mac, ip);
                    self.asks.lock().push(f);
                    l.addrs[i].dad = Dad::Ask {
                        at: now + RETRANS_MS,
                        left: left - 1,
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
            if l.addrs[i].life.valid == addr::FOREVER {
                l.addrs[i].dad = Dad::Failed;
                self.note_changed(l, &l.addrs[i], Cause::default());
                crate::kprintln!("IPv6: {}: IPv6 duplicate address {} detected!", l.name, ip);
            } else {
                self.take_addr(l, i, Cause::default());
            }
        }
    }

    /// conf/DEV/disable_ipv6 or addr_gen_mode was written; `fresh`: the
    /// latter has a new value.
    pub fn conf6_changed(&self, fresh: bool) {
        {
            let mut links = self.links.lock();
            for l in links.iter_mut() {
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

trait LinkLocal {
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
    let sent = || {
        let n = &ns.stats.link[1].tx_packets;
        n.load(core::sync::atomic::Ordering::Relaxed)
    };
    for (ip, answers) in [(ours, 1), (alike, 0), (near, 0)] {
        let f = question(peer, ip);
        assert_eq!(claimed(&f), Some(ip));
        let was = sent();
        ns.with(|s| s.dev.inject_ip(&f[14..]));
        ns.with(|_| {}); // poll the stack
        assert_eq!(sent() - was, answers, "answers for {ip}");
    }
    let good = question(peer, ours);
    // Truncated, a wrong checksum, hop limit, code, or type; not from nobody.
    assert_eq!(claimed(&good[..good.len() - 1]), None);
    for (i, v) in [(85, good[85] ^ 1), (21, 254), (55, 1), (54, 128), (23, 1)] {
        let mut f = good.clone();
        f[i] = v;
        assert_eq!(claimed(&f), None, "byte {i}");
    }
}
