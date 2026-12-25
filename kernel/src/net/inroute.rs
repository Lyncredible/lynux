//! Where a packet from the wire would go: lookups with RTA_IIF
//! (ip_route_input_rcu). Lynux forwards nothing; the answers are as if it did.
use super::fib::{self, BROADCAST, LOCAL, MULTICAST, UNICAST};
use super::{Link, NetNs};
use crate::errno::*;
use core::net::Ipv4Addr;

/// RTCF_LOCAL, RTCF_BROADCAST, RTCF_MULTICAST and RTCF_DOREDIRECT.
const TO_US: u32 = 0x8000_0000;
const TO_ALL: u32 = 0x1000_0000;
const TO_GROUP: u32 = 0x2000_0000;
const REDIRECT: u32 = 0x0100_0000;

pub struct Input {
    pub ty: u8,
    pub flags: u32,
    /// Where it goes on to; None: here.
    pub on: Option<(u32, Option<Ipv4Addr>)>,
}

/// A packet that came in on `dev`.
pub struct Packet<'a> {
    pub ns: &'a NetNs,
    pub links: &'a [Link],
    pub dev: &'a Link,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub tos: u8,
}

impl Packet<'_> {
    /// conf/all/`key` and conf/DEV/`key`.
    fn conf(&self, key: &str, def: i64) -> [i64; 2] {
        ["all", self.dev.name].map(|d| {
            let path = alloc::format!("ipv4/conf/{d}/{key}");
            self.ns.sysctl_ints(&path, [def])[0]
        })
    }

    fn either(&self, key: &str, def: i64) -> bool {
        self.conf(key, def) != [0, 0]
    }

    /// Whether the source may be on `dev`; if so, whether it is on its link
    /// (fib_validate_source). `out`: where the packet goes on to, or 0.
    fn source(&self, out: u32) -> KResult<bool> {
        let [all, own] = self.conf("rp_filter", 0);
        let strict = all.max(own);
        let accept = self.either("accept_local", 0);
        let local = fib::local(self.links, self.src, 0);
        if strict == 0 && (self.dev.index != out || !self.either("send_redirects", 1)) {
            // An address of this host's, not all of lo's subnets.
            let ours = |l: &Link| l.addrs.iter().any(|a| a.address() == self.src.into());
            return match !accept && self.links.iter().any(ours) {
                true => Err(EINVAL),
                false => Ok(false),
            };
        }
        if let Some(h) = local {
            if h.ty != LOCAL || !accept {
                return Err(EINVAL);
            }
            if h.oif == self.dev.index {
                return Ok(true);
            }
        } else {
            let fib = self.ns.fib.lock();
            match fib.find(self.src, 0, self.tos) {
                Ok(Some(e)) if e.ty != UNICAST => return Err(EINVAL),
                Ok(Some(e)) if e.uses(self.dev.index) => return Ok(e.direct()),
                Ok(Some(_)) => {}
                _ if strict != 0 => return Err(EINVAL),
                _ => return Ok(false),
            }
        }
        // It is reached by another interface.
        if strict == 1 {
            return Err(EINVAL);
        }
        let fib = self.ns.fib.lock();
        let back = fib.find(self.src, self.dev.index, self.tos);
        Ok(matches!(back, Ok(Some(e)) if e.ty == UNICAST && e.direct()))
    }

    pub fn route(&self) -> KResult<Input> {
        let (src, dst) = (self.src, self.dst);
        let here = |ty, flags| {
            Ok(Input {
                ty,
                flags: TO_US | flags,
                on: None,
            })
        };
        let odd = src.is_multicast() || src.is_broadcast();
        let localnet = self.either("route_localnet", 0);
        if dst.is_multicast() {
            // ip_mc_validate_source
            let groups = super::mcast::host_groups(self.ns.id, self.dev.index, self.dev.up);
            let near = dst.octets()[..3] == [224, 0, 0];
            if !groups.iter().any(|g| g.0 == dst)
                || odd
                || src.is_loopback() && !localnet
                || src.is_unspecified() && !near
            {
                return Err(EINVAL);
            }
            if !src.is_unspecified() {
                self.source(0)?;
            }
            return here(MULTICAST, TO_GROUP);
        }
        if odd {
            return Err(EINVAL);
        }
        let nobody = src.is_unspecified() && dst.is_unspecified();
        if !dst.is_broadcast() && !nobody {
            if src.is_unspecified()
                || dst.is_unspecified()
                || (src.is_loopback() || dst.is_loopback()) && !localnet
            {
                return Err(EINVAL);
            }
            let forward = self.conf("forwarding", 0)[1] != 0;
            let h = match self.ns.route_tos(dst, 0, self.tos) {
                Err(_) if !forward => return Err(EHOSTUNREACH),
                r => r?,
            };
            match h.ty {
                BROADCAST => {}
                LOCAL => {
                    self.source(0)?;
                    return here(LOCAL, 0);
                }
                _ if !forward => return Err(EHOSTUNREACH),
                _ => {
                    let near = self.source(h.oif)?;
                    // Its sender could have sent it there itself.
                    let tell = near
                        && h.oif == self.dev.index
                        && self.either("send_redirects", 1)
                        && (self.either("shared_media", 1) || self.onlink(h.gw));
                    return Ok(Input {
                        ty: UNICAST,
                        flags: if tell { REDIRECT } else { 0 },
                        on: Some((h.oif, h.gw)),
                    });
                }
            }
        }
        if !src.is_unspecified() {
            self.source(0)?;
        }
        here(BROADCAST, TO_ALL)
    }

    /// Whether the source and `gw` are on one subnet of `dev`
    /// (inet_addr_onlink).
    fn onlink(&self, gw: Option<Ipv4Addr>) -> bool {
        self.dev.addrs.iter().any(|a| {
            a.contains_addr(&self.src.into()) && gw.is_none_or(|g| a.contains_addr(&g.into()))
        })
    }
}
