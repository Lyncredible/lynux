//! Where a packet from the wire would go: lookups with RTA_IIF
//! (ip_route_input_rcu). Lynux forwards nothing; the answers are as if it did.
use super::fib::{self, BROADCAST, Found, LOCAL, MULTICAST, UNICAST};
use super::rules::Flow;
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
    /// The route by which it goes on.
    pub found: Option<Found>,
}

/// A packet that came in on `dev`.
pub struct Packet<'a> {
    pub ns: &'a NetNs,
    pub links: &'a [Link],
    pub dev: &'a Link,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    /// What else is known of it.
    pub flow: Flow,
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
        let near = self.dev.index == out && self.either("send_redirects", 1);
        // Policy rules may know better than the addresses.
        if strict == 0 && !near && (accept || !self.ns.custom4()) {
            // An address of this host's, not all of lo's subnets.
            let ours = |l: &Link| l.addrs.iter().any(|a| a.address() == self.src.into());
            return match !accept && self.links.iter().any(ours) {
                true => Err(EINVAL),
                false => Ok(false),
            };
        }
        // One to its source, as if from here.
        let lo = fib::lo(self.links).unwrap_or(0);
        let valid = self.either("src_valid_mark", 0);
        let mut back = Flow {
            src: self.dst.to_bits().into(),
            dst: self.src.to_bits().into(),
            iif: if out != 0 { out } else { lo },
            mark: if valid { self.flow.mark } else { 0 },
            uid: self.ns.owner.root(),
            // As the answer would have them.
            sport: self.flow.dport,
            dport: self.flow.sport,
            ..self.flow
        };
        let found = self.ns.find4(self.links, &back);
        if let Ok(Some(Found::Own(h))) = found {
            if h.ty != LOCAL || !accept {
                return Err(EINVAL);
            }
            // On lo, whichever interface has it.
            if h.oif == self.dev.index || self.dev.flags & super::IFF_LOOPBACK != 0 {
                return Ok(true);
            }
        } else {
            match found {
                Ok(Some(Found::Route(e))) => {
                    if e.ty != UNICAST && (e.ty != LOCAL || !accept) {
                        return Err(EINVAL);
                    }
                    if e.uses(self.dev.index) {
                        return Ok(e.direct());
                    }
                }
                _ if strict != 0 => return Err(EINVAL),
                _ => return Ok(false),
            }
        }
        // It is reached by another interface.
        let bare = !self.dev.addrs.iter().any(|a| a.v4().is_some());
        if strict == 1 || bare && strict != 0 {
            return Err(EINVAL);
        }
        if bare {
            return Ok(false);
        }
        back.oif = self.dev.index;
        let back = self.ns.find4(self.links, &back);
        Ok(matches!(back, Ok(Some(Found::Route(e))) if e.ty == UNICAST && e.direct()))
    }

    pub fn route(&self) -> KResult<Input> {
        let (src, dst) = (self.src, self.dst);
        let here = |ty, flags, found| {
            Ok(Input {
                ty,
                flags: TO_US | flags,
                on: None,
                found,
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
            return here(MULTICAST, TO_GROUP, None);
        }
        if odd {
            return Err(EINVAL);
        }
        let mut all = None;
        let nobody = src.is_unspecified() && dst.is_unspecified();
        if !dst.is_broadcast() && !nobody {
            if src.is_unspecified()
                || dst.is_unspecified()
                || (src.is_loopback() || dst.is_loopback()) && !localnet
            {
                return Err(EINVAL);
            }
            let forward = self.conf("forwarding", 0)[1] != 0;
            let to = Flow {
                src: src.to_bits().into(),
                dst: dst.to_bits().into(),
                iif: self.dev.index,
                oif: 0,
                uid: self.ns.owner.root(),
                ..self.flow
            };
            let (h, found) = match self.ns.route_by(&to) {
                Err(_) if !forward => return Err(EHOSTUNREACH),
                r => r?,
            };
            match h.ty {
                BROADCAST => all = found,
                LOCAL => {
                    self.source(0)?;
                    return here(LOCAL, 0, found);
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
                        found,
                    });
                }
            }
        }
        if !src.is_unspecified() {
            self.source(0)?;
        }
        here(BROADCAST, TO_ALL, all)
    }

    /// Whether the source and `gw` are on one subnet of `dev`
    /// (inet_addr_onlink).
    fn onlink(&self, gw: Option<Ipv4Addr>) -> bool {
        self.dev.addrs.iter().any(|a| {
            a.contains_addr(&self.src.into()) && gw.is_none_or(|g| a.contains_addr(&g.into()))
        })
    }
}
