//! What rtnetlink checks a request for, and how it says what is wrong
//! (netlink_ext_ack): attributes against their policies, and with
//! NETLINK_GET_STRICT_CHK the headers of dumps and lookups.
use super::{Link, fib, netlink::attr};
use crate::errno::*;
use alloc::vec::Vec;

/// Why a request failed: the error and, for NETLINK_EXT_ACK, what of it.
#[derive(Debug)]
pub struct Fail {
    pub err: Errno,
    msg: &'static str,
    /// Where in the message the attribute at fault is.
    at: Option<u32>,
    /// What was asked of it (NLMSGERR_ATTR_POLICY's attributes).
    policy: Vec<u8>,
    /// The attribute that isn't there.
    missing: Option<u32>,
}

impl From<Errno> for Fail {
    fn from(err: Errno) -> Fail {
        says(err, "")
    }
}

impl From<Fail> for Errno {
    fn from(f: Fail) -> Errno {
        f.err
    }
}

pub fn says(err: Errno, msg: &'static str) -> Fail {
    Fail {
        err,
        msg,
        at: None,
        policy: Vec::new(),
        missing: None,
    }
}

/// Attribute `ty` is missing (NL_REQ_ATTR_CHECK).
pub(super) fn missing(ty: u16) -> Fail {
    Fail {
        missing: Some(ty as u32),
        ..EINVAL.into()
    }
}

impl Fail {
    /// The same about the attribute at `at` in the message.
    pub(super) fn at(self, at: u32) -> Fail {
        Fail {
            at: Some(at),
            ..self
        }
    }

    pub(super) fn reword(self, msg: &'static str) -> Fail {
        Fail { msg, ..self }
    }

    /// The attributes that tell of it (netlink_ack_tlv_fill).
    pub(super) fn attrs(&self) -> Vec<u8> {
        let mut v = Vec::new();
        if !self.msg.is_empty() {
            let mut m = self.msg.as_bytes().to_vec();
            m.push(0);
            attr(&mut v, 1, &m); // NLMSGERR_ATTR_MSG
        }
        if let Some(at) = self.at {
            attr(&mut v, 2, &at.to_le_bytes()); // NLMSGERR_ATTR_OFFS
        }
        if !self.policy.is_empty() {
            attr(&mut v, 4 | 0x8000, &self.policy); // NLMSGERR_ATTR_POLICY
        }
        if let Some(ty) = self.missing {
            attr(&mut v, 5, &ty.to_le_bytes()); // NLMSGERR_ATTR_MISS_TYPE
        }
        v
    }
}

/// What an attribute must be.
#[derive(Clone, Copy)]
enum Kind {
    /// A number of so many bytes.
    Uint(usize),
    /// At least so many bytes.
    Bytes(usize),
    /// A string of at most so many.
    Text(usize),
    /// Attributes, or nothing.
    Nest,
    /// As Uint, but no longer either: those of late.
    Exact(usize),
    /// The same without saying so.
    Plain(usize),
    /// A byte up to this.
    Upto(u8),
    /// A byte of these bits.
    Bits(u8),
    Never,
    Any,
}
use Kind::*;

impl Kind {
    fn takes(self, v: &[u8]) -> bool {
        match self {
            Uint(n) | Bytes(n) => v.len() >= n,
            Text(n) => !v.is_empty() && v.len() - usize::from(v.ends_with(&[0])) <= n,
            Nest => v.is_empty() || v.len() >= 4,
            Exact(n) | Plain(n) => v.len() == n,
            Upto(n) => v.len() == 1 && v[0] <= n,
            Bits(n) => v.len() == 1 && v[0] & !n == 0,
            Never => false,
            Any => true,
        }
    }

    /// __netlink_policy_dump_write_attr
    fn tell(self) -> Vec<u8> {
        let mut v = Vec::new();
        let ty = match self {
            Uint(n) | Exact(n) => {
                attr(&mut v, 4, &0u64.to_le_bytes()); // MIN_VALUE_U
                attr(&mut v, 5, &(u64::MAX >> (64 - 8 * n)).to_le_bytes()); // MAX_VALUE_U
                n.ilog2() + 2 // NL_ATTR_TYPE_U8 and on
            }
            Text(n) => {
                attr(&mut v, 7, &(n as u32).to_le_bytes()); // MAX_LENGTH
                11 // NL_ATTR_TYPE_STRING
            }
            Nest => 13,
            Upto(n) => {
                attr(&mut v, 4, &0u64.to_le_bytes());
                attr(&mut v, 5, &(n as u64).to_le_bytes());
                2
            }
            Bits(n) => {
                attr(&mut v, 12, &(n as u64).to_le_bytes()); // MASK
                2
            }
            _ => return v,
        };
        attr(&mut v, 1, &ty.to_le_bytes());
        v
    }
}

/// ifla_policy, ifa_ipv4_policy, ifa_ipv6_policy, rtm_ipv4_policy and
/// rtm_ipv6_policy, as far as they matter here.
fn policy(ty: u16, v6: bool, a: u16) -> Kind {
    match (ty & !3, v6, a) {
        (16, _, 3) => Text(15),                    // IFLA_IFNAME
        (16, _, 4) => Uint(4),                     // IFLA_MTU
        (20, true, 1 | 2) => Bytes(16),            // IFA_ADDRESS, LOCAL
        (20, true, 8 | 9) => Bytes(4),             // IFA_FLAGS, RT_PRIORITY
        (20, false, 3) => Text(15),                // IFA_LABEL
        (20, false, 1 | 2 | 4 | 8 | 9) => Uint(4), // and IFA_BROADCAST
        (20, _, 6) => Bytes(16),                   // IFA_CACHEINFO
        (20, _, 11) => Uint(1),                    // IFA_PROTO
        (24, false, 1 | 2 | 5 | 7) => Uint(4),     // RTA_DST, SRC, GATEWAY, PREFSRC
        (24, true, 5 | 7) => Bytes(16),
        (24, true, 20) => Uint(1), // RTA_PREF
        (24, true, 23) => Uint(4), // RTA_EXPIRES
        // RTA_IIF, OIF, PRIORITY, TABLE, MARK and UID
        (24, _, 3 | 4 | 6 | 15 | 16 | 25) => Uint(4),
        (24, _, 21 | 28 | 29) => Uint(2), // RTA_ENCAP_TYPE, SPORT, DPORT
        (24, _, 27) => Uint(1),           // RTA_IP_PROTO
        (24, _, 9) => Bytes(8),           // RTA_MULTIPATH
        (24, _, 8 | 22) => Nest,          // RTA_METRICS, ENCAP
        (24, false, 11) => Uint(4),       // RTA_FLOW
        (24, _, 30) => Exact(4),          // RTA_NH_ID
        (24, true, 31) => Plain(4),       // RTA_FLOWLABEL
        (24, false, 31) => Never,
        // NDA_PROBES, IFINDEX, MASTER and FLAGS_EXT
        (28, _, 4 | 8 | 9 | 15) => Uint(4),
        (28, _, 12) => Uint(1),      // NDA_PROTOCOL
        (32, _, 3 | 17) => Text(15), // FRA_IIFNAME, OIFNAME
        // FRA_GOTO, PRIORITY, FWMARK, FLOW, SUPPRESS_*, TABLE and FWMASK
        (32, _, 4 | 6 | 10 | 11 | 13..=16) => Uint(4),
        (32, _, 12) => Uint(8),           // FRA_TUN_ID
        (32, _, 19 | 21 | 22) => Uint(1), // FRA_L3MDEV, PROTOCOL, IP_PROTO
        (32, _, 20) => Bytes(8),          // FRA_UID_RANGE
        (32, _, 23 | 24) => Bytes(4),     // FRA_SPORT_RANGE, DPORT_RANGE
        (32, _, 25) => Upto(63),          // FRA_DSCP
        (32, _, 26 | 27) => Exact(4),     // FRA_FLOWLABEL, its mask
        (32, _, 28 | 29) => Exact(2),     // FRA_SPORT_MASK, DPORT_MASK
        (32, _, 30) => Bits(63),          // FRA_DSCP_MASK
        _ => Any,
    }
}

/// Check the attributes after a header of `hdr` bytes in `b`, the body of a
/// request of type `ty`.
pub(super) fn attributes(ty: u16, v6: bool, b: &[u8], hdr: usize) -> Result<(), Fail> {
    let mut off = hdr;
    while let Some(h) = b.get(off..off + 4) {
        let len = u16::from_le_bytes([h[0], h[1]]) as usize;
        if len < 4 || off + len > b.len() {
            break;
        }
        let kind = policy(ty, v6, u16::from_le_bytes([h[2], h[3]]) & 0x3fff);
        if !kind.takes(&b[off + 4..off + len]) {
            let what = match kind {
                Exact(_) | Plain(_) => says(EINVAL, "invalid attribute length"),
                Never => says(EINVAL, "Unsupported attribute"),
                Bits(_) => says(EINVAL, "reserved bit set"),
                _ => says(ERANGE, "Attribute failed policy validation"),
            };
            return Err(Fail {
                at: Some(16 + off as u32),
                policy: kind.tell(),
                ..what
            });
        }
        off += len.next_multiple_of(4);
    }
    Ok(())
}

/// The types of the attributes after a header of `hdr` bytes, checked.
fn types(ty: u16, v6: bool, b: &[u8], hdr: usize) -> Result<Vec<u16>, Fail> {
    attributes(ty, v6, b, hdr)?;
    Ok((super::netlink::attrs(b, hdr).iter().map(|a| a.0)).collect())
}

fn any(b: &[u8]) -> bool {
    b.iter().any(|&x| x != 0)
}

/// valid_link_dump (rtnl_valid_dump_ifinfo_req)
pub(super) fn link_dump(b: &[u8]) -> Result<(), Fail> {
    if b.len() < 16 {
        return Err(says(EINVAL, "Invalid header for link dump"));
    }
    if any(&b[1..4]) || any(&b[8..16]) {
        let m = "Invalid values in header for link dump request";
        return Err(says(EINVAL, m));
    }
    if any(&b[4..8]) {
        let m = "Filter by device index not supported for link dumps";
        return Err(says(EINVAL, m));
    }
    // IFLA_MASTER, LINKINFO, EXT_MASK and TARGET_NETNSID
    let ok = |t: &u16| matches!(t, 10 | 18 | 29 | 46);
    if !types(16, false, b, 16)?.iter().all(ok) {
        return Err(says(EINVAL, "Unsupported attribute in link dump request"));
    }
    Ok(())
}

/// rtnl_valid_getlink_req
pub(super) fn link_get(b: &[u8]) -> Result<(), Fail> {
    if any(&b[1..4]) || any(&b[8..16]) {
        let m = "Invalid values in header for get link request";
        return Err(says(EINVAL, m));
    }
    // IFLA_IFNAME, EXT_MASK, TARGET_NETNSID and ALT_IFNAME
    let ok = |t: &u16| matches!(t, 3 | 29 | 46 | 53);
    if !types(16, false, b, 16)?.iter().all(ok) {
        return Err(says(EINVAL, "Unsupported attribute in get link request"));
    }
    Ok(())
}

/// `v6`'s text of the two.
fn text(v6: bool, four: &'static str, six: &'static str) -> &'static str {
    if v6 { six } else { four }
}

/// inet_valid_dump_ifaddr_req and inet6_valid_dump_ifaddr_req. Gives the
/// interface to tell of (0: any).
pub(super) fn addr_dump(v6: bool, b: &[u8]) -> Result<u32, Fail> {
    let fail = |four, six| Err(says(EINVAL, text(v6, four, six)));
    if b.len() < 8 {
        return fail(
            "ipv4: Invalid header for address dump request",
            "ipv6: Invalid header for address dump request",
        );
    }
    if any(&b[1..4]) {
        return fail(
            "ipv4: Invalid values in header for address dump request",
            "ipv6: Invalid values in header for address dump request",
        );
    }
    // IFA_TARGET_NETNSID
    if !types(20, v6, b, 8)?.iter().all(|&t| t == 10) {
        return fail(
            "ipv4: Unsupported attribute in dump request",
            "ipv6: Unsupported attribute in dump request",
        );
    }
    Ok(super::netlink::u32_at(b, 4))
}

/// Which routes a dump is of (fib_dump_filter); zeros: any.
#[derive(Default)]
pub(super) struct Filter {
    pub(super) table: u32,
    proto: u8,
    ty: u8,
    oif: u32,
    /// Only cached ones, of which there are none.
    cached: bool,
    /// Only those of advertised prefixes.
    pub(super) prefix: bool,
}

const RTM_F_PREFIX: u32 = 0x800;

impl Filter {
    /// Without strict checking only this counts.
    pub(super) fn loose(b: &[u8]) -> Filter {
        Filter {
            prefix: b.len() >= 12 && super::netlink::u32_at(b, 8) & RTM_F_PREFIX != 0,
            ..Default::default()
        }
    }

    /// ip_valid_fib_dump_req
    pub(super) fn strict(b: &[u8], links: &[Link]) -> Result<Filter, Fail> {
        if b.len() < 12 {
            return Err(says(EINVAL, "Invalid header for FIB dump request"));
        }
        // The lengths, the TOS and the scope.
        if any(&b[1..4]) || b[6] != 0 {
            let m = "Invalid values in header for FIB dump request";
            return Err(says(EINVAL, m));
        }
        let int = super::netlink::u32_at;
        let flags = int(b, 8);
        if flags & !(super::netlink::RTM_F_CLONED | RTM_F_PREFIX) != 0 {
            return Err(says(EINVAL, "Invalid flags for FIB dump request"));
        }
        let mut f = Filter {
            table: b[4] as u32,
            proto: b[5],
            ty: b[7],
            oif: 0,
            cached: flags & super::netlink::RTM_F_CLONED != 0,
            prefix: flags & RTM_F_PREFIX != 0,
        };
        attributes(24, false, b, 12)?;
        for (t, v) in super::netlink::attrs(b, 12) {
            match t {
                super::netlink::RTA_TABLE => f.table = int(v, 0),
                super::netlink::RTA_OIF => {
                    f.oif = int(v, 0);
                    if !links.iter().any(|l| l.index == f.oif) {
                        return Err(ENODEV.into());
                    }
                }
                _ => return Err(says(EINVAL, "Unsupported attribute in dump request")),
            }
        }
        Ok(f)
    }

    pub(super) fn is_set(&self) -> bool {
        self.cached || self.prefix || self.table | self.oif != 0 || self.proto | self.ty != 0
    }

    pub(super) fn takes(&self, r: &super::netlink::Route) -> bool {
        !self.cached
            && !(self.prefix && r.family == 2)
            && (self.table == 0 || self.table == r.table)
            && (self.proto == 0 || self.proto == r.proto)
            && (self.ty == 0 || self.ty == r.ty)
            && (self.oif == 0
                || self.oif == r.oif && r.hops.is_empty()
                || r.hops.iter().any(|h| h.oif == self.oif))
    }
}

/// inet_rtm_valid_getroute_req and inet6_rtm_valid_getroute_req
pub(super) fn route_get(v6: bool, b: &[u8]) -> Result<(), Fail> {
    let fail = |four, six| Err(says(EINVAL, text(v6, four, six)));
    let whole = if v6 { 128 } else { 32 };
    let bad = |n: u8| n != 0 && n != whole;
    if bad(b[1]) || bad(b[2]) || any(&b[4..8]) {
        return fail(
            "ipv4: Invalid values in header for route get request",
            "ipv6: Invalid values in header for get route request",
        );
    }
    // RTM_F_NOTIFY, LOOKUP_TABLE and FIB_MATCH; IPv6: only the last.
    let known = if v6 { 0x2000 } else { 0x3100 };
    if super::netlink::u32_at(b, 8) & !known != 0 {
        return fail(
            "ipv4: Unsupported rtm_flags for route get request",
            "ipv6: Invalid flags for get route request",
        );
    }
    let t = types(24, v6, b, 12)?;
    if t.contains(&2) && b[2] == 0 || t.contains(&1) && b[1] == 0 {
        return fail(
            "ipv4: rtm_src_len and rtm_dst_len must be 32 for IPv4",
            "ipv6: rtm_src_len and rtm_dst_len must be 128 for IPv6",
        );
    }
    // RTA_DST, SRC, IIF, OIF, MARK, UID, IP_PROTO, SPORT and DPORT
    if !t.iter().all(|t| matches!(t, 1..=4 | 16 | 25 | 27..=29)) {
        return fail(
            "ipv4: Unsupported attribute in route get request",
            "ipv6: Unsupported attribute in get route request",
        );
    }
    Ok(())
}

/// A route's metrics (RTAX_*), by type; Linux's TCP and path MTU would take
/// them from there.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Metrics {
    list: Vec<(u16, u32)>,
    /// RTAX_CC_ALGO
    cc: Option<&'static str>,
}

const RTAX_MTU: u16 = 2;
const RTAX_ADVMSS: u16 = 8;
const RTAX_HOPLIMIT: u16 = 10;
const RTAX_FEATURES: u16 = 12;
const RTAX_CC_ALGO: u16 = 16;
const RTAX_MAX: u16 = 17;

impl Metrics {
    pub fn hop_limit(n: u8) -> Metrics {
        let mut m = Metrics::default();
        m.set(RTAX_HOPLIMIT, n as u32);
        m
    }

    fn set(&mut self, ty: u16, v: u32) {
        self.list.retain(|x| x.0 != ty);
        if v != 0 {
            let i = self.list.partition_point(|x| x.0 < ty);
            self.list.insert(i, (ty, v));
        }
    }

    /// Those of RTA_METRICS `v`, which is `at` bytes into the message
    /// (ip_metrics_convert).
    pub(super) fn parse(v: &[u8], at: usize) -> Result<Metrics, Fail> {
        let mut m = Metrics::default();
        let mut off = 0;
        while let Some(h) = v.get(off..off + 4) {
            let len = u16::from_le_bytes([h[0], h[1]]) as usize;
            let Some(d) = v.get(off + 4..off + len) else {
                break;
            };
            let ty = u16::from_le_bytes([h[2], h[3]]) & 0x3fff;
            match ty {
                0 => {}
                RTAX_CC_ALGO => {
                    let d = d.split(|&c| c == 0).next().unwrap_or(d);
                    let known = ["reno", "cubic"].into_iter().find(|c| c.as_bytes() == d);
                    let none = || says(EINVAL, "Unknown tcp congestion algorithm");
                    m.cc = Some(known.ok_or_else(none)?);
                }
                1..=RTAX_MAX => {
                    let Ok(d) = d.try_into() else {
                        return Err(Fail {
                            at: Some((at + off) as u32),
                            ..says(EINVAL, "Invalid attribute in metrics")
                        });
                    };
                    let x = u32::from_le_bytes(d);
                    if ty == RTAX_FEATURES && x & !0x1f != 0 {
                        let e = "Unknown flag set in feature mask in metrics attribute";
                        return Err(says(EINVAL, e));
                    }
                    let most = match ty {
                        RTAX_MTU => 65535 - 15,
                        RTAX_ADVMSS => 65535 - 40,
                        RTAX_HOPLIMIT => 255,
                        _ => u32::MAX,
                    };
                    m.set(ty, x.min(most));
                }
                _ => return Err(says(EINVAL, "Invalid metric type")),
            }
            off += len.next_multiple_of(4);
        }
        Ok(m)
    }

    /// Whether `o` has all of these, as a route to be deleted must.
    pub(super) fn within(&self, o: &Metrics) -> bool {
        self.list.iter().all(|x| o.list.contains(x)) && (self.cc.is_none() || self.cc == o.cc)
    }

    /// Add RTA_METRICS, if there are any (rtnetlink_put_metrics).
    pub(super) fn put(&self, b: &mut Vec<u8>) {
        let mut v = Vec::new();
        let last = self.list.partition_point(|x| x.0 < RTAX_CC_ALGO);
        let mut some = |l: &[(u16, u32)]| {
            for (ty, x) in l {
                attr(&mut v, *ty, &x.to_le_bytes());
            }
        };
        some(&self.list[..last]);
        if let Some(c) = self.cc {
            let mut c = c.as_bytes().to_vec();
            c.push(0);
            attr(&mut v, RTAX_CC_ALGO, &c);
        }
        for (ty, x) in &self.list[last..] {
            attr(&mut v, *ty, &x.to_le_bytes());
        }
        if !v.is_empty() {
            attr(b, super::netlink::RTA_METRICS, &v);
        }
    }
}

/// A next hop of RTA_MULTIPATH (struct rtnexthop).
pub(super) struct NextHop<'a> {
    pub(super) flags: u8,
    /// Of the traffic, one less than its share.
    pub(super) weight: u8,
    pub(super) oif: u32,
    pub(super) attrs: Vec<(u16, &'a [u8])>,
}

/// The next hops in RTA_MULTIPATH `v`, and whether nothing else is there.
pub(super) fn next_hops(v: &[u8]) -> (Vec<NextHop<'_>>, bool) {
    let mut out = Vec::new();
    let mut off = 0;
    while let Some(h) = v.get(off..off + 8) {
        let len = u16::from_le_bytes([h[0], h[1]]) as usize;
        let Some(b) = v.get(off..off + len).filter(|b| b.len() >= 8) else {
            break;
        };
        out.push(NextHop {
            flags: h[2],
            weight: h[3],
            oif: super::netlink::u32_at(h, 4),
            attrs: super::netlink::attrs(b, 8),
        });
        off += len.next_multiple_of(4);
    }
    (out, off >= v.len())
}

/// The scope a route of type `ty` needs at least (fib_props).
pub(super) fn least_scope(ty: u8) -> Result<u8, Fail> {
    Ok(match ty {
        fib::LOCAL => 254,
        fib::BROADCAST | 4 => 253,
        0 | 10 | 11 => 255,
        1..12 => 0,
        _ => return Err(says(EINVAL, "Invalid route type")),
    })
}
