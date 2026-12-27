//! Policy routing rules (Linux fib_rules.c, fib_rules of IPv4 and IPv6):
//! which tables a lookup goes through. Once they change, the stack follows
//! them by a copy (`Policy`).
use super::netlink::{attr, attrs, find, name, u32_at};
use super::nlcheck::{self, Fail, says};
use super::rtnotify::Cause;
use super::{Link, NetNs, fib, fib6};
use crate::errno::*;
use crate::userns;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};
use smoltcp::iface::{PacketFlow, Route};
use smoltcp::wire::IpAddress;

const DST: u16 = 1;
const SRC: u16 = 2;
const IIFNAME: u16 = 3;
const GOTO: u16 = 4;
const PRIORITY: u16 = 6;
const FWMARK: u16 = 10;
const FLOW: u16 = 11;
const TUN_ID: u16 = 12;
const SUPPRESS_IFGROUP: u16 = 13;
const SUPPRESS_PREFIXLEN: u16 = 14;
const TABLE: u16 = 15;
const FWMASK: u16 = 16;
const OIFNAME: u16 = 17;
const L3MDEV: u16 = 19;
const UID_RANGE: u16 = 20;
const PROTOCOL: u16 = 21;
const IP_PROTO: u16 = 22;
const SPORT_RANGE: u16 = 23;
const DPORT_RANGE: u16 = 24;
const DSCP: u16 = 25;
const FLOWLABEL: u16 = 26;
const FLOWLABEL_MASK: u16 = 27;
const SPORT_MASK: u16 = 28;
const DPORT_MASK: u16 = 29;
const DSCP_MASK: u16 = 30;

const TO_TBL: u8 = 1;
const JUMP: u8 = 2;
const NOP: u8 = 3;
const UNREACHABLE: u8 = 7;
const PROHIBIT: u8 = 8;

const PERMANENT: u32 = 1;
const INVERT: u32 = 2;
const UNRESOLVED: u32 = 4;
const IIF_DETACHED: u32 = 8;
const OIF_DETACHED: u32 = 16;
pub const FIND_SADDR: u32 = 0x10000;

/// Struct fib_rule_hdr.
const HDR: usize = 12;
const NONE: u32 = u32::MAX;

/// The most rules of a family, so that a dump fits a socket's queue even if
/// they have every attribute.
const MAX_RULES: usize = 512;

/// What is known of a packet whose route is looked for.
#[derive(Clone, Copy, Default)]
pub struct Flow {
    /// The addresses; IPv4's in the low bits. A source of 0: none.
    pub src: u128,
    pub dst: u128,
    /// The interface it came in on; lo if it is sent from here.
    pub iif: u32,
    pub oif: u32,
    pub mark: u32,
    pub tos: u8,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
    /// A kernel id.
    pub uid: u32,
    pub label: u32,
    /// The source needn't be this host's (FLOWI_FLAG_ANYSRC).
    pub any_src: bool,
}

/// An address as in a `Flow`.
pub fn bits(a: IpAddress) -> u128 {
    match a {
        IpAddress::Ipv4(a) => a.to_bits().into(),
        IpAddress::Ipv6(a) => a.to_bits(),
    }
}

impl Flow {
    /// For the stack.
    pub fn meta(&self) -> smoltcp::phy::FlowMeta {
        smoltcp::phy::FlowMeta {
            mark: self.mark,
            uid: Some(self.uid),
            tos: [self.tos; 2],
            oif: self.oif,
            no_source: self.src == 0,
        }
    }

    pub fn to4(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.dst as u32)
    }

    pub fn to6(&self) -> Ipv6Addr {
        Ipv6Addr::from(self.dst)
    }
}

/// Ports from `lo` to `hi`, or those that are `lo` in the bits of a mask.
#[derive(Clone, Copy, Default, PartialEq)]
struct Ports {
    lo: u16,
    hi: u16,
    mask: u16,
}

impl Ports {
    fn fits(&self, port: u16) -> bool {
        match (self.hi, self.mask) {
            (0, _) => true,
            (_, 0) => (self.lo..=self.hi).contains(&port),
            _ => (self.lo ^ port) & self.mask == 0,
        }
    }

    fn put(&self, v: &mut Vec<u8>, range: u16, mask: u16) {
        if self.hi != 0 {
            let r = [self.lo.to_le_bytes(), self.hi.to_le_bytes()];
            attr(v, range, r.as_flattened());
        }
        if self.mask != 0 {
            attr(v, mask, &self.mask.to_le_bytes());
        }
    }
}

#[derive(Clone, Default, PartialEq)]
pub struct Rule {
    pref: u32,
    action: u8,
    pub table: u32,
    pub flags: u32,
    /// Who made it.
    by: u8,
    iif: Option<Vec<u8>>,
    oif: Option<Vec<u8>>,
    mark: u32,
    mask: u32,
    /// The priority to go on at.
    target: u32,
    tun: u64,
    l3mdev: bool,
    /// Kernel ids.
    uid: Option<(u32, u32)>,
    proto: u8,
    sport: Ports,
    dport: Ports,
    /// Routes with prefixes up to this long don't count; NONE: all do.
    shortest: u32,
    ifgroup: u32,
    pub src: (u128, u8),
    dst: (u128, u8),
    tos: u8,
    /// All bits of a DS field and which of them matter.
    dscp: Option<(u8, u8)>,
    /// IPv4's flow.
    class: u32,
    /// IPv6's flow label and which of its bits matter.
    label: (u32, u32),
}

/// Whether `a` is in the prefix, of an address of `width` bits.
pub fn within((net, len): (u128, u8), a: u128, width: u8) -> bool {
    len == 0 || (net ^ a) >> (width - len) == 0
}

/// An interface name; empty: none.
fn dev(n: &Option<Vec<u8>>) -> &[u8] {
    n.as_deref().unwrap_or_default()
}

fn width(fam: u8) -> u8 {
    if matches!(fam, 10 | 129) { 128 } else { 32 }
}

fn on(links: &[Link], name: &[u8]) -> Option<u32> {
    let l = links.iter().find(|l| l.name.as_bytes() == name)?;
    Some(l.index)
}

impl Rule {
    fn kernels(pref: u32, table: u32) -> Rule {
        Rule {
            pref,
            action: TO_TBL,
            table,
            by: 2,
            shortest: NONE,
            ifgroup: NONE,
            ..Default::default()
        }
    }

    /// Whether a route with a prefix of `len` bits doesn't count. All
    /// interfaces are in group 0.
    pub fn suppresses(&self, len: u8) -> bool {
        self.shortest != NONE && len as u32 <= self.shortest || self.ifgroup == 0
    }

    /// fib_rule_match, fib4_rule_match, fib6_rule_match
    fn fits(&self, v6: bool, links: &[Link], f: &Flow) -> bool {
        let dev = |n: &Option<Vec<u8>>, i| n.as_ref().is_none_or(|n| on(links, n) == Some(i));
        let width = if v6 { 128 } else { 32 };
        let from = match v6 && f.src == 0 && self.src.1 != 0 {
            true => self.flags & FIND_SADDR != 0,
            false => within(self.src, f.src, width),
        };
        let tos = match self.dscp {
            Some((d, mask)) => (d ^ f.tos) & mask == 0,
            None if v6 => self.tos == 0 || self.tos == f.tos & 0xfc,
            None => self.tos == 0 || self.tos == f.tos & 0x1c,
        };
        let all = dev(&self.iif, f.iif)
            && dev(&self.oif, f.oif)
            && (self.mark ^ f.mark) & self.mask == 0
            && self.tun == 0
            && !self.l3mdev
            && self.uid.is_none_or(|(a, b)| (a..=b).contains(&f.uid))
            && from
            && within(self.dst, f.dst, width)
            && tos
            && (self.label.0 ^ f.label) & self.label.1 == 0
            && (self.proto == 0 || self.proto == f.proto)
            && self.sport.fits(f.sport)
            && self.dport.fits(f.dport);
        all != (self.flags & INVERT != 0)
    }

    /// Whether this is what a request to delete `w` with attributes `a`
    /// means (rule_find).
    fn meant(&self, w: &Rule, a: &[(u16, &[u8])], fam: u8) -> bool {
        let given = |ty| find(a, ty).is_some();
        (!given(PRIORITY) || self.pref == w.pref)
            && (w.action == 0 || self.action == w.action)
            && (w.table == 0 || self.table == w.table)
            && (dev(&w.iif).is_empty() || self.iif == w.iif)
            && (dev(&w.oif).is_empty() || self.oif == w.oif)
            && (w.mark == 0 || self.mark == w.mark)
            && (w.mask == 0 || self.mask == w.mask)
            && (w.ifgroup == NONE || self.ifgroup == w.ifgroup)
            && (w.shortest == NONE || self.shortest == w.shortest)
            && (w.tun == 0 || self.tun == w.tun)
            && (!w.l3mdev || self.l3mdev)
            && (w.uid.is_none() || self.uid == w.uid)
            && (w.proto == 0 || self.proto == w.proto)
            && (w.by == 0 || self.by == w.by)
            && (w.sport.hi == 0 || self.sport == w.sport)
            && (w.dport.hi == 0 || self.dport == w.dport)
            && self.alike(w, a, fam)
    }

    /// Whether adding `w` would add the same again (rule_exists).
    fn same(&self, w: &Rule, a: &[(u16, &[u8])], fam: u8) -> bool {
        let key = |r: &Rule| {
            (
                (r.pref, r.action, r.table, r.mark, r.mask, r.tun),
                (r.ifgroup, r.shortest, r.l3mdev, r.uid, r.proto, r.by),
            )
        };
        key(self) == key(w)
            && (dev(&self.iif), dev(&self.oif)) == (dev(&w.iif), dev(&w.oif))
            && (self.sport, self.dport) == (w.sport, w.dport)
            && self.alike(w, a, fam)
    }

    /// The families' own parts, as far as given (fib4_rule_compare,
    /// fib6_rule_compare).
    fn alike(&self, w: &Rule, a: &[(u16, &[u8])], fam: u8) -> bool {
        let given = |ty| find(a, ty).is_some();
        if fam >= 128 {
            return true;
        }
        (w.src.1 == 0 || self.src == w.src)
            && (w.dst.1 == 0 || self.dst == w.dst)
            && (w.tos == 0 || self.dscp.is_none() && self.tos == w.tos)
            && (!given(DSCP) || self.dscp.map(|d| d.0) == w.dscp.map(|d| d.0))
            && (!given(DSCP_MASK) || self.dscp.map(|d| d.1) == w.dscp.map(|d| d.1))
            && (w.class == 0 || self.class == w.class)
            && (!given(FLOWLABEL) || self.label.0 == w.label.0)
            && (!given(FLOWLABEL_MASK) || self.label.1 == w.label.1)
    }

    /// The body of a message about it (fib_nl_fill_rule). `lost`: it jumps
    /// to where no rule is.
    fn body(&self, fam: u8, links: &[Link], lost: bool) -> Vec<u8> {
        let gone = |n: &Option<Vec<u8>>| {
            (n.as_ref()).is_some_and(|n| !n.is_empty() && on(links, n).is_none())
        };
        let mut flags = self.flags;
        for (is, bit) in [
            (lost, UNRESOLVED),
            (gone(&self.iif), IIF_DETACHED),
            (gone(&self.oif), OIF_DETACHED),
        ] {
            flags |= if is { bit } else { 0 };
        }
        let own = fam < 128;
        let part = |n| if own { n } else { 0 };
        let table = if self.table < 256 { self.table } else { 252 }; // RT_TABLE_COMPAT
        let mut v = alloc::vec![
            fam,
            part(self.dst.1),
            part(self.src.1),
            part(self.tos),
            table as u8,
            0,
            0,
            self.action
        ];
        v.extend(flags.to_le_bytes());
        attr(&mut v, TABLE, &self.table.to_le_bytes());
        attr(&mut v, SUPPRESS_PREFIXLEN, &self.shortest.to_le_bytes());
        attr(&mut v, PROTOCOL, &[self.by]);
        for (ty, n) in [(IIFNAME, &self.iif), (OIFNAME, &self.oif)] {
            if let Some(n) = n.as_ref().filter(|n| !n.is_empty()) {
                let mut n = n.clone();
                n.push(0);
                attr(&mut v, ty, &n);
            }
        }
        let mask = if self.mark != 0 || self.mask != 0 {
            Some(self.mask)
        } else {
            None
        };
        for (ty, n) in [
            (PRIORITY, Some(self.pref).filter(|&n| n != 0)),
            (FWMARK, Some(self.mark).filter(|&n| n != 0)),
            (FWMASK, mask),
            (GOTO, Some(self.target).filter(|&n| n != 0)),
        ] {
            if let Some(n) = n {
                attr(&mut v, ty, &n.to_le_bytes());
            }
        }
        if self.tun != 0 {
            attr(&mut v, TUN_ID, &self.tun.to_be_bytes());
        }
        if self.l3mdev {
            attr(&mut v, L3MDEV, &[1]);
        }
        if let Some((a, b)) = self.uid {
            let r = [a, b].map(|u| userns::munge(u, false).to_le_bytes());
            attr(&mut v, UID_RANGE, r.as_flattened());
        }
        self.sport.put(&mut v, SPORT_RANGE, SPORT_MASK);
        self.dport.put(&mut v, DPORT_RANGE, DPORT_MASK);
        if self.proto != 0 {
            attr(&mut v, IP_PROTO, &[self.proto]);
        }
        if self.ifgroup != NONE {
            attr(&mut v, SUPPRESS_IFGROUP, &self.ifgroup.to_le_bytes());
        }
        if !own {
            return v;
        }
        if let Some((d, mask)) = self.dscp {
            attr(&mut v, DSCP, &[d >> 2]);
            attr(&mut v, DSCP_MASK, &[mask >> 2]);
        }
        let bytes = width(fam) as usize / 8;
        for (ty, (a, len)) in [(DST, self.dst), (SRC, self.src)] {
            if len != 0 {
                attr(&mut v, ty, &a.to_be_bytes()[16 - bytes..]);
            }
        }
        if self.class != 0 {
            attr(&mut v, FLOW, &self.class.to_le_bytes());
        }
        if self.label.1 != 0 {
            attr(&mut v, FLOWLABEL, &self.label.0.to_be_bytes());
            attr(&mut v, FLOWLABEL_MASK, &self.label.1.to_be_bytes());
        }
        v
    }
}

/// The rules of a family, by priority.
#[derive(Clone)]
pub struct Rules {
    fam: u8,
    list: Vec<Rule>,
    /// Some were added or removed: IPv4's local table is no longer one with
    /// main (fib_unmerge).
    pub custom: bool,
}

/// All families' rules (fib_default_rules_init, ipmr_rules_init).
pub fn first() -> [Rules; 4] {
    let make = |(fam, list): (u8, &[(u32, u32)])| Rules {
        fam,
        list: list.iter().map(|r| Rule::kernels(r.0, r.1)).collect(),
        custom: false,
    };
    // As a dump of all goes.
    [
        make((2, &[(0, 255), (0x7ffe, 254), (0x7fff, 253)])),
        make((128, &[(0x7fff, 253)])),
        make((129, &[(0x7fff, 254)])),
        make((10, &[(0, 255), (0x7ffe, 254)])),
    ]
}

impl Rules {
    pub fn fam(&self) -> u8 {
        self.fam
    }

    /// Look through the tables for `f` with `table`, which gives None to go
    /// on (fib_rules_lookup).
    pub fn walk<T>(
        &self,
        links: &[Link],
        f: &Flow,
        mut table: impl FnMut(&Rule) -> KResult<Option<T>>,
    ) -> KResult<Option<T>> {
        let mut i = 0;
        while let Some(r) = self.list.get(i) {
            i += 1;
            if !r.fits(self.fam == 10, links, f) {
                continue;
            }
            match r.action {
                JUMP => i = self.at(r.target).unwrap_or(i),
                NOP => {}
                TO_TBL => {
                    if let Some(t) = table(r)? {
                        return Ok(Some(t));
                    }
                }
                UNREACHABLE => return Err(ENETUNREACH),
                PROHIBIT => return Err(EACCES),
                _ => return Err(EINVAL),
            }
        }
        Ok(None)
    }

    /// The first rule of priority `pref`: jumps only go forward.
    fn at(&self, pref: u32) -> Option<usize> {
        self.list.iter().position(|r| r.pref == pref)
    }

    fn body(&self, r: &Rule, links: &[Link]) -> Vec<u8> {
        let lost = r.action == JUMP && self.at(r.target).is_none();
        r.body(self.fam, links, lost)
    }

    /// One before the second rule (fib_default_rule_pref).
    fn next(&self) -> u32 {
        self.list.get(1).map_or(0, |r| r.pref.saturating_sub(1))
    }
}

/// Where attribute `ty` is in a request with body `b`.
fn place(b: &[u8], ty: u16) -> u32 {
    let base = b.as_ptr() as usize;
    let v = attrs(b, HDR).iter().rfind(|a| a.0 == ty).map(|a| a.1);
    // The netlink header before the body, less the attribute's own.
    v.map_or(0, |v| (v.as_ptr() as usize - base) as u32 + 16 - 4)
}

/// A port range attribute and its mask (nla_get_port_range,
/// fib_nl2rule_port_mask).
fn ports(b: &[u8], range: u16, mask: u16, bad: &'static str) -> Result<Ports, Fail> {
    let a = attrs(b, HDR);
    let mut p = Ports::default();
    if let Some(v) = find(&a, range) {
        let v = u32_at(v, 0);
        (p.lo, p.hi) = (v as u16, (v >> 16) as u16);
        if p.lo == 0 || p.hi == 0xffff || p.lo > p.hi {
            return Err(says(EINVAL, bad));
        }
        p.mask = if p.lo == p.hi { 0xffff } else { 0 };
    }
    if let Some(v) = find(&a, mask) {
        let m = u16::from_le_bytes([v[0], v[1]]);
        let wrong = match p {
            _ if p.hi == 0 => "Cannot specify port mask without port value",
            _ if p.lo != p.hi => "Cannot specify port mask for port range",
            _ if p.lo & !m != 0 => "Invalid port mask",
            _ => "",
        };
        if !wrong.is_empty() {
            return Err(says(EINVAL, wrong).at(place(b, mask)));
        }
        p.mask = m;
    }
    Ok(p)
}

/// The rule a request is about (fib_nl2rule), but for what `own_part`
/// checks.
fn parse(b: &[u8], rules: &Rules, ns: &NetNs) -> Result<Rule, Fail> {
    let a = attrs(b, HDR);
    let int = |ty| find(&a, ty).map(|v| u32_at(v, 0));
    let byte = |ty| find(&a, ty).map(|v| v[0]);
    let wide = width(rules.fam);
    let prefix = |ty, len: u8, bad| -> Result<(u128, u8), Fail> {
        if len == 0 {
            return Ok((0, 0));
        }
        let v = find(&a, ty).filter(|v| len <= wide && v.len() == wide as usize / 8);
        let v = v.ok_or_else(|| says(EINVAL, bad))?;
        Ok((v.iter().fold(0, |n, &x| n << 8 | x as u128), len))
    };
    let src = prefix(SRC, b[2], "Invalid source address")?;
    let dst = prefix(DST, b[1], "Invalid dst address")?;
    let dev = |ty| find(&a, ty).map(|n| name(n).to_vec());
    let mark = int(FWMARK).unwrap_or(0);
    let mut r = Rule {
        pref: int(PRIORITY).unwrap_or_else(|| rules.next()),
        action: b[7],
        table: int(TABLE).unwrap_or(b[4] as u32),
        flags: u32_at(b, 8),
        by: byte(PROTOCOL).unwrap_or(0),
        iif: dev(IIFNAME),
        oif: dev(OIFNAME),
        mark,
        // As much as is set, unless told (all if there is a mark).
        mask: int(FWMASK).unwrap_or(if mark != 0 { u32::MAX } else { 0 }),
        target: int(GOTO).unwrap_or(0),
        tun: find(&a, TUN_ID).map_or(0, |v| u64::from_be_bytes(v[..8].try_into().unwrap())),
        shortest: int(SUPPRESS_PREFIXLEN).unwrap_or(NONE),
        ifgroup: int(SUPPRESS_IFGROUP).unwrap_or(NONE),
        src,
        dst,
        tos: b[3],
        class: if rules.fam == 2 {
            int(FLOW).unwrap_or(0)
        } else {
            0
        },
        ..Default::default()
    };
    match byte(L3MDEV) {
        None => {}
        Some(1) => r.l3mdev = true,
        Some(_) => return Err(says(EINVAL, "Invalid l3mdev attribute")),
    }
    match int(GOTO) {
        Some(_) if r.action != JUMP => return Err(says(EINVAL, "Unexpected goto")),
        None if r.action == JUMP => {
            let m = "Missing goto target for action goto";
            return Err(says(EINVAL, m));
        }
        _ => {}
    }
    if r.l3mdev && r.table != 0 {
        let m = "l3mdev and table are mutually exclusive";
        return Err(says(EINVAL, m));
    }
    if let Some(v) = find(&a, UID_RANGE) {
        if userns::current().id != ns.owner.id {
            return Err(says(EPERM, "No permission to set uid"));
        }
        let id = |at| userns::down(u32_at(v, at), false);
        let range = id(0).zip(id(4)).filter(|(a, b)| a <= b && *b != u32::MAX);
        r.uid = Some(range.ok_or_else(|| says(EINVAL, "Invalid uid range"))?);
    }
    r.proto = byte(IP_PROTO).unwrap_or(0);
    r.sport = ports(b, SPORT_RANGE, SPORT_MASK, "Invalid sport range")?;
    r.dport = ports(b, DPORT_RANGE, DPORT_MASK, "Invalid dport range")?;
    let all = byte(DSCP_MASK).map_or(0xfc, |m| m << 2);
    r.dscp = byte(DSCP).map(|d| (d << 2, all));
    let be = |ty| find(&a, ty).map_or(0, |v| u32_at(v, 0).swap_bytes());
    r.label = (be(FLOWLABEL), be(FLOWLABEL_MASK));
    if r.action == JUMP && r.target <= r.pref {
        return Err(says(EINVAL, "Backward goto not supported"));
    }
    Ok(r)
}

/// Check the families' own parts of a new rule (fib4_rule_configure,
/// fib6_rule_configure).
fn own_part(b: &[u8], r: &Rule, v6: bool) -> Result<(), Fail> {
    let a = attrs(b, HDR);
    let (label, mask) = (find(&a, FLOWLABEL), find(&a, FLOWLABEL_MASK));
    if !v6 && (label.is_some() || mask.is_some()) {
        let m = "Flow label cannot be specified for IPv4 FIB rules";
        return Err(says(EINVAL, m));
    }
    if r.tos & 3 != 0 {
        let m = "Invalid dsfield (tos): ECN bits must be 0";
        return Err(says(EINVAL, m));
    }
    if !v6 && r.tos & !0x1e != 0 {
        return Err(says(EINVAL, "Invalid tos"));
    }
    let at = |m, ty| Err(says(EINVAL, m).at(place(b, ty)));
    match r.dscp {
        Some(_) if r.tos != 0 => {
            return Err(says(EINVAL, "Cannot specify both TOS and DSCP"));
        }
        Some((d, mask)) if d & !mask != 0 => return at("Invalid DSCP mask", DSCP_MASK),
        None if find(&a, DSCP_MASK).is_some() => {
            let m = "Cannot specify DSCP mask without DSCP value";
            return at(m, DSCP_MASK);
        }
        _ => {}
    }
    match (label, mask) {
        (None, None) => {}
        // One of them is missing, which only says so.
        (None, _) | (_, None) => return Err(EINVAL.into()),
        _ if r.label.1 > 0xfffff => return at("Invalid flow label mask", FLOWLABEL_MASK),
        _ if r.label.0 & !r.label.1 != 0 => {
            return Err(says(EINVAL, "Flow label and mask do not match"));
        }
        _ => {}
    }
    Ok(())
}

impl NetNs {
    /// RTM_NEWRULE and RTM_DELRULE (fib_newrule, fib_delrule). `links` are
    /// as when asked.
    pub(super) fn change_rule(
        &self,
        new: bool,
        excl: bool,
        b: &[u8],
        links: &[Link],
        by: Cause,
    ) -> Result<(), Fail> {
        if b.len() < HDR {
            return Err(says(EINVAL, "Invalid msg length"));
        }
        let fam = b[0];
        let mut all = self.rules.lock();
        let rules = (all.iter_mut().find(|r| r.fam == fam))
            .ok_or_else(|| says(EAFNOSUPPORT, "Rule family not supported"))?;
        nlcheck::attributes(32, fam == 10, b, HDR).map_err(|f| f.reword("Error parsing msg"))?;
        let a = attrs(b, HDR);
        let mut r = parse(b, rules, self)?;
        if new {
            if excl && rules.list.iter().any(|o| o.same(&r, &a, fam)) {
                return Err(EEXIST.into());
            }
            if fam < 128 {
                own_part(b, &r, fam == 10)?;
            }
            if rules.list.len() >= MAX_RULES {
                return Err(ENOBUFS.into());
            }
            let bare = r.action == TO_TBL && !r.l3mdev;
            match fam {
                2 if bare && r.table == 0 => r.table = self.fib.lock().unused().ok_or(ENOBUFS)?,
                10 if bare && r.table == 0 => return Err(says(EINVAL, "Invalid table")),
                10 if bare => self.fib6.lock().make(r.table)?,
                _ => {}
            }
            let i = rules.list.partition_point(|o| o.pref <= r.pref);
            rules.list.insert(i, r.clone());
        } else {
            let i = rules.list.iter().position(|o| o.meant(&r, &a, fam));
            let i = i.ok_or(ENOENT)?;
            if rules.list[i].flags & PERMANENT != 0 {
                return Err(EPERM.into());
            }
            r = rules.list[i].clone();
            rules.list.remove(i);
        }
        rules.custom = true;
        self.note_rule(new, fam, by, &rules.body(&r, links));
        drop(all);
        self.push_routes();
        self.send_notes();
        Ok(())
    }

    /// The rules of a family as netlink tells of them.
    pub(super) fn list_rules(&self, fam: u8, links: &[Link]) -> Vec<Vec<u8>> {
        let all = self.rules.lock();
        let own = all.iter().filter(|r| fam == 0 || r.fam == fam);
        own.flat_map(|s| s.list.iter().map(|r| s.body(r, links)))
            .collect()
    }
}

/// The rules, routes and interfaces as the stack goes by them.
pub struct Policy {
    pub links: Vec<Link>,
    pub v4: Rules,
    pub v6: Rules,
    pub fib: fib::Fib,
    pub fib6: fib6::Fib6,
    /// The kernel id of the namespace's root: who sends without a socket.
    pub root: u32,
}

impl core::fmt::Debug for Policy {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Policy")
    }
}

impl smoltcp::iface::Policy for Policy {
    fn route(&self, p: &PacketFlow) -> Option<Route> {
        let on_link = Route {
            cidr: smoltcp::wire::IpCidr::new(p.dst, 0),
            via_router: p.dst,
            direct: true,
            discard: false,
            weight: 1,
            source: None,
            preferred_until: None,
            expires_at: None,
        };
        if p.near {
            return Some(on_link);
        }
        let v6 = matches!(p.dst, IpAddress::Ipv6(_));
        let f = Flow {
            src: p.src.filter(|_| !p.meta.no_source).map_or(0, bits),
            dst: bits(p.dst),
            iif: fib::lo(&self.links).unwrap_or(0),
            oif: p.meta.oif,
            mark: p.meta.mark,
            tos: p.meta.tos[v6 as usize],
            proto: p.proto,
            sport: p.sport,
            dport: p.dport,
            uid: p.meta.uid.unwrap_or(self.root),
            label: 0,
            any_src: false,
        };
        if v6 {
            let e = fib6::follow(&self.links, &self.v6, &self.fib6, &f).ok()?;
            return Some(e.for_stack());
        }
        match fib::follow(&self.links, &self.v4, &self.fib, &f) {
            Ok(Some(fib::Found::Route(e))) => {
                Some(e.for_stack(&self.links, &e.way(f.to4(), f.oif)))
            }
            // An address of lo's subnets; this host's own aren't asked for.
            Ok(Some(fib::Found::Own(h))) => Some(Route {
                discard: true,
                source: h.src.map(IpAddress::Ipv4),
                ..on_link
            }),
            // As route_as.
            _ if f.oif != 0 => Some(Route {
                discard: Some(f.oif) == fib::lo(&self.links),
                ..on_link
            }),
            _ => None,
        }
    }

    fn is_near(&self, a: &IpAddress) -> bool {
        match a {
            IpAddress::Ipv4(a) => self.fib.is_near(*a),
            IpAddress::Ipv6(a) => self.fib6.iter().any(|e| e.gw == Some(*a)),
        }
    }
}
