//! The neighbour tables as user space sees them: RTM_*NEIGH, SIOCSARP and
//! its like, /proc/net/arp. The stack's own (smoltcp's `iface::Neighbors`)
//! is eth0's; packets through lo ask for nobody, so its table has only what
//! was put there.

use super::netlink::{self, Hdr, attr, attrs};
use super::nlcheck::{self, Fail, says};
use super::rtnotify::Cause;
use super::{IFF_LOOPBACK, IFF_NOARP, Link, NetNs, Stack, now};
use crate::errno::*;
use crate::uaccess;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use core::net::{Ipv4Addr, Ipv6Addr};
use smoltcp::iface::{LEARNED, MANAGED, Neighbor, Neighbors, Params, Refused, Told, Update, nud};
use smoltcp::wire::{EthernetAddress, IpAddress};

const RTM_NEWNEIGH: u16 = 28;
const RTM_DELNEIGH: u16 = 29;
const RTM_GETNEIGH: u16 = 30;
const NLM_F_MULTI: u16 = 2;
const NLM_F_DUMP_FILTERED: u16 = 0x20;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;

const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const NDA_CACHEINFO: u16 = 3;
const NDA_PROBES: u16 = 4;
const NDA_IFINDEX: u16 = 8;
const NDA_MASTER: u16 = 9;
const NDA_PROTOCOL: u16 = 12;
const NDA_FLAGS_EXT: u16 = 15;

const NTF_USE: u32 = 1;
const NTF_PROXY: u32 = 8;

const UNICAST: u8 = 1;
const LOCAL: u8 = 2;
const BROADCAST: u8 = 3;
const MULTICAST: u8 = 5;

/// struct ndmsg
const NDMSG: usize = 12;

/// An address to answer for (struct pneigh_entry); `dev` 0: on every link.
/// Only kept: nothing is forwarded, so nothing is answered for.
pub struct Proxy {
    addr: IpAddress,
    dev: u32,
    flags: u32,
    permanent: bool,
    protocol: u8,
}

/// The neighbours a stack knows besides its own table's.
pub struct Others {
    lo: Neighbors,
    /// At most `PROXIES`.
    proxies: Vec<Proxy>,
    /// Whether lo and eth0 were up, without IFF_NOARP, with IPv4 addresses.
    was: [(bool, bool, bool); 2],
}

const PROXIES: usize = 4096;

impl Others {
    pub fn new() -> Others {
        Others {
            lo: Neighbors::new(0),
            proxies: Vec::new(),
            was: Default::default(),
        }
    }
}

fn family(a: &IpAddress) -> u8 {
    match a {
        IpAddress::Ipv4(_) => 2,
        IpAddress::Ipv6(_) => 10,
    }
}

fn octets(a: &IpAddress) -> Vec<u8> {
    match a {
        IpAddress::Ipv4(a) => a.octets().to_vec(),
        IpAddress::Ipv6(a) => a.octets().to_vec(),
    }
}

fn address(fam: u8, v: &[u8]) -> Option<IpAddress> {
    Some(match fam {
        2 => Ipv4Addr::from(*v.first_chunk::<4>()?).into(),
        _ => Ipv6Addr::from(*v.first_chunk::<16>()?).into(),
    })
}

fn is_lo(l: &Link) -> bool {
    l.flags & IFF_LOOPBACK != 0
}

/// The indexes of lo and the other link.
pub(super) fn indexes(links: &[Link]) -> [Option<u32>; 2] {
    let of = |lo| links.iter().find(|l| is_lo(l) == lo).map(|l| l.index);
    [of(true), of(false)]
}

/// neigh_fill_info
fn body(dev: u32, n: &Neighbor) -> Vec<u8> {
    let mut b = alloc::vec![family(&n.addr), 0, 0, 0];
    b.extend(dev.to_le_bytes());
    b.extend((n.state as u16).to_le_bytes());
    b.extend([n.flags as u8, n.kind]);
    attr(&mut b, NDA_DST, &octets(&n.addr));
    if n.is_valid() {
        attr(&mut b, NDA_LLADDR, &n.lladdr.0);
    }
    attr(&mut b, NDA_PROBES, &n.probes.to_le_bytes());
    let now = now();
    let age = |t: smoltcp::time::Instant| ((now - t).total_millis() / 10) as u32;
    let mut info = Vec::new();
    for v in [
        age(n.confirmed),
        age(n.used),
        age(n.updated),
        n.timer.is_some() as u32,
    ] {
        info.extend(v.to_le_bytes());
    }
    attr(&mut b, NDA_CACHEINFO, &info);
    extras(&mut b, n.protocol, n.flags);
    b
}

fn extras(b: &mut Vec<u8>, protocol: u8, flags: u32) {
    if protocol != 0 {
        attr(b, NDA_PROTOCOL, &[protocol]);
    }
    if flags >> 8 != 0 {
        attr(b, NDA_FLAGS_EXT, &(flags >> 8).to_le_bytes());
    }
}

/// pneigh_fill_info
fn proxy_body(p: &Proxy) -> Vec<u8> {
    let mut b = alloc::vec![family(&p.addr), 0, 0, 0];
    b.extend(p.dev.to_le_bytes());
    let state = if p.permanent { nud::PERMANENT } else { 0 };
    b.extend((state as u16).to_le_bytes());
    b.extend([(p.flags | NTF_PROXY) as u8, UNICAST]);
    attr(&mut b, NDA_DST, &octets(&p.addr));
    extras(&mut b, p.protocol, p.flags);
    b
}

impl Stack {
    /// The neighbours on lo or the other link.
    fn known(&mut self, lo: bool) -> &mut Neighbors {
        match lo {
            true => &mut self.others.lo,
            false => self.iface.neighbors(),
        }
    }

    /// The links are now like this: one that went down, or changed IFF_NOARP,
    /// forgets its neighbours (neigh_ifdown); one without IPv4 addresses the
    /// IPv4 ones. IFF_NOARP leaves the proxies.
    pub(super) fn neigh_links(&mut self, links: &[Link]) {
        for l in links {
            let lo = is_lo(l);
            let v4 = l.addrs.iter().any(|a| a.v4().is_some());
            let is = (l.up, l.flags & IFF_NOARP != 0, v4);
            let was = core::mem::replace(&mut self.others.was[!lo as usize], is);
            let all = was.0 && !is.0 || was.1 != is.1;
            if all || was.2 && !is.2 {
                self.known(lo).flush(!all);
                let down = was.0 && !is.0;
                let gone = |p: &Proxy| down || was.2 && !is.2 && family(&p.addr) == 2;
                (self.others.proxies).retain(|p| p.dev != l.index || !gone(p));
            }
        }
    }

    /// Whether timers of lo's neighbours are due.
    pub(super) fn lo_neighs_due(&self) -> bool {
        self.others.lo.is_due(now())
    }

    /// Run them. Nobody is asked on lo.
    pub(super) fn run_lo_neighs(&mut self) {
        self.others.lo.due(now());
    }

    /// What changed, by link: lo's and the other's.
    fn neigh_told(&mut self) -> [Vec<Told>; 2] {
        [
            self.others.lo.take_told(),
            self.iface.neighbors().take_told(),
        ]
    }
}

/// Something of a neighbour to be changed.
struct Change {
    addr: IpAddress,
    lladdr: Option<EthernetAddress>,
    state: u8,
    how: Update,
}

impl NetNs {
    /// Note what changed on `links`, with the stack still locked, so that it
    /// is told of in order. Whether anything did: `send_notes` is to follow.
    pub(super) fn note_neighs(&self, s: &mut Stack, links: [Option<u32>; 2]) -> bool {
        let mut any = false;
        for (told, dev) in s.neigh_told().into_iter().zip(links) {
            let Some(dev) = dev else { continue };
            for t in told {
                self.note_neigh(t.gone, t.asks, t.pid, &body(dev, &t.neighbor));
                any = true;
            }
        }
        any
    }

    fn tell_changes(&self) {
        let links = indexes(&self.links.lock());
        self.with(|s| self.note_neighs(s, links));
        // Also what the timer noted of them meanwhile.
        self.send_notes();
    }

    /// What a new entry for `addr` on `l` is: its key, kind (RTN_*) and
    /// address, if that is fixed (arp_constructor, ndisc_constructor).
    fn neigh_kind(&self, l: &Link, addr: IpAddress) -> (IpAddress, u8, Option<EthernetAddress>) {
        let own = (l.flags & (IFF_LOOPBACK | IFF_NOARP) != 0).then_some(EthernetAddress(l.mac));
        match addr {
            IpAddress::Ipv4(_) if is_lo(l) => (Ipv4Addr::UNSPECIFIED.into(), BROADCAST, own),
            IpAddress::Ipv4(a) => {
                let kind = self.addr_type(a);
                let [_, b, c, d] = a.octets();
                let fixed = match kind {
                    MULTICAST => Some(EthernetAddress([1, 0, 0x5e, b & 0x7f, c, d])),
                    _ if own.is_some() => own,
                    BROADCAST => Some(EthernetAddress::BROADCAST),
                    _ => None,
                };
                (addr, kind, fixed)
            }
            IpAddress::Ipv6(a) if a.is_multicast() => {
                let o = a.octets();
                let to = EthernetAddress([0x33, 0x33, o[12], o[13], o[14], o[15]]);
                (addr, MULTICAST, Some(to))
            }
            IpAddress::Ipv6(_) => (addr, if is_lo(l) { LOCAL } else { UNICAST }, own),
        }
    }

    /// Request `h` of the RTM_*NEIGH.
    pub(super) fn neigh_request(
        &self,
        h: &Hdr,
        b: &[u8],
        links: &[Link],
        by: Cause,
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), Fail> {
        match h.ty {
            RTM_NEWNEIGH => self.neigh_add(h.flags, b, links, by),
            RTM_DELNEIGH => self.neigh_delete(b, links, by),
            _ => {
                out.push(self.neigh_get(h, b, links)?);
                Ok(())
            }
        }
    }

    /// neigh_add
    fn neigh_add(&self, nl: u16, b: &[u8], links: &[Link], by: Cause) -> Result<(), Fail> {
        let r = Request::parse(RTM_NEWNEIGH, b)?;
        let dst = r.dst.ok_or(says(EINVAL, "Network address not specified"))?;
        let flags = r.flags | r.int(NDA_FLAGS_EXT).unwrap_or(0) << 8;
        let dev = r.link(links)?;
        if dev.is_some() && r.lladdr.is_some_and(|a| a.len() < 6) {
            return Err(says(EINVAL, "Invalid link address"));
        }
        let addr = r.key(dst)?;
        let protocol = r.byte(NDA_PROTOCOL).unwrap_or(0);
        if flags & NTF_PROXY != 0 {
            if flags & MANAGED != 0 {
                return Err(says(EINVAL, "Invalid NTF_* flag combination"));
            }
            let p = Proxy {
                addr,
                dev: r.dev,
                flags: flags & !NTF_PROXY,
                permanent: r.state as u8 & nud::PERMANENT != 0,
                protocol,
            };
            return Ok(self.proxy_add(p)?);
        }
        let l = dev.ok_or(says(EINVAL, "Device not specified"))?;
        let lo = is_lo(l);
        let state = r.state as u8;
        let permanent = state & nud::PERMANENT != 0;
        let (key, kind, fixed) = self.neigh_kind(l, addr);
        let lladdr = r.lladdr.and_then(|a| a.first_chunk::<6>());
        let lladdr = lladdr.map(|a| EthernetAddress(*a));
        let r = self.with(|s| {
            let now = now();
            let t = s.known(lo);
            let there = t.get(&addr).is_some();
            if !there {
                if nl & NLM_F_CREATE == 0 {
                    return Err(ENOENT.into());
                }
                if permanent && flags & MANAGED != 0 {
                    let m = "Invalid NTF_* flag for permanent entry";
                    return Err(says(EINVAL, m));
                }
                let exempt = permanent || flags & LEARNED != 0;
                if !t.create(key, kind, fixed, exempt, now) {
                    return Err(ENOBUFS.into());
                }
            } else if nl & NLM_F_EXCL != 0 {
                return Err(EEXIST.into());
            }
            let key = if there { addr } else { key };
            if protocol != 0 {
                t.set_protocol(&key, protocol);
            }
            let replace = !there || nl & NLM_F_REPLACE != 0;
            let how = Update {
                admin: true,
                replace,
                router: replace.then_some(flags & smoltcp::iface::ROUTER != 0),
                learned: flags & LEARNED != 0,
                managed: flags & MANAGED != 0,
                flags_only: flags & NTF_USE != 0,
                pid: by.pid,
                ..Update::default()
            };
            t.update(&key, lladdr, state, how, now).map_err(refused)?;
            if flags & (NTF_USE | MANAGED) != 0 {
                t.touch(&key, now);
            }
            Ok(())
        });
        self.tell_changes();
        r
    }

    /// neigh_delete
    fn neigh_delete(&self, b: &[u8], links: &[Link], by: Cause) -> Result<(), Fail> {
        let r = Request::parse(RTM_DELNEIGH, b)?;
        let dst = r.dst.ok_or(says(EINVAL, "Network address not specified"))?;
        let dev = r.link(links)?;
        let addr = r.key(dst)?;
        if r.flags & NTF_PROXY != 0 {
            return Ok(self.proxy_delete(addr, r.dev)?);
        }
        let l = dev.ok_or(EINVAL)?;
        let r = self.with(|s| {
            let t = s.known(is_lo(l));
            if t.get(&addr).is_none() {
                return Err(ENOENT);
            }
            t.fail(addr, by.pid);
            t.remove(&addr);
            Ok(())
        });
        self.tell_changes();
        Ok(r?)
    }

    /// neigh_get
    fn neigh_get(&self, h: &Hdr, b: &[u8], links: &[Link]) -> Result<Vec<u8>, Fail> {
        if b.len() < NDMSG {
            let m = "Invalid header for neighbor get request";
            return Err(says(EINVAL, m));
        }
        if b[1..4].iter().chain(&b[8..10]).any(|&x| x != 0) || b[11] != 0 {
            let m = "Invalid values in header for neighbor get request";
            return Err(says(EINVAL, m));
        }
        let proxy = b[10] as u32 & NTF_PROXY != 0;
        if b[10] as u32 & !NTF_PROXY != 0 {
            let m = "Invalid flags in header for neighbor get request";
            return Err(says(EINVAL, m));
        }
        let r = Request::parse(RTM_GETNEIGH, b)?;
        if !proxy && r.dev == 0 {
            return Err(says(EINVAL, "No device specified"));
        }
        if !matches!(r.fam, 2 | 10) {
            let m = "Unsupported family in header for neighbor get request";
            return Err(says(EAFNOSUPPORT, m));
        }
        if attrs(b, NDMSG).iter().any(|a| a.0 != NDA_DST) {
            let m = "Unsupported attribute in neighbor get request";
            return Err(says(EINVAL, m));
        }
        let len = if r.fam == 2 { 4 } else { 16 };
        if r.dst.is_some_and(|d| d.len() != len) {
            let m = "Invalid network address in neighbor get request";
            return Err(says(EINVAL, m));
        }
        let addr = r.dst.map(|d| r.key(d)).transpose()?;
        let addr = addr.ok_or(nlcheck::missing(NDA_DST))?;
        let unknown = |f: Fail| f.reword("Unknown device ifindex");
        let l = r.link(links).map_err(unknown)?;
        let b = self.with(|s| {
            if proxy {
                let p = s.others.proxies.iter();
                let p = p.filter(|p| p.addr == addr && (p.dev == r.dev || p.dev == 0));
                let p = p.max_by_key(|p| p.dev).map(proxy_body);
                return p.ok_or(says(ENOENT, "Proxy neighbour entry not found"));
            }
            let l = l.ok_or(ENODEV)?;
            let n = s.known(is_lo(l)).get(&addr).map(|n| body(l.index, n));
            n.ok_or(says(ENOENT, "Neighbour entry not found"))
        })?;
        Ok(netlink::msg(RTM_NEWNEIGH, 0, h, &b))
    }

    /// neigh_dump_info
    pub(super) fn neigh_dump(
        &self,
        h: &Hdr,
        b: &[u8],
        strict: bool,
        links: &[Link],
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), Fail> {
        let fam = b[0];
        let proxy = b.len() >= NDMSG && b[10] as u32 == NTF_PROXY;
        if strict {
            let bad = |m| Err(says(EINVAL, m));
            if b.len() < NDMSG {
                return bad("Invalid header for neighbor dump request");
            }
            if b[1..10].iter().any(|&x| x != 0) || b[11] != 0 {
                return bad("Invalid values in header for neighbor dump request");
            }
            if b[10] as u32 & !NTF_PROXY != 0 {
                return bad("Invalid flags in header for neighbor dump request");
            }
            nlcheck::attributes(RTM_GETNEIGH, false, b, NDMSG)?;
            let ok = |a: &(u16, &[u8])| matches!(a.0, NDA_IFINDEX | NDA_MASTER);
            if !attrs(b, NDMSG).iter().all(ok) {
                return bad("Unsupported attribute in neighbor dump request");
            }
        }
        let int = |ty| {
            let v = attrs(b, NDMSG).into_iter().rfind(|a| a.0 == ty)?.1;
            Some(u32::from_le_bytes(*v.first_chunk()?)).filter(|v| *v != 0)
        };
        let (dev, master) = (int(NDA_IFINDEX), int(NDA_MASTER));
        let filtered = dev.is_some() || master.is_some();
        let flags = NLM_F_MULTI | if filtered { NLM_F_DUMP_FILTERED } else { 0 };
        let of = |a: &IpAddress| fam == 0 || family(a) == fam;
        // No link has a master.
        let on = |i: u32| master.is_none() && dev.is_none_or(|d| d == i);
        let mut found = Vec::new();
        self.with(|s| {
            if proxy {
                let p = s.others.proxies.iter();
                let p = p.filter(|p| of(&p.addr) && on(p.dev));
                found.extend(p.map(proxy_body));
                return;
            }
            for l in links.iter().filter(|l| on(l.index)) {
                let t = s.known(is_lo(l)).iter().filter(|n| of(&n.addr));
                found.extend(t.map(|n| body(l.index, n)));
            }
        });
        found.sort_by_key(|b| b[0]);
        out.extend(
            found
                .iter()
                .map(|b| netlink::msg(RTM_NEWNEIGH, flags, h, b)),
        );
        Ok(())
    }

    /// pneigh_create
    fn proxy_add(&self, p: Proxy) -> KResult<()> {
        // It joins a group, which takes a link (pndisc_constructor).
        if family(&p.addr) == 10 && p.dev == 0 {
            return Err(ENOBUFS);
        }
        self.with(|s| {
            let all = &mut s.others.proxies;
            let full = all.len() >= PROXIES;
            match all.iter_mut().find(|o| o.addr == p.addr && o.dev == p.dev) {
                Some(o) => {
                    let protocol = if p.protocol != 0 {
                        p.protocol
                    } else {
                        o.protocol
                    };
                    *o = Proxy { protocol, ..p };
                }
                None if full => return Err(ENOBUFS),
                None => all.push(p),
            }
            Ok(())
        })
    }

    /// pneigh_delete
    fn proxy_delete(&self, addr: IpAddress, dev: u32) -> KResult<()> {
        self.with(|s| {
            let all = &mut s.others.proxies;
            let i = all.iter().position(|p| p.addr == addr && p.dev == dev);
            all.remove(i.ok_or(ENOENT)?);
            Ok(())
        })
    }

    /// neigh_update by the ARP ioctls: add `c.addr` on `l`, or change it.
    fn arp_set(&self, l: &Link, c: Change) -> KResult<()> {
        let (key, kind, fixed) = self.neigh_kind(l, c.addr);
        let r = self.with(|s| {
            let now = now();
            let t = s.known(is_lo(l));
            let there = t.get(&c.addr).is_some();
            if !there && !t.create(key, kind, fixed, false, now) {
                return Err(ENOBUFS);
            }
            let key = if there { c.addr } else { key };
            let r = t.update(&key, c.lladdr, c.state, c.how, now);
            r.map_err(|e| refused(e).err)
        });
        self.tell_changes();
        r
    }

    /// arp_invalidate
    fn arp_forget(&self, l: &Link, addr: IpAddress) -> KResult<()> {
        let r = self.with(|s| {
            let t = s.known(is_lo(l));
            let state = t.get(&addr).ok_or(ENXIO)?.state;
            let known = state & !nud::NOARP != 0;
            if known {
                t.fail(addr, 0);
            }
            t.remove(&addr);
            if known { Ok(()) } else { Err(ENXIO) }
        });
        self.tell_changes();
        r
    }
}

fn refused(e: Refused) -> Fail {
    match e {
        Refused::Fixed => EPERM.into(),
        Refused::NoAddress => says(EINVAL, "No link layer address given"),
    }
}

/// The parts of a request.
struct Request<'a> {
    fam: u8,
    dev: u32,
    state: u16,
    flags: u32,
    attrs: Vec<(u16, &'a [u8])>,
    dst: Option<&'a [u8]>,
    lladdr: Option<&'a [u8]>,
}

impl<'a> Request<'a> {
    fn parse(ty: u16, b: &'a [u8]) -> Result<Request<'a>, Fail> {
        if b.len() < NDMSG {
            return Err(says(EINVAL, "Invalid header length"));
        }
        nlcheck::attributes(ty, false, b, NDMSG)?;
        let attrs = attrs(b, NDMSG);
        let get = |ty| attrs.iter().rfind(|a| a.0 == ty).map(|a| a.1);
        let (dst, lladdr) = (get(NDA_DST), get(NDA_LLADDR));
        Ok(Request {
            fam: b[0],
            dev: u32::from_le_bytes(b[4..8].try_into().unwrap()),
            state: u16::from_le_bytes([b[8], b[9]]),
            flags: b[10] as u32,
            attrs,
            dst,
            lladdr,
        })
    }

    fn get(&self, ty: u16) -> Option<&'a [u8]> {
        self.attrs.iter().rfind(|a| a.0 == ty).map(|a| a.1)
    }

    fn int(&self, ty: u16) -> Option<u32> {
        Some(u32::from_le_bytes(*self.get(ty)?.first_chunk()?))
    }

    fn byte(&self, ty: u16) -> Option<u8> {
        self.get(ty)?.first().copied()
    }

    fn link<'l>(&self, links: &'l [Link]) -> Result<Option<&'l Link>, Fail> {
        if self.dev == 0 {
            return Ok(None);
        }
        let l = links.iter().find(|l| l.index == self.dev);
        Ok(Some(l.ok_or(ENODEV)?))
    }

    fn key(&self, dst: &[u8]) -> Result<IpAddress, Fail> {
        if !matches!(self.fam, 2 | 10) {
            return Err(EAFNOSUPPORT.into());
        }
        address(self.fam, dst).ok_or(says(EINVAL, "Invalid network address"))
    }
}

const SIOCDARP: u32 = 0x8953;
const SIOCGARP: u32 = 0x8954;
const SIOCSARP: u32 = 0x8955;

const ATF_COM: u32 = 2;
const ATF_PERM: u32 = 4;
const ATF_PUBL: u32 = 8;
const ATF_NETMASK: u32 = 0x20;
const ATF_DONTPUB: u32 = 0x40;

/// arp_state_to_flags
fn atf(n: &Neighbor) -> u32 {
    match n.state {
        s if s & nud::PERMANENT != 0 => ATF_PERM | ATF_COM,
        s if s & nud::VALID != 0 => ATF_COM,
        _ => 0,
    }
}

/// ARPHRD_*
fn hardware(l: &Link) -> u16 {
    if is_lo(l) { 772 } else { 1 }
}

pub fn is_arp(cmd: u32) -> bool {
    matches!(cmd, SIOCDARP..=SIOCSARP)
}

/// SIOCSARP, SIOCGARP and SIOCDARP with a struct arpreq (arp_ioctl).
pub fn ioctl(ns: &NetNs, cmd: u32, arg: u64) -> KResult<u64> {
    use crate::task::cred::{CAP_NET_ADMIN, ns_capable};
    if cmd != SIOCGARP && !ns_capable(&ns.owner, CAP_NET_ADMIN) {
        return Err(EPERM);
    }
    let mut r: [u8; 68] = uaccess::read(arg)?;
    let short = |r: &[u8], o: usize| u16::from_le_bytes([r[o], r[o + 1]]);
    let flags = u32::from_le_bytes(r[32..36].try_into().unwrap());
    if short(&r, 0) != 2 {
        return Err(EPFNOSUPPORT);
    }
    if flags & ATF_PUBL == 0 && flags & (ATF_NETMASK | ATF_DONTPUB) != 0 {
        return Err(EINVAL);
    }
    let ip = Ipv4Addr::new(r[4], r[5], r[6], r[7]);
    let addr = IpAddress::Ipv4(ip);
    let name = &r[52..68];
    let name = &name[..name.iter().position(|&c| c == 0).unwrap_or(16)];
    let links = ns.links.lock().clone();
    let l = match name {
        [] => None,
        _ => Some(
            links
                .iter()
                .find(|l| l.name.as_bytes() == name)
                .ok_or(ENODEV)?,
        ),
    };
    if cmd == SIOCGARP {
        let l = l.ok_or(ENODEV)?;
        let n = ns.with(|s| s.known(is_lo(l)).get(&addr).cloned());
        let n = n.filter(|n| n.state & nud::NOARP == 0).ok_or(ENXIO)?;
        r[16..32].fill(0);
        r[16..18].copy_from_slice(&hardware(l).to_le_bytes());
        r[18..24].copy_from_slice(&n.lladdr.0);
        r[32..36].copy_from_slice(&atf(&n).to_le_bytes());
        uaccess::write_bytes(arg, &r)?;
        return Ok(0);
    }
    if flags & ATF_PUBL != 0 {
        let mask = match flags & ATF_NETMASK {
            0 => u32::MAX,
            _ => u32::from_le_bytes(r[40..44].try_into().unwrap()),
        };
        // A mask of 0 is for all: conf/DEV/proxy_arp.
        if mask != u32::MAX {
            return Err(if mask == 0 { ENXIO } else { EINVAL });
        }
        let dev = l.map_or(0, |l| l.index);
        if cmd == SIOCDARP {
            ns.proxy_delete(addr, dev)?;
        } else {
            ns.proxy_add(Proxy {
                addr,
                dev,
                flags: 0,
                permanent: false,
                protocol: 0,
            })?;
        }
        return Ok(0);
    }
    let l = match l {
        Some(l) => l,
        // The one on the way there.
        None => {
            let oif = ns.route(ip, 0)?.oif;
            links.iter().find(|l| l.index == oif).ok_or(EINVAL)?
        }
    };
    let kind = short(&r, 16);
    if flags & ATF_COM != 0 && kind != 0 && kind != hardware(l) {
        return Err(EINVAL);
    }
    if cmd == SIOCDARP {
        ns.arp_forget(l, addr)?;
        return Ok(0);
    }
    let permanent = flags & ATF_PERM != 0;
    let known = permanent || flags & ATF_COM != 0;
    ns.arp_set(
        l,
        Change {
            addr,
            lladdr: known.then(|| EthernetAddress(r[18..24].try_into().unwrap())),
            state: if permanent {
                nud::PERMANENT
            } else {
                nud::STALE
            },
            how: Update {
                admin: true,
                replace: true,
                ..Update::default()
            },
        },
    )?;
    Ok(0)
}

/// /proc/net/arp (arp_seq_show)
pub fn proc_net(ns: &NetNs) -> String {
    let mut out = String::from(
        "IP address       HW type     Flags       HW address            Mask     Device\n",
    );
    let links = ns.links.lock().clone();
    let mut row = |ip: &IpAddress, hw: u16, flags: u32, mac: &EthernetAddress, dev: &str| {
        let ip = alloc::format!("{ip}");
        let mac = mac.0.map(|b| alloc::format!("{b:02x}")).join(":");
        let _ = writeln!(
            out,
            "{ip:<16} 0x{hw:<10x}0x{flags:<10x}{mac:<17}     *        {dev}"
        );
    };
    ns.with(|s| {
        for l in &links {
            for n in s.known(is_lo(l)).iter() {
                if family(&n.addr) == 2 && n.state & !nud::NOARP != 0 {
                    row(&n.addr, hardware(l), atf(n), &n.lladdr, l.name);
                }
            }
        }
        for p in s.others.proxies.iter().filter(|p| family(&p.addr) == 2) {
            let l = links.iter().find(|l| l.index == p.dev);
            let (hw, dev) = l.map_or((0, "*"), |l| (hardware(l), l.name));
            let none = EthernetAddress([0; 6]);
            row(&p.addr, hw, ATF_PUBL | ATF_PERM, &none, dev);
        }
    });
    out
}

/// SKB_TRUESIZE(ETH_FRAME_LEN): what unres_qlen counts in unres_qlen_bytes.
const FRAME: i64 = 2090;

/// The setting that `key` is another view of, and how much of that one is.
fn twin(fam: &str, key: &str) -> Option<(&'static str, i64)> {
    Some(match key {
        "base_reachable_time" => ("base_reachable_time_ms", 1000),
        "retrans_time" => ("retrans_time_ms", if fam == "ipv4" { 10 } else { 1 }),
        "unres_qlen" => ("unres_qlen_bytes", FRAME),
        _ => return None,
    })
}

const VIEWS: [&str; 3] = ["base_reachable_time", "retrans_time", "unres_qlen"];

/// Set `FAM/neigh/DEV/KEY` to `v` (neigh_proc_update). `spread`: the default
/// goes to the interfaces that have no value of their own, which all are
/// given with their first address (neigh_parms_data_state_setall).
pub fn set_conf(ns: &NetNs, fam: &str, dev: &str, key: &str, v: i64, spread: bool) {
    // What the stack gets is what was stored last.
    let _order = ns.conf_order.lock();
    let (key, v) = match twin(fam, key) {
        Some((of, n)) => (of, v.saturating_mul(n)),
        None => (key, v),
    };
    let id = |dev: &str| alloc::format!("{fam}/neigh/{dev}/{key}");
    let mut to = alloc::vec![String::from(dev)];
    if dev != "default" {
        ns.neigh_own.lock().insert(id(dev));
    } else if spread && !key.starts_with("gc_thresh") && key != "gc_interval" {
        let v4 = fam == "ipv4";
        let links = ns.links.lock();
        let bare = links
            .iter()
            .filter(|l| !l.addrs.iter().any(|a| a.v4().is_some() == v4));
        to.extend(bare.map(|l| String::from(l.name)));
        drop(links);
        let own = ns.neigh_own.lock();
        to.retain(|d| !own.contains(&id(d)));
    }
    let view = VIEWS
        .iter()
        .find_map(|k| twin(fam, k).filter(|t| t.0 == key).map(|t| (k, t.1)));
    {
        let mut m = ns.sysctl.lock();
        for d in &to {
            m.insert(id(d), alloc::format!("{v}"));
            if let Some((k, n)) = view {
                let k = alloc::format!("{fam}/neigh/{d}/{k}");
                m.insert(k, alloc::format!("{}", v / n));
            }
        }
    }
    ns.apply_conf();
}

const FAMILIES: [(&str, u8, &str); 2] = [("ipv4", 2, "arp_cache"), ("ipv6", 10, "ndisc_cache")];

impl NetNs {
    /// Give the stack the settings as they are now.
    fn apply_conf(&self) {
        use crate::fs::procfs::neigh_conf;
        let links = self.links.lock().clone();
        for l in &links {
            let of = |fam: &str| {
                let get = |dev: &str, key: &str| neigh_conf(self, fam, dev, key).max(0) as u64;
                let ms = |dev, key, n| {
                    let v = get(dev, key).saturating_mul(n).min(i32::MAX as u64);
                    smoltcp::time::Duration::from_millis(v)
                };
                let count = |key| get(l.name, key).min(u32::MAX as u64) as u32;
                let limit = |key| get("default", key) as usize;
                let p = Params {
                    reachable: ms(l.name, "base_reachable_time_ms", 1),
                    delay: ms(l.name, "delay_first_probe_time", 1000),
                    retrans: ms(l.name, "retrans_time_ms", 1),
                    locktime: ms(l.name, "locktime", 10),
                    stale: ms(l.name, "gc_stale_time", 1000),
                    interval: ms("default", "interval_probe_time_ms", 1),
                    gc: ms("default", "base_reachable_time_ms", 1) / 2,
                    ucast: count("ucast_solicit"),
                    app: count("app_solicit"),
                    mcast: count("mcast_solicit"),
                    mcast_again: count("mcast_resolicit"),
                    limits: ["gc_thresh1", "gc_thresh2", "gc_thresh3"].map(limit),
                };
                (p, get(l.name, "unres_qlen_bytes") as usize)
            };
            let [a, b] = FAMILIES.map(|f| of(f.0));
            self.with(|s| {
                s.known(is_lo(l)).set_params([a.0, b.0]);
                if !is_lo(l) {
                    s.dev.tx.unres = [a.1, b.1];
                }
            });
        }
    }

    /// The settings of `dev` as attributes (neightbl_fill_parms). `link`: its
    /// index, and how many neighbours have them.
    fn conf_attrs(&self, fam: &str, dev: &str, link: Option<(u32, u32)>) -> Vec<u8> {
        use crate::fs::procfs::neigh_conf;
        let get = |key: &str| neigh_conf(self, fam, dev, key);
        let mut b = Vec::new();
        if let Some((i, _)) = link {
            attr(&mut b, 1, &i.to_le_bytes());
        }
        let refs = 1 + link.map_or(0, |l| l.1);
        attr(&mut b, 2, &refs.to_le_bytes()); // NDTPA_REFCNT
        let base = get("base_reachable_time_ms");
        for (ty, key) in [
            (16, "unres_qlen_bytes"),
            (8, "unres_qlen"),
            (14, "proxy_qlen"),
            (9, "app_solicit"),
            (10, "ucast_solicit"),
            (11, "mcast_solicit"),
            (17, "mcast_resolicit"),
        ] {
            attr(&mut b, ty, &(get(key) as u32).to_le_bytes());
        }
        // What it is now is random; about this.
        attr(&mut b, 3, &(base as u64).to_le_bytes());
        for (ty, key, n) in TIMES {
            let v = get(key).saturating_mul(n) as u64;
            attr(&mut b, ty, &v.to_le_bytes());
        }
        b
    }

    /// neightbl_dump_info
    pub(super) fn neigh_tables(
        &self,
        h: &Hdr,
        b: &[u8],
        strict: bool,
        links: &[Link],
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), Fail> {
        use crate::fs::procfs::neigh_conf;
        const NEW: u16 = 64;
        if strict {
            // neightbl_valid_dump_info
            let bad = |m| Err(says(EINVAL, m));
            if b.len() < 4 {
                return bad("Invalid header for neighbor table dump request");
            }
            if b[1..4].iter().any(|&x| x != 0) {
                return bad("Invalid values in header for neighbor table dump request");
            }
            if b.len() > 4 {
                return bad("Invalid data after header in neighbor table dump request");
            }
        }
        for (fam, af, name) in FAMILIES {
            if b[0] != 0 && b[0] != af {
                continue;
            }
            let head = || {
                let mut v = alloc::vec![af, 0, 0, 0];
                attr(&mut v, 1, &[name.as_bytes(), &[0]].concat());
                v
            };
            let get = |key| neigh_conf(self, fam, "default", key);
            let mut v = head();
            attr(&mut v, 8, &(get("gc_interval") as u64 * 1000).to_le_bytes());
            for (ty, key) in [(2, "gc_thresh1"), (3, "gc_thresh2"), (4, "gc_thresh3")] {
                attr(&mut v, ty, &(get(key) as u32).to_le_bytes());
            }
            // struct ndt_config
            let of = |n: &&Neighbor| family(&n.addr) == af;
            let count =
                self.with(|s| [false, true].map(|lo| s.known(lo).iter().filter(of).count()));
            let entries = count[0] + count[1];
            let key = if af == 2 { 4u16 } else { 16 };
            let mut config = [0u8; 32];
            config[..2].copy_from_slice(&key.to_le_bytes());
            let size = core::mem::size_of::<Neighbor>() as u16;
            config[2..4].copy_from_slice(&size.to_le_bytes());
            config[4..8].copy_from_slice(&(entries as u32).to_le_bytes());
            attr(&mut v, 5, &config);
            attr(&mut v, 7, &[0; 88]); // struct ndt_stats: not counted
            attr(&mut v, 6, &self.conf_attrs(fam, "default", None));
            out.push(netlink::msg(NEW, NLM_F_MULTI, h, &v));
            for l in links.iter().rev() {
                let mut v = head();
                attr(
                    &mut v,
                    6,
                    &self.conf_attrs(
                        fam,
                        l.name,
                        Some((l.index, count[is_lo(l) as usize] as u32)),
                    ),
                );
                out.push(netlink::msg(NEW, NLM_F_MULTI, h, &v));
            }
        }
        Ok(())
    }

    /// neightbl_set
    pub(super) fn neigh_table_set(&self, b: &[u8], links: &[Link]) -> Result<(), Fail> {
        if b.len() < 4 {
            return Err(says(EINVAL, "Invalid header length"));
        }
        let all = attrs(b, 4);
        let get = |ty: u16| all.iter().rfind(|a| a.0 == ty).map(|a| a.1);
        let name = get(1).ok_or(EINVAL)?;
        let name = &name[..name.iter().position(|&c| c == 0).unwrap_or(name.len())];
        let known = |f: &&(&str, u8, &str)| (b[0] == 0 || b[0] == f.1) && f.2.as_bytes() == name;
        let &(fam, ..) = FAMILIES.iter().find(known).ok_or(ENOENT)?;
        let int = |v: &[u8]| v.first_chunk().map(|v| u32::from_le_bytes(*v) as i64);
        let long = |v: &[u8]| {
            let v = u64::from_le_bytes(*v.first_chunk()?);
            Some(v.min(i32::MAX as u64) as i64)
        };
        // Everything is looked at before anything is set.
        let mut set: Vec<(&str, &str, i64)> = Vec::new();
        if let Some(p) = get(6) {
            let p = attrs(p, 0);
            let dev = p.iter().rfind(|a| a.0 == 1).and_then(|a| int(a.1));
            let dev = match dev {
                None | Some(0) => "default",
                Some(i) => {
                    let l = links.iter().find(|l| l.index as i64 == i);
                    l.ok_or(ENOENT)?.name
                }
            };
            for (ty, v) in p {
                let count = match ty {
                    8 => "unres_qlen",
                    16 => "unres_qlen_bytes",
                    14 => "proxy_qlen",
                    9 => "app_solicit",
                    10 => "ucast_solicit",
                    11 => "mcast_solicit",
                    17 => "mcast_resolicit",
                    _ => "",
                };
                if !count.is_empty() {
                    let v = int(v).ok_or(ERANGE)?.min(i32::MAX as i64);
                    // No more bytes than an int holds.
                    let most = i32::MAX as i64 / if ty == 8 { FRAME } else { 1 };
                    set.push((dev, count, v.min(most)));
                } else if let Some(&(_, key, n)) = TIMES.iter().find(|t| t.0 == ty) {
                    set.push((dev, key, long(v).ok_or(ERANGE)? / n));
                }
            }
        }
        for (ty, key) in [(2, "gc_thresh1"), (3, "gc_thresh2"), (4, "gc_thresh3")] {
            if let Some(v) = get(ty) {
                let v = int(v).ok_or(ERANGE)?;
                set.push(("default", key, v.min(i32::MAX as i64)));
            }
        }
        if let Some(v) = get(8) {
            set.push(("default", "gc_interval", long(v).ok_or(ERANGE)? / 1000));
        }
        if set.iter().any(|s| s.1.starts_with("interval") && s.2 == 0) {
            return Err(ERANGE.into());
        }
        // The table itself is the initial namespace's.
        let ours = core::ptr::eq(self, &*super::init_ns());
        let of_table = |key: &str| key.starts_with("gc_thresh") || key == "gc_interval";
        for (dev, key, v) in set {
            if of_table(key) && !ours {
                return Err(ENOENT.into());
            }
            set_conf(self, fam, dev, key, v, false);
        }
        Ok(())
    }
}

/// The times among NDTPA_*, in ms: the setting, and what one of it is.
const TIMES: [(u16, &str, i64); 8] = [
    (4, "base_reachable_time_ms", 1),
    (6, "gc_stale_time", 1000),
    (7, "delay_first_probe_time", 1000),
    (5, "retrans_time_ms", 1),
    (12, "anycast_delay", 10),
    (13, "proxy_delay", 10),
    (15, "locktime", 10),
    (19, "interval_probe_time_ms", 1),
];
