//! ICMP datagram ("ping") sockets: socket(AF_INET[6], SOCK_DGRAM,
//! IPPROTO_ICMP[V6]), as Linux net/ipv4/ping.c. Only echo requests may be
//! sent; the kernel sets their identifier to the socket's. Only echo replies
//! to that identifier (and to the bound address, if any) are received, ICMP
//! header included. IP_RECVTTL / IPV6_RECVHOPLIMIT give the hop limit as a
//! control message. Built on raw IP sockets of the stack, so the source
//! address and the received destination and hop limit are ours to see.
use super::NetNs;
use super::cmsg::{Got, SendCtl, Told};
use super::icmperr::{Errors, MSG_ERRQUEUE, Sends};
use super::mcast::Mc;
use super::rules::{Flow, bits};
use super::socket::{
    Ancillary, MSG_DONTWAIT, MSG_PEEK, MSG_TRUNC, SockAddr, SocketOps, int_opt, wait,
};
use super::sockopt::Header;
use crate::errno::*;
use crate::fs::*;
use crate::sync::SpinLock;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};
use smoltcp::iface::SocketHandle;
use smoltcp::socket::raw;
use smoltcp::wire::{IpAddress, IpEndpoint, IpProtocol, IpVersion};

const ECHO_REQUEST: u8 = 8;
const ECHO_REPLY: u8 = 0;
const ECHO_REQUEST6: u8 = 128;
const ECHO_REPLY6: u8 = 129;

/// Identifiers in use, with their socket counts: (namespace, IPv6,
/// identifier). Autobind avoids them; an explicit bind may share one, as
/// Linux allows.
/// When each ping socket took its identifier, in order (ping_get_port).
static HASHED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

static IDENTS: SpinLock<BTreeMap<(u64, bool, u16), u32>> = SpinLock::new(BTreeMap::new());

type Reply = (Vec<u8>, Got);

/// Every ping socket, for /proc/net/icmp and icmp6.
static ALL: SpinLock<Vec<alloc::sync::Weak<IcmpSocket>>> = SpinLock::new(Vec::new());

/// /proc/net/icmp or icmp6 (ping_seq_show): the sockets bound to an
/// identifier, as udp's lines with the identifier for the port and its
/// hash bucket for the slot. The receive queue counts the replies' bytes,
/// not their buffers' size.
pub fn proc_net(ns: &NetNs, v6: bool) -> alloc::string::String {
    use super::procnet::{hex, pad};
    use core::fmt::Write;
    // Dropped once the list is free: the last reference may be among them.
    let all: Vec<Arc<IcmpSocket>> = ALL.lock().iter().filter_map(|w| w.upgrade()).collect();
    let mut out = alloc::string::String::from(if v6 {
        "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"
    } else {
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"
    });
    let width = if v6 { 0 } else { 127 };
    pad(&mut out, width);
    for s in all.iter().filter(|s| s.v6 == v6 && s.ns.id == ns.id) {
        let (ident, local, remote, port) = {
            let st = s.st.lock();
            if st.handle.is_none() {
                continue;
            }
            let local = st.bound.or(st.local).unwrap_or(s.any());
            (st.ident, local, st.remote, st.port)
        };
        // Replies that came, read or not (sk_rmem_alloc).
        let _ = s.next(true);
        let rx: usize = s.pending.lock().iter().map(|r| r.0.len()).sum();
        let _ = write!(
            out,
            "{:5}: {}:{:04X} {}:{:04X} {:02X} {:08X}:{:08X} 00:00000000 00000000 {:5} {:8} {} 2 0000000000000000 0",
            // The hash bucket (ping_hashfn, PING_HTABLE_MASK).
            ident & 63,
            hex(local, v6),
            ident,
            hex(remote.unwrap_or(s.any()), v6),
            port,
            if remote.is_some() { 1 } else { 7 },
            0,
            rx,
            crate::userns::munge(s.timeouts.opts.owner().0, false),
            0,
            s.ino,
        );
        pad(&mut out, width);
    }
    drop(all);
    out
}

/// The ping sockets of a namespace, of both families, bound or not: for
/// sockstat's "sockets: used".
pub fn count(ns: &NetNs) -> usize {
    let all: Vec<Arc<IcmpSocket>> = ALL.lock().iter().filter_map(|w| w.upgrade()).collect();
    let n = all.iter().filter(|s| s.ns.id == ns.id).count();
    drop(all);
    n
}

/// The ping sockets of a namespace bound to an identifier
/// (sock_prot_inuse_get of ping_prot or pingv6_prot).
pub fn inuse(ns: &NetNs, v6: bool) -> usize {
    let all: Vec<Arc<IcmpSocket>> = ALL.lock().iter().filter_map(|w| w.upgrade()).collect();
    let n = all
        .iter()
        .filter(|s| s.v6 == v6 && s.ns.id == ns.id && s.st.lock().handle.is_some())
        .count();
    drop(all);
    n
}

#[derive(Default)]
struct St {
    handle: Option<SocketHandle>,
    ident: u16,
    bound: Option<IpAddress>,
    remote: Option<IpAddress>,
    /// The port given with it: only told.
    port: u16,
    /// The identifier was given to bind (SOCK_BINDPORT_LOCK): a disconnect
    /// keeps it.
    ident_given: bool,
    /// The source since a connect.
    local: Option<IpAddress>,
    head: Header,
}

pub struct IcmpSocket {
    /// Counted in /proc/slabinfo's sock_inode_cache.
    _live: super::SockLive,
    timeouts: super::timeout::Timeouts,
    v6: bool,
    ns: Arc<NetNs>,
    ino: u64,
    st: SpinLock<St>,
    /// Its IPv6 groups and options for them.
    mc: Arc<Mc>,
    /// Echo replies taken from the stack, not yet read: ICMP message,
    /// source, hop limit.
    pending: SpinLock<VecDeque<Reply>>,
    told: Told,
    filter: super::filter::SockFilter,
    lo: super::LoHolds,
    errors: Arc<Errors>,
}

impl IcmpSocket {
    /// What the route of a packet to `dest` depends on.
    fn flow(&self, st: &St, dest: IpAddress, oif: u32) -> Flow {
        let src = (st.bound)
            .filter(|&b| !self.ns.is_broadcast(b))
            .or(st.local);
        Flow {
            src: src.map_or(0, bits),
            dst: bits(dest),
            oif,
            tos: st.head.tos,
            proto: if self.v6 { 58 } else { 1 },
            ..self.timeouts.opts.flow()
        }
    }

    pub fn new(v6: bool) -> Arc<IcmpSocket> {
        let timeouts = super::timeout::Timeouts::default();
        let errors = Arc::new(Errors::new(v6, &timeouts.opts));
        let ns = super::current();
        let s = Arc::new(IcmpSocket {
            _live: super::SockLive::new(),
            v6,
            mc: Mc::new(ns.id, false, v6, timeouts.opts.bound.clone(), &errors),
            timeouts,
            ns,
            ino: crate::fs::procfs_ino(),
            st: SpinLock::new(St::default()),
            pending: SpinLock::new(VecDeque::new()),
            told: Told::default(),
            filter: Default::default(),
            lo: Default::default(),
            errors,
        });
        let mut all = ALL.lock();
        all.retain(|w| w.strong_count() > 0);
        all.push(Arc::downgrade(&s));
        s
    }

    fn ip_of(&self, a: SockAddr) -> KResult<(IpAddress, u16)> {
        match (self.v6, a) {
            (false, SockAddr::Inet(ip, p)) => Ok((IpAddress::Ipv4(ip), p)),
            (true, SockAddr::Inet6(ip, p, _)) => Ok((IpAddress::Ipv6(ip), p)),
            _ => Err(EAFNOSUPPORT),
        }
    }

    fn any(&self) -> IpAddress {
        if self.v6 {
            IpAddress::Ipv6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddress::Ipv4(Ipv4Addr::UNSPECIFIED)
        }
    }

    /// The smoltcp socket, made and bound to an identifier on first use.
    fn handle(&self, st: &mut St) -> KResult<SocketHandle> {
        if let Some(h) = st.handle {
            return Ok(h);
        }
        {
            let mut ids = IDENTS.lock();
            let key = |i| (self.ns.id, self.v6, i);
            if st.ident == 0 {
                let mut tries = 0;
                st.ident = loop {
                    let i = super::ephemeral_port();
                    if !ids.contains_key(&key(i)) {
                        break i;
                    }
                    tries += 1;
                    if tries > 16384 {
                        return Err(EAGAIN);
                    }
                };
            }
            *ids.entry(key(st.ident)).or_insert(0) += 1;
        }
        self.errors.set_ident(st.ident);
        let w = Arc::downgrade(&self.errors);
        let (ver, proto) = if self.v6 {
            (IpVersion::Ipv6, IpProtocol::Icmpv6)
        } else {
            (IpVersion::Ipv4, IpProtocol::Icmp)
        };
        let h = self.ns.with(|s| {
            let buf = || {
                raw::PacketBuffer::new(vec![raw::PacketMetadata::EMPTY; 32], vec![0u8; 66 * 1024])
            };
            let who = (Sends::Pings, self.v6, w);
            s.raw_errors.insert(self.ino, who);
            let mut u = raw::Socket::new(Some(ver), Some(proto), buf(), buf());
            u.set_device(self.timeouts.opts.bound.clone());
            u.set_ping(Some(raw::Ping {
                ident: st.ident,
                bound: st.bound,
                since: HASHED.fetch_add(1, core::sync::atomic::Ordering::Relaxed),
            }));
            s.add_raw(u, &self.errors)
        });
        st.handle = Some(h);
        Ok(h)
    }

    /// Leave the identifier and drop the smoltcp socket (ping_unhash).
    fn unhash(&self, st: &mut St) {
        // What has come stays readable.
        self.pull(st, &mut self.pending.lock());
        let Some(h) = st.handle.take() else {
            return;
        };
        {
            let mut ids = IDENTS.lock();
            let key = (self.ns.id, self.v6, st.ident);
            if let Some(n) = ids.get_mut(&key) {
                *n -= 1;
                if *n == 0 {
                    ids.remove(&key);
                }
            }
        }
        st.ident = 0;
        self.ns.with(|s| {
            s.raw_errors.remove(&self.ino);
            s.sockets.remove(h);
        });
    }

    fn reply_type(&self) -> u8 {
        if self.v6 { ECHO_REPLY6 } else { ECHO_REPLY }
    }

    /// Take (or with `peek`, look at) the next echo reply to our identifier
    /// and bound address. Anything else (our own requests looped back,
    /// other sockets' replies) is dropped.
    ///
    /// The socket's state is held throughout, so that its smoltcp socket
    /// can't go (a disconnect, `unhash`) while it is read; replies already
    /// taken are served with no identifier too, as Linux keeps its queue.
    fn next(&self, peek: bool) -> Option<Reply> {
        let st = self.st.lock();
        let mut q = self.pending.lock();
        if q.is_empty() {
            self.pull(&st, &mut q);
        }
        if peek {
            q.front().cloned()
        } else {
            q.pop_front()
        }
    }

    /// Move the echo replies waiting in the smoltcp socket, if any, to `q`.
    fn pull(&self, st: &St, q: &mut VecDeque<Reply>) {
        let want = self.reply_type();
        let (ident, bound) = (st.ident, st.bound);
        let Some(h) = st.handle else {
            return;
        };
        {
            let mut got = Vec::new();
            self.ns.with(|s| {
                let u = s.sockets.get_mut::<raw::Socket>(h);
                while let Ok((b, _)) = u.recv_by() {
                    let Some((src, dst, _, icmp)) = parse_ip(b) else {
                        continue;
                    };
                    let id = icmp.get(4..6).map(|x| u16::from_be_bytes([x[0], x[1]]));
                    // Raw sockets see packets before smoltcp validates the
                    // ICMP message: check it here (code 0, checksum).
                    if icmp.len() >= 8
                        && icmp[0] == want
                        && icmp[1] == 0
                        && id == Some(ident)
                        && bound.is_none_or(|a| a == dst)
                        && icmp_valid(src, dst, icmp)
                    {
                        if !self.v6 {
                            super::bump(&self.ns.stats.icmp_in_echorep);
                        }
                        // The filter sees the ICMP message.
                        let p = super::filter::Packet {
                            data: icmp,
                            net: &b[..b.len() - icmp.len()],
                            protocol: if self.v6 { 0x86dd } else { 0x0800 },
                            dev: Some(super::filter::dev_for(src, dst)),
                        };
                        if let Some(k) = self.filter.accept(&p, 1) {
                            got.push((icmp[..k].to_vec(), b.to_vec()));
                        }
                    }
                }
            });
            for (data, packet) in got {
                let Some(mut g) = Got::of(&packet, 0) else {
                    continue;
                };
                // IPv6's is the address's interface, IPv4's the one it came
                // by, and it has no address of ours for IP_PKTINFO.
                g.ifindex = match self.v6 {
                    true => self.ns.owner(g.dst).unwrap_or(1),
                    false => self.ns.iif(self.ns.is_local(g.src)),
                };
                g.sum = Some(sum32(&data));
                // At most a receive buffer's worth waits (sock_queue_rcv_skb
                // drops past sk_rcvbuf), counted here in bytes of replies.
                let queued: usize = q.iter().map(|r| r.0.len()).sum();
                if queued + data.len() > self.timeouts.opts.rcvbuf() {
                    continue;
                }
                q.push_back((data, g));
            }
        }
    }
}

/// An IP packet's (source, destination, hop limit, payload).
pub(crate) fn parse_ip(b: &[u8]) -> Option<(IpAddress, IpAddress, u8, &[u8])> {
    match b.first()? >> 4 {
        4 => {
            let ihl = ((b[0] & 15) as usize) * 4;
            if b.len() < ihl.max(20) {
                return None;
            }
            let a = |o: usize| IpAddress::Ipv4(Ipv4Addr::new(b[o], b[o + 1], b[o + 2], b[o + 3]));
            Some((a(12), a(16), b[8], &b[ihl..]))
        }
        6 if b.len() >= 40 => {
            let a = |o: usize| {
                IpAddress::Ipv6(Ipv6Addr::from(<[u8; 16]>::try_from(&b[o..o + 16]).unwrap()))
            };
            Some((a(8), a(24), b[7], &b[40..]))
        }
        _ => None,
    }
}

/// Whether ICMP message `icmp` from `src` to `dst` has a correct checksum
/// (over the pseudo-header too for ICMPv6).
fn icmp_valid(src: IpAddress, dst: IpAddress, icmp: &[u8]) -> bool {
    match (src, dst) {
        (IpAddress::Ipv4(_), IpAddress::Ipv4(_)) => checksum(&[icmp]) == 0,
        (IpAddress::Ipv6(s), IpAddress::Ipv6(d)) => {
            let len = (icmp.len() as u32).to_be_bytes();
            checksum(&[&s.octets(), &d.octets(), &len, &[0, 0, 0, 58], icmp]) == 0
        }
        _ => false,
    }
}

/// The sum of `b`'s 32-bit words (csum_partial).
fn sum32(b: &[u8]) -> u32 {
    let mut sum: u64 = 0;
    for c in b.chunks(4) {
        let mut w = [0; 4];
        w[..c.len()].copy_from_slice(c);
        sum += u32::from_ne_bytes(w) as u64;
    }
    while sum >> 32 != 0 {
        sum = (sum & 0xffff_ffff) + (sum >> 32);
    }
    sum as u32
}

/// The Internet checksum of `parts`, concatenated.
pub(crate) fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    for p in parts {
        for c in p.chunks(2) {
            sum += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// An IP packet from `src` to `dst` carrying ICMP message `icmp` (its
/// checksum filled in here).
pub(crate) fn packet(src: IpAddress, dst: IpAddress, head: Header, icmp: &mut [u8]) -> Vec<u8> {
    icmp[2..4].fill(0);
    let mut p = Vec::with_capacity(40 + icmp.len());
    match (src, dst) {
        (IpAddress::Ipv4(s), IpAddress::Ipv4(d)) => {
            let c = checksum(&[icmp]);
            icmp[2..4].copy_from_slice(&c.to_be_bytes());
            p.extend_from_slice(&[0x45, head.tos]);
            p.extend_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
            p.extend_from_slice(&[0, 0, 0x40, 0, head.ttl, 1, 0, 0]);
            p.extend_from_slice(&s.octets());
            p.extend_from_slice(&d.octets());
            let c = checksum(&[&p]);
            p[10..12].copy_from_slice(&c.to_be_bytes());
        }
        (IpAddress::Ipv6(s), IpAddress::Ipv6(d)) => {
            let len = (icmp.len() as u32).to_be_bytes();
            let c = checksum(&[&s.octets(), &d.octets(), &len, &[0, 0, 0, 58], icmp]);
            icmp[2..4].copy_from_slice(&c.to_be_bytes());
            p.extend_from_slice(&[0x60 | head.tos >> 4, head.tos << 4, 0, 0]);
            p.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
            p.extend_from_slice(&[58, head.ttl]);
            p.extend_from_slice(&s.octets());
            p.extend_from_slice(&d.octets());
        }
        _ => unreachable!("mixed address families"),
    }
    p.extend_from_slice(icmp);
    p
}

impl Drop for IcmpSocket {
    fn drop(&mut self) {
        let st = self.st.get_mut();
        if st.handle.is_some() {
            let mut ids = IDENTS.lock();
            let key = (self.ns.id, self.v6, st.ident);
            if let Some(n) = ids.get_mut(&key) {
                *n -= 1;
                if *n == 0 {
                    ids.remove(&key);
                }
            }
        }
        let h = st.handle.take();
        let held = self.lo.drain();
        if h.is_some() || !held.is_empty() {
            self.ns.with(|s| {
                if let Some(h) = h {
                    s.raw_errors.remove(&self.ino);
                    s.sockets.remove(h);
                }
                held.into_iter().for_each(|a| s.release_lo(a));
            });
        }
    }
}

impl SocketOps for IcmpSocket {
    fn timeouts(&self) -> &super::timeout::Timeouts {
        &self.timeouts
    }
    fn netns(&self) -> Arc<NetNs> {
        self.ns.clone()
    }
    fn bind(&self, addr: SockAddr) -> KResult<()> {
        let given = addr.clone();
        let (ip, ident) = self.ip_of(addr)?;
        // ping_check_bind_addr; the device is set even if bound already.
        let scope = super::scope::scope_of(&given);
        if let IpAddress::Ipv6(a) = ip
            && !a.is_unspecified()
        {
            if a.is_multicast() || scope == 0 && super::scope::needs_scope(a) {
                return Err(EINVAL);
            }
            let dev = if scope != 0 {
                scope
            } else {
                self.timeouts.opts.dev()
            };
            self.ns.check_own6(a, dev)?;
        }
        if !ip.is_unspecified() && !self.ns.is_local(ip) {
            return Err(EADDRNOTAVAIL);
        }
        if scope != 0 {
            self.timeouts.opts.set_dev(scope);
        }
        self.lo.take(&self.ns, ip)?;
        let mut st = self.st.lock();
        if st.handle.is_some() || st.ident != 0 {
            return Err(EINVAL);
        }
        st.ident = ident;
        st.ident_given = ident != 0;
        self.handle(&mut st)?;
        st.bound = (!ip.is_unspecified()).then_some(ip);
        if let (Some(h), Some(b)) = (st.handle, st.bound) {
            self.ns.with(|s| {
                let u = s.sockets.get_mut::<raw::Socket>(h);
                u.set_ping(u.ping().map(|p| raw::Ping {
                    bound: Some(b),
                    ..p
                }));
            });
        }
        self.errors.set_ends(st.bound, None);
        Ok(())
    }
    fn connect(&self, addr: SockAddr, _nb: bool) -> KResult<()> {
        if let SockAddr::Unspec = addr {
            self.timeouts.opts.set_dev(0);
            let mut st = self.st.lock();
            (st.remote, st.local, st.port) = (None, None, 0);
            self.errors.set_ends(st.bound, None);
            // __udp_disconnect: an identifier that wasn't given to bind is
            // given back; the next send takes another.
            if !st.ident_given {
                self.unhash(&mut st);
            }
            return Ok(());
        }
        if self.v6 {
            // ip6_datagram_connect
            let group = self.mc.st.lock().oif6;
            self.timeouts.opts.take_scope(&addr, true, group)?;
        }
        let (ip, port) = self.ip_of(addr)?;
        let ip = super::scope::or_loopback(ip);
        // Kept until a disconnect.
        let mut local = None;
        if !self.v6 {
            // To a group: from IP_MULTICAST_IF's interface and address.
            let (mut oif, mut via) = (self.timeouts.opts.dev(), None);
            if ip.is_multicast() {
                let m = self.mc.st.lock();
                oif = if oif != 0 { oif } else { m.ifindex };
                via = Some(m.ifaddr).filter(|a| !a.is_unspecified());
            }
            let st = self.st.lock();
            let mut flow = self.flow(&st, ip, oif);
            if let (Some(a), 0) = (via, flow.src) {
                flow.src = bits(a.into());
            }
            let hit = self.ns.route_of(&flow)?;
            if self.ns.is_broadcast(ip) && !self.timeouts.opts.on(super::sockopt::BROADCAST) {
                return Err(EACCES);
            }
            if st.bound.is_none() && st.local.is_none() {
                local = via.or(hit.src).map(IpAddress::Ipv4);
            }
        }
        if let IpAddress::Ipv6(_) = ip {
            let dev = self.timeouts.opts.dev();
            let st = self.st.lock();
            let f = self.flow(&st, ip, dev);
            match st.bound.or(st.local) {
                Some(_) => _ = self.ns.way6(&f)?,
                None => local = Some(self.ns.source6(&f)?),
            }
        }
        self.lo.take(&self.ns, ip)?;
        let mut st = self.st.lock();
        self.handle(&mut st)?;
        st.local = st.local.or(local);
        (st.remote, st.port) = (Some(ip), port);
        let peer = IpEndpoint::new(ip, port);
        self.errors.set_ends(st.bound.or(st.local), Some(peer));
        Ok(())
    }
    fn listen(&self, _b: usize) -> KResult<()> {
        Err(EOPNOTSUPP)
    }
    fn accept(&self, _nb: bool) -> KResult<(Arc<dyn Node>, SockAddr)> {
        Err(EOPNOTSUPP)
    }
    fn sendto(&self, buf: &[u8], flags: u32, to: Option<SockAddr>, nb: bool) -> KResult<usize> {
        self.sendmsg(buf, flags, to, nb, Ancillary::default())
    }
    fn sendmsg(
        &self,
        buf: &[u8],
        flags: u32,
        to: Option<SockAddr>,
        nb: bool,
        anc: Ancillary,
    ) -> KResult<usize> {
        if !anc.fds.is_empty() {
            return Err(EINVAL);
        }
        let nb = nb || flags & MSG_DONTWAIT != 0;
        let mut oif = 0;
        let dest = match to {
            Some(a) => {
                oif = super::scope::scope_of(&a);
                self.ip_of(a)?.0
            }
            None => self.st.lock().remote.ok_or(EDESTADDRREQ)?,
        };
        self.lo.take(&self.ns, dest)?;
        let dest = super::scope::or_loopback(dest);
        let req = if self.v6 { ECHO_REQUEST6 } else { ECHO_REQUEST };
        if buf.len() < 8 || buf[0] != req || buf[1] != 0 {
            return Err(EINVAL);
        }
        if buf.len() > 65535 {
            return Err(EMSGSIZE);
        }
        if oif == 0 {
            oif = self.timeouts.opts.dev();
        }
        if let IpAddress::Ipv6(a) = dest {
            if oif == 0 && a.is_multicast() {
                oif = self.mc.st.lock().oif6;
            }
            if oif == 0 && super::scope::needs_scope(a) {
                return Err(EINVAL);
            }
        }
        let head = self.st.lock().head;
        let mut ctl = SendCtl::new(head, oif, self.timeouts.opts.sent());
        ctl.read(&self.ns, self.v6, &anc.extra)?;
        if self.v6 {
            ctl.src = None; // Checked, but not used (ping_v6_sendmsg).
        }
        let mut via = None;
        if let IpAddress::Ipv4(g) = dest
            && g.is_multicast()
        {
            let m = self.mc.st.lock();
            ctl.oif = if ctl.oif != 0 { ctl.oif } else { m.ifindex };
            ctl.ttl = if ctl.mc_ttl { ctl.ttl } else { m.ttl };
            via = Some(m.ifaddr).filter(|a| !a.is_unspecified());
        }
        oif = ctl.oif;
        let mut flow = self.flow(&self.st.lock(), dest, oif);
        (flow.tos, flow.mark) = (ctl.tos, ctl.sent.mark);
        if let Some(a) = ctl.src {
            self.lo.take(&self.ns, a)?;
            flow.src = bits(a);
        } else if let (Some(a), true) = (via, flow.src == 0 || ctl.any) {
            ctl.src = Some(a.into());
            flow.src = bits(a.into());
        }
        if ctl.any && ctl.src.is_none() {
            flow.src = 0;
        }
        if self.ns.is_broadcast(dest) && !self.timeouts.opts.on(super::sockopt::BROADCAST) {
            self.ns.routable(dest, &flow)?;
            return Err(EACCES);
        }
        self.ns.routable(dest, &flow)?;
        let (h, ident, bound) = {
            let mut st = self.st.lock();
            let h = self.handle(&mut st)?;
            (
                h,
                st.ident,
                ctl.src.or(st.bound.or(st.local).filter(|_| !ctl.any)),
            )
        };
        // The bound address, else the route's preferred source.
        let src = match (bound, dest) {
            (Some(a), _) => a,
            (None, IpAddress::Ipv6(_)) => self.ns.source6(&flow)?,
            _ => self.ns.route_of(&flow)?.source().into(),
        };
        // An IPv6 flow has the type and code for a port.
        let to = IpEndpoint::new(dest, (req as u16) << 8);
        let mtu = self.ns.path_mtu(dest, &flow);
        let dontfrag = ctl.dontfrag.unwrap_or_else(|| self.errors.dontfrag());
        self.errors.fits(to, buf.len(), mtu, dontfrag)?;
        if let Some(e) = self.errors.take() {
            return Err(e);
        }
        if self.ns.astray(dest, oif) {
            return Ok(buf.len());
        }
        let mut icmp = buf.to_vec();
        icmp[4..6].copy_from_slice(&ident.to_be_bytes());
        let (ttl, tos) = (ctl.ttl, ctl.tos);
        let mut head = Header { ttl, tos };
        if self.v6 && dest.is_multicast() && !ctl.mc_ttl {
            head.ttl = self.mc.st.lock().hops6;
        }
        let pkt = packet(src, dest, head, &mut icmp);
        let meta = super::rxmeta::raw_meta(&pkt, &flow, ctl.sent);
        let group = self.mc.group(&self.ns, dest, &flow)?;
        wait(self.timeouts.send.deadline(), || {
            // Held, so that a disconnect can't take the smoltcp socket away;
            // one taken while waiting drops the packet.
            // The identifier too: the slot may be ours again with another.
            let st = self.st.lock();
            if st.handle != Some(h) || st.ident != ident {
                return Some(Ok(buf.len()));
            }
            self.ns
                .with(|s| match super::mcast::send_raw(s, h, &pkt, meta, group) {
                    Ok(()) => {
                        if !self.v6 {
                            super::bump(&self.ns.stats.icmp_out_echo);
                        }
                        Some(Ok(buf.len()))
                    }
                    Err(raw::SendError::BufferFull) if nb => Some(Err(EAGAIN)),
                    Err(raw::SendError::BufferFull) => None,
                })
        })
    }
    fn recvfrom(&self, buf: &mut [u8], flags: u32, nb: bool) -> KResult<(usize, SockAddr, u32)> {
        let (n, a, f, _) = self.recvmsg(buf, flags, nb)?;
        Ok((n, a, f))
    }
    fn recvmsg(
        &self,
        buf: &mut [u8],
        flags: u32,
        nb: bool,
    ) -> KResult<(usize, SockAddr, u32, Ancillary)> {
        if flags & MSG_ERRQUEUE != 0 {
            return self.errors.read_plain(&self.ns, buf);
        }
        let nb = nb || flags & MSG_DONTWAIT != 0;
        // inet_recvmsg binds nothing: with no identifier yet, nothing comes
        // until a send or a connect takes one.
        let peek = flags & MSG_PEEK != 0;
        let (pkt, got) = wait(self.timeouts.recv.deadline(), || {
            if let Some(e) = self.errors.take() {
                return Some(Err(e));
            }
            match self.next(peek) {
                Some(p) => Some(Ok(p)),
                None if nb => Some(Err(EAGAIN)),
                None => None,
            }
        })?;
        let n = pkt.len().min(buf.len());
        buf[..n].copy_from_slice(&pkt[..n]);
        let mf = if pkt.len() > buf.len() { MSG_TRUNC } else { 0 };
        let ret = if flags & MSG_TRUNC != 0 { pkt.len() } else { n };
        let addr = match got.src {
            IpAddress::Ipv4(a) => SockAddr::Inet(a, 0),
            IpAddress::Ipv6(a) => self.ns.sender(SockAddr::Inet6(a, 0, 0)),
        };
        let anc = Ancillary {
            extra: self.told.tell(&got),
            ..Default::default()
        };
        Ok((ret, addr, mf, anc))
    }
    fn shutdown(&self, _how: u32) -> KResult<()> {
        Ok(())
    }
    fn sockname(&self) -> KResult<SockAddr> {
        let st = self.st.lock();
        let ip = st.bound.or(st.local).unwrap_or_else(|| self.any());
        Ok(match ip {
            IpAddress::Ipv4(a) => SockAddr::Inet(a, st.ident),
            IpAddress::Ipv6(a) => self.timeouts.opts.scoped(SockAddr::Inet6(a, st.ident, 0)),
        })
    }
    fn peername(&self) -> KResult<SockAddr> {
        let st = self.st.lock();
        match st.remote.ok_or(ENOTCONN)? {
            IpAddress::Ipv4(a) => Ok(SockAddr::Inet(a, st.port)),
            IpAddress::Ipv6(a) => Ok(self.timeouts.opts.scoped(SockAddr::Inet6(a, st.port, 0))),
        }
    }
    fn filter(&self) -> Option<&super::filter::SockFilter> {
        Some(&self.filter)
    }

    fn setsockopt(&self, level: i32, name: i32, v: &[u8]) -> KResult<()> {
        if !self.v6 && level == 0 && super::mcast::is_opt4(name) {
            return self.mc.set4(&self.ns, false, name, v);
        }
        if self.v6 && level == 41 && super::mcast::is_opt6(name) {
            return self.mc.set6(&self.ns, false, name, v);
        }
        if let Some(r) = self.told.set(level, name, v) {
            return r;
        }
        let mut st = self.st.lock();
        let was = st.head.tos;
        if let Some(r) = st.head.set(self.v6, level, name, v) {
            if !self.v6 && st.head.tos != was {
                self.timeouts.opts.tos_priority(st.head.tos);
            }
            return r;
        }
        match (level, name) {
            (0, _) | (41, _) => self.errors.set_option(level, name, v)?,
            (1, _) => {} // accepted, no effect
            _ => return Err(ENOPROTOOPT),
        }
        Ok(())
    }
    fn getsockopt(&self, level: i32, name: i32) -> KResult<Vec<u8>> {
        if !self.v6 && level == 0 && super::mcast::is_opt4(name) {
            return self.mc.get4(name);
        }
        if self.v6 && level == 41 && super::mcast::is_opt6(name) {
            return self.mc.get6(name);
        }
        if let Some(v) = self.told.get(level, name) {
            return Ok(int_opt(v));
        }
        let st = self.st.lock();
        if let Some(v) = st.head.get(self.v6, level, name) {
            return Ok(v);
        }
        if let Some(v) = self.errors.get_option(level, name) {
            return Ok(int_opt(v));
        }
        // IP_MTU and IPV6_MTU
        if matches!((level, name), (0, 14) | (41, 24)) && (level == 41) == self.v6 {
            let to = st.remote.ok_or(ENOTCONN)?;
            let flow = self.flow(&st, to, self.timeouts.opts.dev());
            return Ok(int_opt(self.ns.path_mtu(to, &flow) as i32));
        }
        Ok(match (level, name) {
            (1, 3) => int_opt(2),                                     // SO_TYPE: SOCK_DGRAM
            (1, 4) => int_opt(self.errors.take().map_or(0, |e| e.0)), // SO_ERROR
            (1, 7) | (1, 8) => int_opt(64 * 1024),
            (1, 38) => int_opt(if self.v6 { 58 } else { 1 }), // SO_PROTOCOL
            (1, 39) => int_opt(if self.v6 { 10 } else { 2 }), // SO_DOMAIN
            _ => int_opt(0),
        })
    }
}

impl Node for IcmpSocket {
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> KResult<()> {
        self.timeouts.opts.set_owner(uid, gid);
        Ok(())
    }
    fn stat(&self) -> Stat {
        let (uid, gid) = self.timeouts.opts.owner();
        Stat {
            dev: 8,
            ino: self.ino,
            mode: S_IFSOCK | 0o777,
            nlink: 1,
            uid,
            gid,
            ..Default::default()
        }
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn is_stream(&self) -> bool {
        true
    }
    fn read_at(&self, _off: u64, buf: &mut [u8], nb: bool) -> KResult<usize> {
        self.recvfrom(buf, 0, nb).map(|r| r.0)
    }
    fn write_at(&self, _off: u64, buf: &[u8], nb: bool) -> KResult<usize> {
        self.sendto(buf, 0, None, nb)
    }
    fn poll_heads(&self, f: &mut dyn FnMut(&crate::epoll::PollHead)) {
        f(&self.errors.head);
    }
    fn poll(&self) -> u16 {
        let readable = self.next(true).is_some();
        let err = if self.errors.any() { POLLERR } else { 0 };
        POLL_SEND | err | if readable { POLL_READ } else { 0 }
    }
    fn as_socket(&self) -> Option<&dyn SocketOps> {
        Some(self)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// In-kernel test (`test=icmp`): echo replies injected into the stack are
/// delivered only when their ICMP code and checksum are valid.
pub fn ktest() {
    let ns = super::init_ns();
    for v6 in [false, true] {
        let sock = IcmpSocket::new(v6);
        {
            let mut st = sock.st.lock();
            st.ident = 777;
            sock.handle(&mut st).unwrap();
        }
        let lo = if v6 {
            IpAddress::Ipv6(Ipv6Addr::LOCALHOST)
        } else {
            IpAddress::Ipv4(Ipv4Addr::LOCALHOST)
        };
        let reply = |code: u8, corrupt: bool| {
            let mut icmp = alloc::vec![if v6 { ECHO_REPLY6 } else { ECHO_REPLY }, code, 0, 0];
            icmp.extend_from_slice(&777u16.to_be_bytes());
            icmp.extend_from_slice(&[0, 1]);
            icmp.extend_from_slice(b"ktest");
            let mut p = packet(lo, lo, Header::default(), &mut icmp);
            if corrupt {
                let n = p.len();
                p[n - 1] ^= 0xff;
            }
            ns.with(|s| s.dev.inject_ip(&p));
            ns.with(|_| {}); // poll the stack
        };
        reply(0, true);
        assert!(
            sock.poll() & POLLIN == 0,
            "bad checksum delivered (v6={v6})"
        );
        reply(3, false);
        assert!(
            sock.poll() & POLLIN == 0,
            "nonzero code delivered (v6={v6})"
        );
        reply(0, false);
        assert!(
            sock.poll() & POLLIN != 0,
            "valid reply not delivered (v6={v6})"
        );
        let (m, got) = sock.next(false).unwrap();
        let from = got.src;
        assert!(from == lo && &m[8..] == b"ktest");
        assert!(sock.next(false).is_none());
    }
}
