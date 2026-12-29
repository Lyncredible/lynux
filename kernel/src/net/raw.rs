//! Raw IP sockets (raw(7)): socket(AF_INET[6], SOCK_RAW, protocol), with
//! CAP_NET_RAW. Every received packet of the protocol is copied to the
//! socket (to its bound address, from its connected peer): IPv4 with the
//! IP header, IPv6 without. Sending builds the IP header, unless
//! IP_HDRINCL (IPv4; implied by IPPROTO_RAW) has the caller supply it.
//! ICMP_FILTER, ICMP6_FILTER and IPV6_CHECKSUM as Linux.
use super::NetNs;
use super::cmsg::{Got, SendCtl, Told};
use super::filter::{Packet, SockFilter};
use super::icmp::{checksum, parse_ip};
use super::icmperr::{Errors, MSG_ERRQUEUE, Sends};
use super::mcast::Mc;
use super::mcast::Whole;
use super::rules::{Flow, bits};
use super::socket::{
    Ancillary, MSG_DONTWAIT, MSG_MORE, MSG_PEEK, MSG_TRUNC, SIOCINQ, SIOCOUTQ, SockAddr, SocketOps,
    int_opt, next_len, wait,
};
use super::sockopt::Header;
use crate::errno::*;
use crate::fs::*;
use crate::sync::SpinLock;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write;
use core::net::{Ipv4Addr, Ipv6Addr};
use core::sync::atomic::{AtomicU32, Ordering};
use smoltcp::iface::SocketHandle;
use smoltcp::socket::raw;
use smoltcp::wire::{IpAddress, IpEndpoint, IpProtocol, IpVersion};

const IPPROTO_ICMP: u8 = 1;
const IPPROTO_ICMPV6: u8 = 58;
const IPPROTO_RAW: u8 = 255;
const SOL_IP: i32 = 0;
const SOL_IPV6: i32 = 41;
const SOL_RAW: i32 = 255;
const SOL_ICMPV6: i32 = 58;
const IP_HDRINCL: i32 = 3;
const IPV6_HDRINCL: i32 = 36;
const MSG_OOB: u32 = 1;
const IPV6_CHECKSUM: i32 = 7;
const ICMP_FILTER: i32 = 1;
const ICMP6_FILTER: i32 = 1;
const RCVBUF: usize = 212992;

#[derive(Default)]
struct St {
    rx: Option<SocketHandle>,
    /// For sending packets of other protocols (IP_HDRINCL, IPPROTO_RAW).
    tx: Option<SocketHandle>,
    bound: Option<IpAddress>,
    /// The same as a source (inet_saddr): no group or broadcast address.
    saddr: Option<IpAddress>,
    remote: Option<IpAddress>,
    /// The port given with it: only told.
    port: u16,
    /// The source since a connect.
    local: Option<IpAddress>,
    hdrincl: bool,
    head: Header,
    icmp_filter: u32,
    icmp6_filter: [u32; 8],
    /// IPV6_CHECKSUM offset, or -1.
    csum_off: i32,
    /// Out of the protocol's table since a disconnect (__udp_disconnect,
    /// also by SOCK_DESTROY's raw_abort), for good: it receives nothing
    /// more, hears no ICMP errors and isn't listed.
    unhashed: bool,
}

/// A packet made of several sends (MSG_MORE): as the first said, but for
/// IPv4's addresses.
struct Corked {
    to: (IpAddress, u8),
    ctl: SendCtl,
    flow: Flow,
    data: Vec<u8>,
}

pub struct RawSocket {
    /// Counted in /proc/slabinfo's sock_inode_cache.
    _live: super::SockLive,
    timeouts: super::timeout::Timeouts,
    v6: bool,
    proto: u8,
    ns: Arc<NetNs>,
    ino: u64,
    st: SpinLock<St>,
    /// Its IPv6 groups and options for them.
    mc: Arc<Mc>,
    /// Packets taken from the stack that passed the socket's checks:
    /// the data as read, and what is known of them.
    pending: SpinLock<VecDeque<(Vec<u8>, Got)>>,
    told: Told,
    filter: SockFilter,
    drops: AtomicU32,
    lo: super::LoHolds,
    errors: Arc<Errors>,
    cork: SpinLock<Option<Corked>>,
}

/// Every raw socket, for /proc/net/raw.
static ALL: SpinLock<Vec<Weak<RawSocket>>> = SpinLock::new(Vec::new());

/// /proc/net/raw (or raw6) for namespace `ns`: Linux's format. The first
/// column is the protocol (Linux: a hash bucket); the address is hidden.
pub fn proc_net(ns: &NetNs, v6: bool) -> String {
    let socks = diag_socks(ns, v6);
    let mut out = String::from(if v6 {
        "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
    } else {
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
    });
    for s in &socks {
        s.pull();
        let rx: usize = s.pending.lock().iter().map(|(d, _)| d.len()).sum();
        let (bound, remote) = {
            let st = s.st.lock();
            (st.bound.or(st.local).unwrap_or_else(|| s.any()), st.remote)
        };
        let _ = writeln!(
            out,
            "{:w$}: {}:{:04X} {}:{:04X} {:02X} {:08X}:{:08X} 00:00000000 00000000 {:5} {:8} {} 2 {:016x} {}",
            s.proto,
            super::procnet::hex(bound, v6),
            s.proto,
            super::procnet::hex(remote.unwrap_or_else(|| s.any()), v6),
            0,
            if remote.is_some() { 1 } else { 7 },
            0,
            rx,
            crate::userns::munge(s.timeouts.opts.owner().0, false),
            0,
            s.ino,
            0,
            s.drops.load(Ordering::Relaxed),
            w = if v6 { 5 } else { 4 },
        );
    }
    out
}

/// The raw sockets of namespace `ns` that sock_diag lists (raw_diag).
pub fn diag_socks(ns: &NetNs, v6: bool) -> Vec<Arc<RawSocket>> {
    // Dropped once the list is free: the last reference may be among them.
    let all: Vec<Arc<RawSocket>> = ALL.lock().iter().filter_map(|w| w.upgrade()).collect();
    (all.into_iter())
        .filter(|s| s.ns.id == ns.id && s.v6 == v6 && !s.st.lock().unhashed)
        .collect()
}

/// The raw sockets of a namespace, hashed or not, of both families: for
/// sockstat's "sockets: used".
pub fn count(ns: &NetNs) -> usize {
    let all: Vec<Arc<RawSocket>> = ALL.lock().iter().filter_map(|w| w.upgrade()).collect();
    let n = all.iter().filter(|s| s.ns.id == ns.id).count();
    drop(all);
    n
}

fn smol_proto(p: u8) -> IpProtocol {
    IpProtocol::from(p)
}

impl RawSocket {
    /// What sock_diag tells of it: the protocol as its local port.
    pub fn diag(&self) -> super::sockdiag::Sock {
        self.pull();
        let rx: usize = self.pending.lock().iter().map(|(d, _)| d.len()).sum();
        let st = self.st.lock();
        super::sockdiag::Sock {
            v6: self.v6,
            stream: false,
            state: if st.remote.is_some() { 1 } else { 7 },
            local: IpEndpoint::new(
                st.bound.or(st.local).unwrap_or_else(|| self.any()),
                self.proto as u16,
            ),
            remote: IpEndpoint::new(st.remote.unwrap_or_else(|| self.any()), st.port),
            rq: rx as u32,
            wq: 0,
            uid: self.timeouts.opts.owner().0,
            ino: self.ino,
            shutdown: 0,
            fixed: false,
        }
    }

    pub fn diag_proto(&self) -> u8 {
        self.proto
    }

    /// SOCK_DESTROY (raw_abort): ECONNABORTED, disconnected, and out of
    /// the table.
    pub fn diag_abort(&self) {
        self.errors.put(crate::errno::ECONNABORTED);
        let _ = self.connect(SockAddr::Unspec, true);
        super::wake();
    }

    pub fn is_v4(&self) -> bool {
        !self.v6
    }

    /// IP_MSFILTER and MCAST_MSFILTER read, on an IPv4 socket (`Mc::filter`).
    pub fn mc_filter(&self, name: i32, val: &[u8]) -> Option<KResult<Vec<u8>>> {
        (!self.v6).then(|| self.mc.filter(&self.ns, name, val))
    }

    pub fn new(v6: bool, proto: u32) -> KResult<Arc<RawSocket>> {
        let ns = super::current();
        if !crate::task::cred::ns_capable(&ns.owner, crate::task::cred::CAP_NET_RAW) {
            return Err(EPERM);
        }
        if proto == 0 || proto > 255 {
            return Err(EPROTONOSUPPORT);
        }
        let proto = proto as u8;
        let timeouts = super::timeout::Timeouts::default();
        let errors = Arc::new(Errors::new(v6, &timeouts.opts));
        let mc = Mc::new(ns.id, false, v6, timeouts.opts.bound.clone(), &errors);
        let s = Arc::new(RawSocket {
            _live: super::SockLive::new(),
            timeouts,
            v6,
            proto,
            ns,
            ino: crate::fs::procfs_ino(),
            st: SpinLock::new(St {
                hdrincl: proto == IPPROTO_RAW,
                csum_off: if v6 && proto == IPPROTO_ICMPV6 { 2 } else { -1 },
                ..Default::default()
            }),
            mc,
            pending: SpinLock::new(VecDeque::new()),
            told: Told::default(),
            filter: SockFilter::default(),
            drops: AtomicU32::new(0),
            lo: Default::default(),
            errors,
            cork: SpinLock::new(None),
        });
        s.errors.set_header(proto == IPPROTO_RAW);
        let w = Arc::downgrade(&s.errors);
        s.ns.with(|k| k.raw_errors.insert(s.ino, (Sends::Raw(proto), v6, w)));
        // Receiving starts now.
        s.rx(&mut s.st.lock());
        let mut all = ALL.lock();
        all.retain(|w| w.strong_count() > 0);
        all.push(Arc::downgrade(&s));
        Ok(s)
    }

    fn version(&self) -> IpVersion {
        if self.v6 {
            IpVersion::Ipv6
        } else {
            IpVersion::Ipv4
        }
    }

    fn any(&self) -> IpAddress {
        if self.v6 {
            IpAddress::Ipv6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddress::Ipv4(Ipv4Addr::UNSPECIFIED)
        }
    }

    fn ip_of(&self, a: &SockAddr) -> KResult<IpAddress> {
        match (self.v6, a) {
            (false, SockAddr::Inet(ip, _)) => Ok(IpAddress::Ipv4(*ip)),
            (true, SockAddr::Inet6(ip, _, _)) => Ok(IpAddress::Ipv6(*ip)),
            _ => Err(EAFNOSUPPORT),
        }
    }

    fn new_handle(&self, proto: Option<IpProtocol>, rx: usize) -> SocketHandle {
        self.ns.with(|s| {
            let rxb = raw::PacketBuffer::new(
                vec![raw::PacketMetadata::EMPTY; rx.max(1)],
                vec![0u8; rx * 2048 + 1],
            );
            let txb =
                raw::PacketBuffer::new(vec![raw::PacketMetadata::EMPTY; 32], vec![0u8; 128 * 1024]);
            let mut u = raw::Socket::new(Some(self.version()), proto, rxb, txb);
            u.set_device(self.timeouts.opts.bound.clone());
            s.add_raw(u, &self.errors)
        })
    }

    /// Its addresses changed.
    fn set_ends(&self, st: &St) {
        let own = st.bound.or(st.local);
        let peer = st.remote.map(|r| IpEndpoint::new(r, st.port));
        self.errors.set_ends(own, peer);
        if let Some(h) = st.rx {
            self.ns.with(|s| {
                let u = s.sockets.get_mut::<raw::Socket>(h);
                u.set_ends(own, st.remote);
            });
        }
    }

    /// The receiving handle (IPPROTO_RAW receives protocol 255).
    fn rx(&self, st: &mut St) -> Option<SocketHandle> {
        if st.rx.is_none() && !st.unhashed {
            st.rx = Some(self.new_handle(Some(smol_proto(self.proto)), 64));
        }
        st.rx
    }

    /// A handle that sends packets of protocol `p`.
    fn tx(&self, st: &mut St, p: u8) -> SocketHandle {
        if p == self.proto
            && let Some(h) = self.rx(st)
        {
            return h;
        }
        if st.tx.is_none() {
            // Any protocol; what it receives is never read (one slot).
            let h = self.new_handle(None, 0);
            self.ns
                .with(|s| s.sockets.get_mut::<raw::Socket>(h).set_send_only());
            st.tx = Some(h);
        }
        st.tx.unwrap()
    }

    /// Move received packets that pass the socket's checks to `pending`.
    fn pull(&self) {
        let (h, bound, remote, icmpf, icmp6f) = {
            let mut st = self.st.lock();
            if st.unhashed {
                return;
            }
            let Some(h) = self.rx(&mut st) else { return };
            (
                h,
                st.bound.or(st.local),
                st.remote,
                st.icmp_filter,
                st.icmp6_filter,
            )
        };
        let mut got = Vec::new();
        self.ns.with(|s| {
            let u = s.sockets.get_mut::<raw::Socket>(h);
            while let Ok((b, by_lo)) = u.recv_by() {
                got.push((b.to_vec(), by_lo));
            }
        });
        if got.is_empty() {
            return;
        }
        let mut q = self.pending.lock();
        let mut bytes: usize = q.iter().map(|(d, _)| d.len()).sum();
        for (b, by_lo) in got {
            let Some((src, dst, _, payload)) = parse_ip(&b) else {
                continue;
            };
            // An IPv6 socket bound elsewhere hears groups still.
            let ifindex = self.ns.iif(by_lo);
            let hears = match (self.mc.hears(src, dst, ifindex), bound) {
                (Some(true), Some(a)) => self.v6 || a == dst,
                // An IPv6 one bound to it, or to none, asks no further.
                (Some(false), a) => self.v6 && a.is_none_or(|a| a == dst),
                (_, a) => a.is_none_or(|a| a == dst),
            };
            if !hears || remote.is_some_and(|a| a != src) {
                continue;
            }
            let t = payload.first().copied().unwrap_or(0);
            if !self.v6 && self.proto == IPPROTO_ICMP && t < 32 && icmpf & (1 << t) != 0 {
                continue;
            }
            if self.v6
                && self.proto == IPPROTO_ICMPV6
                && icmp6f[t as usize / 32] & (1 << (t % 32)) != 0
            {
                continue;
            }
            // IPv4 sockets read the IP header too.
            let data = if self.v6 { payload } else { &b[..] };
            let p = Packet {
                data,
                net: &b,
                protocol: if self.v6 { 0x86dd } else { 0x0800 },
                dev: Some(super::filter::dev_for(src, dst)),
            };
            let Some(k) = self.filter.accept(&p, 1) else {
                continue;
            };
            if bytes + k > RCVBUF {
                self.drops.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            bytes += k;
            let Some(mut g) = Got::of(&b, ifindex) else {
                continue;
            };
            g.spec = match dst {
                IpAddress::Ipv4(a) if !self.is_group(dst) => a,
                _ => match g.src {
                    IpAddress::Ipv4(a) => self.ns.spec_dst(a, g.ifindex).unwrap_or(g.spec),
                    _ => g.spec,
                },
            };
            q.push_back((data[..k].to_vec(), g));
        }
    }

    /// The source address for a packet to `dest`: given with it, or the
    /// bound address, else the route's.
    fn source(&self, st: &St, dest: IpAddress, ctl: &SendCtl, flow: &Flow) -> KResult<IpAddress> {
        let own = st.saddr.or(st.local).filter(|_| !ctl.any);
        if let Some(a) = ctl.src.or(own) {
            return Ok(a);
        }
        if let IpAddress::Ipv6(_) = dest {
            return self.ns.source6(flow);
        }
        Ok(self.ns.route_of(flow)?.source().into())
    }

    fn is_group(&self, a: IpAddress) -> bool {
        a.is_multicast() || self.ns.is_broadcast(a)
    }

    /// What the route of a packet to `dest` depends on.
    fn flow(&self, st: &St, dest: IpAddress, oif: u32) -> Flow {
        let src = st.saddr.or(st.local);
        Flow {
            src: src.map_or(0, bits),
            dst: bits(dest),
            oif,
            tos: st.head.tos,
            // Whatever the header it brings says.
            proto: if st.hdrincl { IPPROTO_RAW } else { self.proto },
            any_src: st.hdrincl,
            ..self.timeouts.opts.flow()
        }
    }

    /// Whether `buf`, with an IP header in it or not, may go to `dest`.
    fn fits(
        &self,
        st: &St,
        buf: &[u8],
        dest: IpAddress,
        ctl: &SendCtl,
        flow: &Flow,
    ) -> KResult<()> {
        // An IPv6 flow has an ICMP message's type and code for a port.
        let port = match (self.proto, buf) {
            (IPPROTO_ICMPV6, [ty, code, ..]) => u16::from_be_bytes([*ty, *code]),
            _ => 0,
        };
        let (to, mtu) = (IpEndpoint::new(dest, port), self.ns.path_mtu(dest, flow));
        if st.hdrincl {
            // More than a packet can have never fits the stack's buffer.
            if buf.len() > (mtu as usize).min(40 + 65535) {
                self.errors.too_long(to, mtu);
                return Err(EMSGSIZE);
            }
            return Ok(());
        }
        let dontfrag = matches!(self.proto, 17 | IPPROTO_ICMPV6 | IPPROTO_RAW);
        let dontfrag = dontfrag && ctl.dontfrag.unwrap_or_else(|| self.errors.dontfrag());
        self.errors.fits(to, buf.len(), mtu, dontfrag)
    }

    /// The packet to send for `buf` to `dest`; `proto`: the IPv6 next
    /// header.
    fn build(
        &self,
        st: &St,
        buf: &[u8],
        (dest, proto): (IpAddress, u8),
        ctl: &SendCtl,
        flow: &Flow,
    ) -> KResult<Vec<u8>> {
        if self.v6 && st.hdrincl {
            // The caller's IPv6 header, sent as is (rawv6_send_hdrinc).
            if buf.len() < 40 {
                return Err(EINVAL);
            }
            self.fits(st, buf, dest, ctl, flow)?;
            return Ok(buf.to_vec());
        }
        if self.v6 {
            let (IpAddress::Ipv6(s), IpAddress::Ipv6(d)) =
                (self.source(st, dest, ctl, flow)?, dest)
            else {
                return Err(EAFNOSUPPORT);
            };
            self.fits(st, buf, dest, ctl, flow)?;
            let mut body = buf.to_vec();
            if st.csum_off >= 0 {
                let o = st.csum_off as usize;
                if o + 2 > body.len() {
                    return Err(EINVAL);
                }
                body[o..o + 2].fill(0);
                let len = (body.len() as u32).to_be_bytes();
                let c = checksum(&[&s.octets(), &d.octets(), &len, &[0, 0, 0, proto], &body]);
                body[o..o + 2].copy_from_slice(&c.to_be_bytes());
            }
            let mut p = Vec::with_capacity(40 + body.len());
            p.extend_from_slice(&[0x60 | ctl.tos >> 4, ctl.tos << 4, 0, 0]);
            p.extend_from_slice(&(body.len() as u16).to_be_bytes());
            let hops = match d.is_multicast() && !ctl.mc_ttl {
                true => self.mc.st.lock().hops6,
                false => ctl.ttl,
            };
            p.extend_from_slice(&[proto, hops]);
            p.extend_from_slice(&s.octets());
            p.extend_from_slice(&d.octets());
            p.extend_from_slice(&body);
            return Ok(p);
        }
        if buf.len() > 65535 {
            return Err(EMSGSIZE);
        }
        self.fits(st, buf, dest, ctl, flow)?;
        if st.hdrincl {
            // The caller's header; the kernel fills in the total length,
            // the source if 0, the identification if 0 and the checksum.
            let ihl = buf.first().map_or(0, |b| (b & 15) as usize * 4);
            if buf.len() < 20 || ihl < 20 || buf.len() < ihl {
                return Err(EINVAL);
            }
            let mut p = buf.to_vec();
            let tot = (p.len() as u16).to_be_bytes();
            p[2..4].copy_from_slice(&tot);
            if p[12..16] == [0; 4]
                && let IpAddress::Ipv4(s) = self.source(st, dest, ctl, flow)?
            {
                p[12..16].copy_from_slice(&s.octets());
            }
            if p[4..6] == [0, 0] {
                let id = crate::dev::random_u64() as u16;
                p[4..6].copy_from_slice(&id.to_be_bytes());
            }
            p[10..12].fill(0);
            let c = checksum(&[&p[..ihl]]);
            p[10..12].copy_from_slice(&c.to_be_bytes());
            return Ok(p);
        }
        let (IpAddress::Ipv4(s), IpAddress::Ipv4(d)) = (self.source(st, dest, ctl, flow)?, dest)
        else {
            return Err(EAFNOSUPPORT);
        };
        let mut p = Vec::with_capacity(20 + buf.len());
        p.extend_from_slice(&[0x45, ctl.tos]);
        p.extend_from_slice(&((20 + buf.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0, 0x40, 0, ctl.ttl, self.proto, 0, 0]);
        p.extend_from_slice(&s.octets());
        p.extend_from_slice(&d.octets());
        let c = checksum(&[&p]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p.extend_from_slice(buf);
        Ok(p)
    }

    /// Send `buf` as a packet.
    fn out(
        &self,
        buf: &[u8],
        (dest, proto): (IpAddress, u8),
        ctl: &SendCtl,
        flow: &Flow,
        nb: bool,
    ) -> KResult<()> {
        let (pkt, h, whole) = {
            let mut st = self.st.lock();
            // sock_alloc_send_skb; else the packet's room is had otherwise.
            if let Some(e) = self.errors.take_if(st.hdrincl) {
                return Err(e);
            }
            let pkt = self.build(&st, buf, (dest, proto), ctl, flow)?;
            let p = if self.v6 { pkt[6] } else { pkt[9] };
            let src = match st.hdrincl {
                true => self.source(&st, dest, ctl, flow).ok(),
                false => None,
            };
            let whole = st.hdrincl.then(|| (src.unwrap_or(self.any()), dest, p));
            (pkt, self.tx(&mut st, p), whole)
        };
        if self.ns.astray(dest, ctl.oif) {
            return Ok(());
        }
        // Linux counts the ICMP messages it sends whatever the socket
        // (icmp_out_count): ping falls back to a raw socket.
        let ihl = (pkt[0] & 15) as usize * 4;
        let echo = !self.v6 && pkt[9] == IPPROTO_ICMP && pkt.get(ihl) == Some(&8);
        let meta = super::rxmeta::raw_meta(&pkt, flow, ctl.sent);
        let group = self.mc.group(&self.ns, dest, flow)?;
        // The caller's header: where it goes is up to `dest`.
        let way = match group {
            _ if whole.is_none() => Whole::Here,
            Some(by) if by.0 == 1 => Whole::Here,
            None if self.ns.is_local(dest) => Whole::Here,
            None => Whole::Out(Some(dest)),
            // To an IPv4 group: the neighbour is the header's.
            Some(by) if !self.v6 && dest.is_multicast() => {
                let a = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
                let ip = IpAddress::Ipv4(a);
                Whole::Group(
                    by,
                    if a.is_multicast() {
                        Some(ip)
                    } else if a.is_unspecified() || self.ns.is_broadcast(ip) {
                        Some(IpAddress::Ipv4(Ipv4Addr::BROADCAST))
                    } else {
                        (self.ns.on_link(a) && !self.ns.is_local(ip)).then_some(ip)
                    },
                )
            }
            Some(by) => Whole::Group(by, Some(dest)),
        };
        if whole.is_some() && !matches!(way, Whole::Here) && pkt.len() > 65535 - 40 {
            return Err(EMSGSIZE);
        }
        wait(self.timeouts.send.deadline(), || {
            self.ns.with(|s| {
                match match whole {
                    Some(to) => super::mcast::send_whole(s, h, &pkt, to, meta, way),
                    None => super::mcast::send_raw(s, h, &pkt, meta, group),
                } {
                    Ok(()) => {
                        if echo {
                            super::bump(&self.ns.stats.icmp_out_echo);
                        }
                        Some(Ok(()))
                    }
                    Err(raw::SendError::BufferFull) if nb => Some(Err(EAGAIN)),
                    Err(raw::SendError::BufferFull) => None,
                }
            })
        })
    }
}

impl Drop for RawSocket {
    fn drop(&mut self) {
        let st = self.st.get_mut();
        let hs: Vec<SocketHandle> = st.rx.iter().chain(st.tx.iter()).copied().collect();
        let held = self.lo.drain();
        self.ns.with(|s| {
            s.raw_errors.remove(&self.ino);
            for h in hs {
                s.sockets.remove(h);
            }
            held.into_iter().for_each(|a| s.release_lo(a));
        });
    }
}

impl SocketOps for RawSocket {
    /// raw_ioctl. Sends go straight to the stack, so none are queued.
    fn queue_ioctl(&self, cmd: u32) -> KResult<usize> {
        match cmd {
            SIOCINQ => Ok(next_len(self)),
            SIOCOUTQ => Ok(0),
            _ => Err(ENOTTY),
        }
    }
    fn bad_buffer(&self) {
        *self.cork.lock() = None;
    }
    fn timeouts(&self) -> &super::timeout::Timeouts {
        &self.timeouts
    }
    fn netns(&self) -> Arc<NetNs> {
        self.ns.clone()
    }
    fn bind(&self, addr: SockAddr) -> KResult<()> {
        let ip = self.ip_of(&addr)?;
        if self.st.lock().remote.is_some() {
            return Err(EINVAL);
        }
        if let IpAddress::Ipv6(a) = ip
            && !a.is_unspecified()
        {
            self.timeouts.opts.take_scope(&addr, false, 0)?;
            if !a.is_multicast() {
                self.ns.check_own6(a, self.timeouts.opts.dev())?;
            }
        }
        if !ip.is_unspecified() && !self.ns.is_local(ip) && !self.is_group(ip) {
            return Err(EADDRNOTAVAIL);
        }
        self.lo.take(&self.ns, ip)?;
        let bound = (!ip.is_unspecified()).then_some(ip);
        let saddr = bound.filter(|&b| !self.is_group(b));
        let mut st = self.st.lock();
        self.rx(&mut st);
        (st.bound, st.saddr) = (bound, saddr);
        self.set_ends(&st);
        Ok(())
    }
    fn connect(&self, addr: SockAddr, _nb: bool) -> KResult<()> {
        if let SockAddr::Unspec = addr {
            // __udp_disconnect: the addresses go, and with no port lock (raw
            // sockets have none) so does its place in the table, for good.
            // What came before stays to be read.
            self.pull();
            self.timeouts.opts.set_dev(0);
            let mut st = self.st.lock();
            (st.remote, st.local, st.bound, st.saddr) = (None, None, None, None);
            st.port = 0;
            st.unhashed = true;
            self.set_ends(&st);
            let h = st.rx;
            drop(st);
            self.ns.with(|s| {
                s.raw_errors.remove(&self.ino);
                if let Some(h) = h {
                    // Kept for sending until it is closed.
                    let u = s.sockets.get_mut::<raw::Socket>(h);
                    u.set_send_only();
                    while u.recv_by().is_ok() {}
                }
            });
            return Ok(());
        }
        let ip = super::scope::or_loopback(self.ip_of(&addr)?);
        let port = match addr {
            SockAddr::Inet(_, p) | SockAddr::Inet6(_, p, _) => p,
            _ => 0,
        };
        if self.v6 {
            // ip6_datagram_connect
            let group = self.mc.st.lock().oif6;
            self.timeouts.opts.take_scope(&addr, true, group)?;
        }
        // Kept until a disconnect.
        let mut local = None;
        if let IpAddress::Ipv6(a) = ip {
            let dev = self.timeouts.opts.dev();
            let st = self.st.lock();
            let f = self.flow(&st, a.into(), dev);
            match st.bound.or(st.local) {
                Some(_) => _ = self.ns.way6(&f)?,
                None => local = Some(self.ns.source6(&f)?),
            }
        } else {
            // ip4_datagram_connect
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
        self.lo.take(&self.ns, ip)?;
        let mut st = self.st.lock();
        self.rx(&mut st);
        st.local = st.local.or(local);
        (st.remote, st.port) = (Some(ip), port);
        self.set_ends(&st);
        Ok(())
    }
    fn listen(&self, _b: usize) -> KResult<()> {
        Err(EOPNOTSUPP)
    }
    fn accept(&self, _nb: bool) -> KResult<(Arc<dyn Node>, SockAddr)> {
        Err(EOPNOTSUPP)
    }
    fn sendto(&self, buf: &[u8], f: u32, to: Option<SockAddr>, nb: bool) -> KResult<usize> {
        self.sendmsg(buf, f, to, nb, Ancillary::default())
    }
    fn sendmsg(
        &self,
        buf: &[u8],
        f: u32,
        to: Option<SockAddr>,
        nb: bool,
        anc: Ancillary,
    ) -> KResult<usize> {
        if !anc.fds.is_empty() {
            return Err(EINVAL);
        }
        if f & MSG_OOB != 0 {
            return Err(EOPNOTSUPP);
        }
        let dest = match &to {
            Some(a) => self.ip_of(a)?,
            None => self.st.lock().remote.ok_or(EDESTADDRREQ)?,
        };
        self.lo.take(&self.ns, dest)?;
        // IPv6: a nonzero sin6_port names the protocol (rawv6_sendmsg).
        let proto = match &to {
            Some(SockAddr::Inet6(_, port, _)) if *port != 0 => {
                if *port > 255 || (*port != self.proto as u16 && self.proto != IPPROTO_RAW) {
                    return Err(EINVAL);
                }
                *port as u8
            }
            _ => self.proto,
        };
        let dest = super::scope::or_loopback(dest);
        use super::sockopt::{BROADCAST, DONTROUTE};
        let on = |o| self.timeouts.opts.on(o);
        let direct = f & 4 != 0 || on(DONTROUTE); // MSG_DONTROUTE
        let oif = match to.as_ref().map_or(0, super::scope::scope_of) {
            0 => self.timeouts.opts.dev(),
            scope => scope,
        };
        let head = self.st.lock().head;
        let mut ctl = SendCtl::new(head, oif, self.timeouts.opts.sent());
        ctl.read(&self.ns, self.v6, &anc.extra)?;
        let mut via = None;
        if dest.is_multicast() {
            let m = self.mc.st.lock();
            if ctl.oif == 0 {
                ctl.oif = if self.v6 { m.oif6 } else { m.ifindex };
            }
            if !self.v6 {
                via = Some(m.ifaddr).filter(|a| !a.is_unspecified());
                ctl.ttl = if ctl.mc_ttl { ctl.ttl } else { m.ttl };
            }
        }
        let oif = ctl.oif;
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
        self.ns.routable(dest, &flow)?;
        if direct && matches!(dest, IpAddress::Ipv4(a) if !self.ns.on_link(a)) {
            return Err(ENETUNREACH);
        }
        if self.ns.is_broadcast(dest) && !on(BROADCAST) {
            return Err(EACCES);
        }
        let to = (dest, proto);
        // Its own header: a packet each.
        if self.st.lock().hdrincl {
            self.out(buf, to, &ctl, &flow, nb)?;
            return Ok(buf.len());
        }
        let more = f & MSG_MORE != 0;
        let held = {
            let mut c = self.cork.lock();
            let Some(p) = c.as_mut() else {
                if !more {
                    drop(c);
                    self.out(buf, to, &ctl, &flow, nb)?;
                    return Ok(buf.len());
                }
                let st = self.st.lock();
                if self.v6 {
                    // Whatever the socket's is when the packet goes.
                    ctl.src = Some(self.source(&st, dest, &ctl, &flow)?);
                }
                self.fits(&st, buf, dest, &ctl, &flow)?;
                drop(st);
                let data = buf.to_vec();
                *c = Some(Corked {
                    to,
                    ctl,
                    flow,
                    data,
                });
                return Ok(buf.len());
            };
            let longest = 65535 - if self.v6 { 0 } else { 20 };
            let fits = match p.data.len() + buf.len() > longest {
                true => Err(EMSGSIZE),
                false => {
                    p.data.extend_from_slice(buf);
                    self.fits(&self.st.lock(), &p.data, p.to.0, &p.ctl, &p.flow)
                }
            };
            if let Err(e) = fits {
                *c = None;
                return Err(e);
            }
            if more {
                return Ok(buf.len());
            }
            c.take()
        };
        if let Some(mut p) = held {
            if !self.v6 {
                // The addresses are the last send's.
                p.ctl.src = Some(self.source(&self.st.lock(), dest, &ctl, &flow)?);
                (p.to, p.flow) = (to, flow);
            }
            if !self.v6 && !p.ctl.mc_ttl {
                // Today's.
                p.ctl.ttl = match p.to.0.is_multicast() {
                    true => self.mc.st.lock().ttl,
                    false => SendCtl::new(self.st.lock().head, 0, self.timeouts.opts.sent()).ttl,
                };
            }
            self.out(&p.data, p.to, &p.ctl, &p.flow, nb)?;
        }
        Ok(buf.len())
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
        if flags & MSG_OOB != 0 {
            return Err(EOPNOTSUPP);
        }
        if flags & MSG_ERRQUEUE != 0 {
            return self.errors.read_plain(&self.ns, buf);
        }
        let nb = nb || flags & MSG_DONTWAIT != 0;
        let peek = flags & MSG_PEEK != 0;
        let (pkt, got) = wait(self.timeouts.recv.deadline(), || {
            if let Some(e) = self.errors.take() {
                return Some(Err(e));
            }
            self.pull();
            let mut q = self.pending.lock();
            let p = if peek {
                q.front().cloned()
            } else {
                q.pop_front()
            };
            match p {
                Some(p) => Some(Ok(p)),
                None if nb => Some(Err(EAGAIN)),
                None => None,
            }
        })?;
        if !peek {
            self.timeouts.received(crate::arch::time::realtime_ns());
        }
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
        Err(ENOTCONN)
    }
    fn sockname(&self) -> KResult<SockAddr> {
        let st = self.st.lock();
        let port = self.proto as u16;
        Ok(match st.bound.or(st.local).unwrap_or_else(|| self.any()) {
            IpAddress::Ipv4(a) => SockAddr::Inet(a, port),
            IpAddress::Ipv6(a) => self.timeouts.opts.scoped(SockAddr::Inet6(a, port, 0)),
        })
    }
    fn peername(&self) -> KResult<SockAddr> {
        let st = self.st.lock();
        match st.remote.ok_or(ENOTCONN)? {
            IpAddress::Ipv4(a) => Ok(SockAddr::Inet(a, st.port)),
            IpAddress::Ipv6(a) => Ok(self.timeouts.opts.scoped(SockAddr::Inet6(a, st.port, 0))),
        }
    }
    fn setsockopt(&self, level: i32, name: i32, v: &[u8]) -> KResult<()> {
        // rawv6_setsockopt and getsockopt take SOL_RAW too.
        let level = if self.v6 && level == SOL_RAW {
            SOL_IPV6
        } else {
            level
        };
        let iv = v
            .get(..4)
            .map(|b| i32::from_le_bytes(b.try_into().unwrap()));
        if !self.v6 && level == 0 && super::mcast::is_opt4(name) {
            return self.mc.set4(&self.ns, false, name, v);
        }
        if self.v6 && level == SOL_IPV6 && super::mcast::is_opt6(name) {
            return self.mc.set6(&self.ns, false, name, v);
        }
        if (level == SOL_IPV6) == self.v6
            && let Some(r) = self.told.set(level, name, v)
        {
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
            (SOL_IP, IP_HDRINCL) if !self.v6 => {
                st.hdrincl = iv.ok_or(EINVAL)? != 0;
                self.errors.set_header(st.hdrincl);
            }
            (SOL_IPV6, IPV6_HDRINCL) if self.v6 => {
                st.hdrincl = iv.ok_or(EINVAL)? != 0;
                self.errors.set_header(st.hdrincl);
            }
            (SOL_RAW, ICMP_FILTER) if !self.v6 => {
                if self.proto != IPPROTO_ICMP {
                    return Err(EOPNOTSUPP);
                }
                // Fewer replace the first bytes.
                let mut b = st.icmp_filter.to_le_bytes();
                let n = v.len().min(4);
                b[..n].copy_from_slice(&v[..n]);
                st.icmp_filter = u32::from_le_bytes(b);
            }
            (SOL_ICMPV6, ICMP6_FILTER) if self.v6 => {
                if self.proto != IPPROTO_ICMPV6 {
                    return Err(EOPNOTSUPP);
                }
                // Shorter values replace the first bytes (Linux).
                let mut b: Vec<u8> = st
                    .icmp6_filter
                    .iter()
                    .flat_map(|w| w.to_le_bytes())
                    .collect();
                let n = v.len().min(32);
                b[..n].copy_from_slice(&v[..n]);
                for (k, w) in st.icmp6_filter.iter_mut().enumerate() {
                    *w = u32::from_le_bytes(b[k * 4..k * 4 + 4].try_into().unwrap());
                }
            }
            (SOL_IPV6, IPV6_CHECKSUM) if self.v6 => {
                if self.proto == IPPROTO_ICMPV6 {
                    return Err(EINVAL);
                }
                let o = iv.ok_or(EINVAL)?;
                if o > 0 && o & 1 != 0 {
                    return Err(EINVAL);
                }
                st.csum_off = if o < 0 { -1 } else { o };
            }
            (1, _) => {}
            (SOL_IP, _) | (SOL_IPV6, _) => self.errors.set_option(level, name, v)?,
            _ => return Err(ENOPROTOOPT),
        }
        Ok(())
    }
    fn getsockopt(&self, level: i32, name: i32) -> KResult<Vec<u8>> {
        // rawv6_setsockopt and getsockopt take SOL_RAW too.
        let level = if self.v6 && level == SOL_RAW {
            SOL_IPV6
        } else {
            level
        };
        if !self.v6 && level == 0 && super::mcast::is_opt4(name) {
            return self.mc.get4(name);
        }
        if self.v6 && level == SOL_IPV6 && super::mcast::is_opt6(name) {
            return self.mc.get6(name);
        }
        if (level == SOL_IPV6) == self.v6
            && let Some(v) = self.told.get(level, name)
        {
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
            (1, 3) => int_opt(3), // SO_TYPE: SOCK_RAW
            (1, 4) => int_opt(self.errors.take().map_or(0, |e| e.0)),
            (1, 7) | (1, 8) => int_opt(RCVBUF as i32),
            (1, 38) => int_opt(self.proto as i32), // SO_PROTOCOL
            (1, 39) => int_opt(if self.v6 { 10 } else { 2 }),
            (SOL_IP, IP_HDRINCL) if !self.v6 => int_opt(st.hdrincl as i32),
            (SOL_IPV6, IPV6_HDRINCL) if self.v6 => int_opt(st.hdrincl as i32),
            (SOL_RAW, ICMP_FILTER) if !self.v6 => {
                if self.proto != IPPROTO_ICMP {
                    return Err(EOPNOTSUPP);
                }
                st.icmp_filter.to_le_bytes().to_vec()
            }
            (SOL_ICMPV6, ICMP6_FILTER) if self.v6 => {
                if self.proto != IPPROTO_ICMPV6 {
                    return Err(EOPNOTSUPP);
                }
                st.icmp6_filter
                    .iter()
                    .flat_map(|w| w.to_le_bytes())
                    .collect()
            }
            (SOL_IPV6, IPV6_CHECKSUM) if self.v6 => int_opt(st.csum_off),
            _ => return Err(ENOPROTOOPT),
        })
    }
    fn filter(&self) -> Option<&SockFilter> {
        Some(&self.filter)
    }
}

impl Node for RawSocket {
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
        self.pull();
        let mut ev = POLL_SEND | if self.errors.any() { POLLERR } else { 0 };
        if !self.pending.lock().is_empty() {
            ev |= POLL_READ;
        }
        ev
    }
    fn as_socket(&self) -> Option<&dyn SocketOps> {
        Some(self)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
