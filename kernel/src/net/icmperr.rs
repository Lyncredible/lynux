//! ICMP errors for sockets (Linux __udp4_lib_err, __udp6_lib_err and others): a
//! pending error that the next call reports, and with IP_RECVERR or
//! IPV6_RECVERR the error queue that MSG_ERRQUEUE reads.
use super::socket::{Ancillary, MSG_TRUNC, SockAddr};
use crate::errno::*;
use crate::fs::POLLERR;
use crate::sync::SpinLock;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, Ordering};
use smoltcp::iface::{Device, IcmpError};
use smoltcp::wire::{IpAddress, IpEndpoint, IpVersion, Ipv4Address, Ipv6Address};

pub const MSG_ERRQUEUE: u32 = 0x2000;
pub const UDP: u8 = 17;
pub const TCP: u8 = 6;
pub const IP_RECVERR: i32 = 11;
pub const IPV6_RECVERR: i32 = 25;

const ORIGIN_LOCAL: u8 = 1;
const ORIGIN_ICMP: u8 = 2;
const ORIGIN_ICMP6: u8 = 3;
/// Errors kept unread, and bytes of their packets (Linux: as many as fit
/// SO_RCVBUF).
const MAX: usize = 256;
const MAX_BYTES: usize = 212992;

/// An error queued: struct sock_extended_err and what goes with it.
pub struct Entry {
    errno: Errno,
    origin: u8,
    ty: u8,
    code: u8,
    info: u32,
    /// Where the datagram was sent to.
    pub to: IpEndpoint,
    /// Who sent the ICMP message (None: a local error).
    offender: Option<IpAddress>,
    /// What came back of the datagram's payload.
    pub data: Vec<u8>,
}

impl Entry {
    fn icmp(&self) -> bool {
        self.origin != ORIGIN_LOCAL
    }

    /// The IP_RECVERR (`v6`: IPV6_RECVERR) control message.
    pub fn cmsg(&self, v6: bool) -> (i32, i32, Vec<u8>) {
        let mut d = Vec::new();
        d.extend_from_slice(&self.errno.0.to_le_bytes());
        d.extend_from_slice(&[self.origin, self.ty, self.code, 0]);
        d.extend_from_slice(&self.info.to_le_bytes());
        d.extend_from_slice(&[0; 4]);
        let mut a = [0u8; 28];
        match self.offender {
            Some(o) if v6 => {
                let o = match o {
                    IpAddress::Ipv4(o) => o.to_ipv6_mapped(),
                    IpAddress::Ipv6(o) => o,
                };
                a[0] = 10;
                a[8..24].copy_from_slice(&o.octets());
            }
            Some(IpAddress::Ipv4(o)) => {
                a[0] = 2;
                a[4..8].copy_from_slice(&o.octets());
            }
            _ => {}
        }
        d.extend_from_slice(&a[..if v6 { 28 } else { 16 }]);
        if v6 {
            (41, IPV6_RECVERR, d)
        } else {
            (0, IP_RECVERR, d)
        }
    }
}

struct State {
    /// IP_RECVERR and IPV6_RECVERR.
    on: [bool; 2],
    /// IP_MTU_DISCOVER and IPV6_MTU_DISCOVER.
    discover: [i32; 2],
    /// IPV6_DONTFRAG
    dontfrag: bool,
    v6: bool,
    /// The only IP version it is for.
    only: Option<IpVersion>,
    remote: Option<IpEndpoint>,
    /// A raw or ping socket's own address, if it has one.
    own: Option<IpAddress>,
    /// A ping socket's echo id.
    ident: u16,
    /// IP_HDRINCL or IPV6_HDRINCL: errors come with the IP header.
    header: bool,
    queue: VecDeque<Entry>,
}

impl State {
    fn push(&mut self, e: &Report) {
        self.push_as(e, e.to.port, &e.data);
    }

    fn push_as(&mut self, e: &Report, port: u16, data: &[u8]) {
        let v6 = matches!(e.to.addr, IpAddress::Ipv6(_));
        let bytes: usize = self.queue.iter().map(|e| e.data.len()).sum();
        if self.queue.len() < MAX && bytes + data.len() <= MAX_BYTES {
            self.queue.push_back(Entry {
                errno: e.errno,
                origin: if v6 { ORIGIN_ICMP6 } else { ORIGIN_ICMP },
                ty: e.ty,
                code: e.code,
                info: e.info,
                to: IpEndpoint::new(e.to.addr, port),
                offender: Some(e.offender),
                data: data.to_vec(),
            });
        }
    }
}

/// A socket's errors; of a TCP socket that one that IP_RECVERR reports.
pub struct Errors {
    /// sk_err
    pending: AtomicI32,
    /// The interface the socket is bound to; 0: none.
    dev: Device,
    st: SpinLock<State>,
    /// Who gets SIGURG (F_SETOWN).
    pub owner: SpinLock<crate::fasync::Fown>,
    /// The epoll files that watch the socket.
    pub head: crate::epoll::PollHead,
}

const PMTUDISC_DONT: i32 = 0;
const PMTUDISC_WANT: i32 = 1;
const PMTUDISC_DO: i32 = 2;
const PMTUDISC_PROBE: i32 = 3;
const PMTUDISC_INTERFACE: i32 = 4;

impl Errors {
    /// Whether its socket is an AF_INET6 one.
    pub fn v6(&self) -> bool {
        self.st.lock().v6
    }

    /// For a new socket with these options, an AF_INET6 one if `v6`.
    pub fn new(v6: bool, opts: &super::sockopt::Opts) -> Errors {
        Errors {
            owner: Default::default(),
            head: crate::epoll::PollHead::new(),
            dev: opts.bound.clone(),
            pending: AtomicI32::new(0),
            st: SpinLock::new(State {
                on: [false; 2],
                discover: [PMTUDISC_WANT; 2],
                dontfrag: false,
                v6,
                only: None,
                remote: None,
                own: None,
                ident: 0,
                header: false,
                queue: VecDeque::new(),
            }),
        }
    }

    /// Make `e` pending.
    pub fn put(&self, e: Errno) {
        self.pending.store(e.0, Ordering::Relaxed);
        self.head.tell(POLLERR);
    }

    /// The pending error, reported once (Linux sock_error).
    pub fn take(&self) -> Option<Errno> {
        // Mostly there is none: don't write.
        if self.pending.load(Ordering::Relaxed) == 0 {
            return None;
        }
        Some(Errno(self.pending.swap(0, Ordering::Relaxed))).filter(|e| e.0 != 0)
    }

    pub fn take_if(&self, report: bool) -> Option<Errno> {
        if report { self.take() } else { None }
    }

    /// Whether there is one.
    pub fn is_pending(&self) -> bool {
        self.pending.load(Ordering::Relaxed) != 0
    }

    /// Poll's POLLERR.
    pub fn any(&self) -> bool {
        self.pending.load(Ordering::Relaxed) != 0 || !self.st.lock().queue.is_empty()
    }

    /// A raw or ping socket's own address and its peer's.
    pub fn set_ends(&self, own: Option<IpAddress>, remote: Option<IpEndpoint>) {
        let mut st = self.st.lock();
        st.own = own;
        st.remote = remote;
    }

    pub fn set_ident(&self, ident: u16) {
        self.st.lock().ident = ident;
    }

    pub fn set_header(&self, on: bool) {
        self.st.lock().header = on;
    }

    /// Set an option of a raw or ping socket: 4 bytes, or 1 for IPv4.
    pub fn set_option(&self, level: i32, name: i32, val: &[u8]) -> KResult<()> {
        let v = match val.first_chunk() {
            Some(b) => i32::from_le_bytes(*b),
            None => val.first().map_or(0, |&b| b as i32),
        };
        if matches!((level, name), (0, 10) | (41, 23)) && !(0..=5).contains(&v) {
            return Err(EINVAL);
        }
        self.option(level, name, v);
        Ok(())
    }

    /// An option of a raw or ping socket.
    pub fn get_option(&self, level: i32, name: i32) -> Option<i32> {
        let st = self.st.lock();
        Some(match (level, name) {
            (0, IP_RECVERR) => st.on[0] as i32,
            (41, IPV6_RECVERR) => st.on[1] as i32,
            (0, 10) => st.discover[0],
            (41, 23) => st.discover[1],
            (41, 62) => st.dontfrag as i32,
            _ => return None,
        })
    }

    /// Read the oldest entry of the queue (Linux ip_recv_error,
    /// ipv6_recv_error); never waits, and MSG_PEEK changes nothing.
    pub fn read(&self, buf: &mut [u8]) -> KResult<(usize, IpEndpoint, u32, Ancillary)> {
        let e = self.dequeue().ok_or(EAGAIN)?;
        let n = e.data.len().min(buf.len());
        buf[..n].copy_from_slice(&e.data[..n]);
        let cut = if e.data.len() > n { MSG_TRUNC } else { 0 };
        let mut anc = Ancillary::default();
        let v6 = self.st.lock().v6;
        anc.extra.push(e.cmsg(v6));
        Ok((n, e.to, MSG_ERRQUEUE | cut, anc))
    }

    /// As `read`, for a raw or ping socket.
    pub fn read_plain(
        &self,
        ns: &super::NetNs,
        buf: &mut [u8],
    ) -> KResult<(usize, SockAddr, u32, Ancillary)> {
        let (n, to, flags, anc) = self.read(buf)?;
        let from = match to.addr {
            IpAddress::Ipv4(a) => SockAddr::Inet(a, to.port),
            IpAddress::Ipv6(a) => ns.sender(SockAddr::Inet6(a, to.port, 0)),
        };
        Ok((n, from, flags, anc))
    }

    pub fn set_remote(&self, r: Option<IpEndpoint>) {
        self.st.lock().remote = r;
    }

    /// Once bound: the only IP version it is for.
    pub fn set_only(&self, only: Option<IpVersion>) {
        self.st.lock().only = only;
    }

    /// Note an option set.
    pub fn option(&self, level: i32, name: i32, v: i32) {
        let mut st = self.st.lock();
        match (level, name) {
            (0, IP_RECVERR) => st.on[0] = v != 0,
            (41, IPV6_RECVERR) => st.on[1] = v != 0,
            (0, 10) => {
                st.discover[0] = v;
                return;
            }
            (41, 23) => {
                st.discover[1] = v;
                return;
            }
            (41, 62) => {
                st.dontfrag = v != 0;
                return;
            }
            (41, 26) => {
                st.only = (v != 0).then_some(IpVersion::Ipv6);
                return;
            }
            _ => return,
        }
        if v == 0 {
            st.queue.clear();
        }
    }

    /// The oldest error queued. If the next is from ICMP too, it becomes
    /// the pending one; else that goes (Linux sock_dequeue_err_skb).
    pub fn dequeue(&self) -> Option<Entry> {
        let mut st = self.st.lock();
        let e = st.queue.pop_front()?;
        match st.queue.front() {
            Some(n) if n.icmp() => self.put(n.errno),
            _ if e.icmp() => self.pending.store(0, Ordering::Relaxed),
            _ => {}
        }
        Some(e)
    }

    /// Whether `len` bytes after the IP header may go to `to` by a device
    /// that takes `mtu` (__ip_append_data, __ip6_append_data). `dontfrag`:
    /// IPV6_DONTFRAG.
    pub fn fits(&self, to: IpEndpoint, len: usize, mtu: u32, dontfrag: bool) -> KResult<()> {
        let v6 = matches!(to.addr, IpAddress::Ipv6(_));
        let whole = matches!(
            self.st.lock().discover[v6 as usize],
            PMTUDISC_DO..=PMTUDISC_INTERFACE
        );
        let (head, any) = if v6 { (40, 40 + 65535) } else { (20, 65535) };
        let most = if whole || dontfrag && v6 {
            (mtu as usize).min(any)
        } else {
            any
        };
        if head + len <= most {
            return Ok(());
        }
        self.too_long(to, mtu);
        Err(EMSGSIZE)
    }

    /// A datagram for `to` was too long for `mtu` (Linux ip_local_error,
    /// ipv6_local_error).
    pub fn too_long(&self, to: IpEndpoint, mtu: u32) {
        let v6 = matches!(to.addr, IpAddress::Ipv6(_));
        let mut st = self.st.lock();
        if !st.on[v6 as usize] || st.queue.len() >= MAX {
            return;
        }
        // IPv4 gives the connected peer's port.
        let port = if v6 {
            to.port
        } else {
            st.remote.map_or(0, |r| r.port)
        };
        st.queue.push_back(Entry {
            errno: EMSGSIZE,
            origin: ORIGIN_LOCAL,
            ty: 0,
            code: 0,
            info: mtu,
            to: IpEndpoint::new(to.addr, port),
            offender: None,
            data: Vec::new(),
        });
        drop(st);
        self.head.wake(POLLERR);
    }

    /// Whether an IPv4 packet of `len` bytes to a link with `mtu` says not to
    /// fragment it (__ip_make_skb).
    pub fn says_whole(&self, len: usize, mtu: u32) -> bool {
        match self.st.lock().discover[0] {
            PMTUDISC_DO | PMTUDISC_PROBE => true,
            PMTUDISC_WANT => len <= mtu as usize,
            _ => false,
        }
    }

    /// IPV6_DONTFRAG
    pub fn dontfrag(&self) -> bool {
        self.st.lock().dontfrag
    }

    /// Whether the interface the socket is bound to, if any, lets it hear of
    /// what came by lo, or by another.
    fn hears(&self, by_lo: bool) -> bool {
        self.dev.takes(by_lo)
    }

    /// Whether `e` is for a connected TCP socket like this
    /// (__inet_lookup_established, __inet6_lookup_established).
    pub fn hears_tcp(&self, e: &Report) -> bool {
        self.hears(if e.is_v6() { e.came_by_lo } else { e.own_on_lo })
    }

    /// How well this socket, bound to an address of its own if `bound`,
    /// fits the error `e` (Linux compute_score); None: not at all.
    pub fn score(&self, e: &Report, bound: bool) -> Option<u32> {
        let to = e.to;
        if !self.hears(if e.is_v6() { e.own_on_lo } else { e.came_by_lo }) {
            return None;
        }
        let dev = self.dev.get() != 0;
        let st = self.st.lock();
        let v6 = matches!(to.addr, IpAddress::Ipv6(_));
        if st.remote.is_some_and(|r| r != to)
            || v6 && !st.v6
            || st.only.is_some_and(|o| o != to.addr.version())
        {
            return None;
        }
        let fits = [st.remote.is_some(), bound, dev, st.v6 == v6];
        Some(fits.iter().fold(0, |n, f| n * 2 + *f as u32))
    }

    /// The error `e` ended a TCP socket's attempt to connect: queued over
    /// IPv4 without IP_RECVERR, too.
    pub fn connect_failed(&self, e: &Report) {
        let mut st = self.st.lock();
        if matches!(e.to.addr, IpAddress::Ipv4(_)) || st.on[1] {
            st.push(e);
            self.head.tell(POLLERR);
        }
    }

    /// The error `e` about a connected TCP socket's segment: whether it is
    /// reported right away.
    pub fn connected(&self, e: &Report) -> bool {
        let on = self.st.lock().on[matches!(e.to.addr, IpAddress::Ipv6(_)) as usize];
        if on {
            self.put(e.errno);
        }
        on
    }

    /// The error `e` about a packet that a raw socket for its protocol may
    /// have sent (raw_err, rawv6_err). Whether it is reported.
    pub fn raw(&self, e: &Report) -> bool {
        if !self.hears(if e.is_v6() { e.own_on_lo } else { e.came_by_lo }) {
            return false;
        }
        let mut st = self.st.lock();
        if st.own.is_some_and(|a| a != e.from.addr)
            || st.remote.is_some_and(|r| r.addr != e.to.addr)
        {
            return false;
        }
        let hard = match (e.errno, st.v6) {
            (EMSGSIZE, true) => st.discover[1] == PMTUDISC_DO,
            (EMSGSIZE, false) => st.discover[0] != PMTUDISC_DONT,
            _ => e.hard,
        };
        let at = if st.header { 0 } else { e.header };
        self.of_packet(&mut st, e, hard, &e.ip[at..])
    }

    /// The error `e` about an echo request that this ping socket may have
    /// sent (ping_err). Whether it did.
    pub fn ping(&self, e: &Report) -> bool {
        if !self.hears(e.own_on_lo) {
            return false;
        }
        let mut st = self.st.lock();
        let echo = &e.ip[e.header..];
        let request = if st.v6 { 128 } else { 8 };
        if echo[..2] != [request, 0]
            || echo[4..6] != st.ident.to_be_bytes()
            || st.own.is_some_and(|a| a != e.from.addr)
        {
            return false;
        }
        let v4_long = e.errno == EMSGSIZE && !st.v6;
        if !(v4_long && st.discover[0] == PMTUDISC_DONT) {
            self.of_packet(&mut st, e, e.hard || v4_long, echo);
        }
        true
    }

    fn of_packet(&self, st: &mut State, e: &Report, hard: bool, data: &[u8]) -> bool {
        if st.on[st.v6 as usize] {
            st.push_as(e, 0, data);
        } else if !hard || st.remote.is_none() {
            return false;
        }
        self.put(e.errno);
        true
    }

    /// The error `e` about a datagram it sent.
    pub fn deliver(&self, e: &Report) {
        let mut st = self.st.lock();
        let v6 = matches!(e.to.addr, IpAddress::Ipv6(_));
        let mut hard = e.hard;
        if e.errno == EMSGSIZE {
            let d = st.discover[v6 as usize];
            // IPv6: INTERFACE and OMIT ignore it (ip6_sk_accept_pmtu).
            if if v6 {
                d >= PMTUDISC_INTERFACE
            } else {
                d == PMTUDISC_DONT
            } {
                return;
            }
            hard = d != PMTUDISC_DONT;
        }
        if st.on[v6 as usize] {
            st.push(e);
        } else if !hard || st.remote.is_none() {
            return;
        }
        self.put(e.errno);
    }
}

/// Which packets a raw or ping socket sends.
#[derive(Clone, Copy, PartialEq)]
pub enum Sends {
    Raw(u8),
    Pings,
}

/// An ICMP error about a packet sent from here.
pub struct Report {
    /// The packet's protocol; the ports are those of UDP and TCP.
    pub proto: u8,
    pub from: IpEndpoint,
    pub to: IpEndpoint,
    offender: IpAddress,
    pub errno: Errno,
    /// About a TCP segment: its sequence number.
    pub seq: Option<u32>,
    /// Reported to a connected socket without IP_RECVERR.
    hard: bool,
    ty: u8,
    code: u8,
    info: u32,
    data: Vec<u8>,
    /// What came back of the packet, and how long its IP header is; at least
    /// 8 bytes follow.
    ip: Vec<u8>,
    header: usize,
    /// Linux takes an error this host sent itself to have come by lo, or by
    /// the interface that has the address, as the protocol looks at it.
    pub came_by_lo: bool,
    pub own_on_lo: bool,
}

impl Report {
    pub fn is_v6(&self) -> bool {
        matches!(self.to.addr, IpAddress::Ipv6(_))
    }

    /// Only ping sockets hear of it.
    pub fn for_ping(&self) -> bool {
        self.errno == EREMOTEIO
    }
}

/// icmp_err_convert: destination unreachable, by code.
const V4: [(Errno, bool); 16] = [
    (ENETUNREACH, false),
    (EHOSTUNREACH, false),
    (ENOPROTOOPT, true),
    (ECONNREFUSED, true),
    (EMSGSIZE, false),
    (EOPNOTSUPP, false),
    (ENETUNREACH, true),
    (EHOSTDOWN, true),
    (ENONET, true),
    (ENETUNREACH, true),
    (EHOSTUNREACH, true),
    (ENETUNREACH, false),
    (EHOSTUNREACH, false),
    (EHOSTUNREACH, true),
    (EHOSTUNREACH, true),
    (EHOSTUNREACH, true),
];

/// tab_unreach of icmpv6_err_convert.
const V6: [(Errno, bool); 7] = [
    (ENETUNREACH, false),
    (EACCES, true),
    (EHOSTUNREACH, false),
    (EHOSTUNREACH, false),
    (ECONNREFUSED, true),
    (EACCES, true),
    (EACCES, true),
];

/// The error this host reports to itself for IP packet `p`, whose next hop
/// doesn't answer.
pub fn no_host(p: &[u8]) -> Option<IcmpError> {
    // As much as an ICMP message holds (icmp_send, icmp6_send).
    let (src, ty, code, room): (IpAddress, _, _, _) = match p.first()? >> 4 {
        4 => {
            let a = <[u8; 4]>::try_from(p.get(12..16)?).ok()?;
            (Ipv4Address::from(a).into(), 3, 1, 548)
        }
        6 => {
            let a = <[u8; 16]>::try_from(p.get(8..24)?).ok()?;
            (Ipv6Address::from(a).into(), 1, 3, 1232)
        }
        _ => return None,
    };
    let mut message = alloc::vec![ty, code, 0, 0, 0, 0, 0, 0];
    message.extend_from_slice(&p[..p.len().min(room)]);
    Some(IcmpError { src, message })
}

/// What ICMP message `m` reports; None unless about a UDP datagram or a TCP
/// segment.
pub fn parse(m: &IcmpError) -> Option<Report> {
    let b = &m.message[..];
    let (ty, code) = (*b.first()?, *b.get(1)?);
    let rest = u32::from_be_bytes(b.get(4..8)?.try_into().unwrap());
    let ip = b.get(8..)?;
    let (proto, src, dst, header): (u8, IpAddress, IpAddress, usize) = match m.src {
        IpAddress::Ipv4(_) => {
            let a = |o: usize| {
                Some(Ipv4Address::from(
                    <[u8; 4]>::try_from(ip.get(o..o + 4)?).ok()?,
                ))
            };
            if ip.first()? & 15 < 5 {
                return None;
            }
            (
                *ip.get(9)?,
                a(12)?.into(),
                a(16)?.into(),
                (ip[0] & 15) as usize * 4,
            )
        }
        IpAddress::Ipv6(_) => {
            let a = |o: usize| {
                Some(Ipv6Address::from(
                    <[u8; 16]>::try_from(ip.get(o..o + 16)?).ok()?,
                ))
            };
            let (proto, header) = past_headers(ip)?;
            (proto, a(8)?.into(), a(24)?.into(), header)
        }
    };
    let udp = ip.get(header..).filter(|p| p.len() >= 8)?;
    let port = |o: usize| u16::from_be_bytes([udp[o], udp[o + 1]]);
    // Of a segment the header comes back, too.
    let (data, seq) = match proto {
        UDP => (udp[8..].to_vec(), None),
        TCP => {
            let seq = u32::from_be_bytes(udp.get(4..8)?.try_into().unwrap());
            (udp.to_vec(), Some(seq))
        }
        _ => (Vec::new(), None),
    };
    let (errno, hard, info) = match (m.src, ty) {
        (IpAddress::Ipv4(_), 3) => {
            let (e, hard) = *V4.get(code as usize)?;
            (e, hard, if code == 4 { rest & 0xffff } else { 0 })
        }
        // Source quench and redirect
        (IpAddress::Ipv4(_), 4) => (EREMOTEIO, false, 0),
        (IpAddress::Ipv4(_), 5) => (EREMOTEIO, false, rest),
        // Not one about reassembly (icmp_unreach).
        (IpAddress::Ipv4(_), 11) if code == 1 => return None,
        (IpAddress::Ipv4(_), 11) => (EHOSTUNREACH, false, 0),
        (IpAddress::Ipv4(_), 12) => (EPROTO, true, rest >> 24),
        (IpAddress::Ipv6(_), 1) => {
            let (e, hard) = V6.get(code as usize).copied().unwrap_or((EPROTO, true));
            (e, hard, rest)
        }
        (IpAddress::Ipv6(_), 2) => (EMSGSIZE, false, rest),
        (IpAddress::Ipv6(_), 3) => (EHOSTUNREACH, false, rest),
        (IpAddress::Ipv6(_), 4) => (EPROTO, true, rest),
        (IpAddress::Ipv6(_), 0..128) => (EPROTO, false, rest),
        _ => return None,
    };
    Some(Report {
        proto,
        ip: ip.to_vec(),
        header,
        from: IpEndpoint::new(src, port(0)),
        to: IpEndpoint::new(dst, port(2)),
        offender: m.src,
        errno,
        seq,
        hard,
        ty,
        code,
        info,
        data,
        came_by_lo: false,
        own_on_lo: false,
    })
}

/// The protocol of the IPv6 packet `ip` and where it starts, past the
/// extension headers (ipv6_skip_exthdr). A later fragment's is unknown.
fn past_headers(ip: &[u8]) -> Option<(u8, usize)> {
    let (mut next, mut at) = (*ip.get(6)?, 40);
    while matches!(next, 0 | 43 | 44 | 51 | 60) {
        let h = ip.get(at..at + 2)?;
        let len = match next {
            44 if u16::from_be_bytes([*ip.get(at + 2)?, *ip.get(at + 3)?]) & !7 != 0 => break,
            44 => 8,
            51 => (h[1] as usize + 2) * 4,
            _ => (h[1] as usize + 1) * 8,
        };
        (next, at) = (h[0], at + len);
    }
    (next != 59).then_some((next, at))
}
