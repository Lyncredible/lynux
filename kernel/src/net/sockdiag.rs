//! NETLINK_SOCK_DIAG (Linux's sock_diag with inet_diag, tcp_diag, udp_diag,
//! raw_diag, unix_diag, packet_diag and netlink_diag): SOCK_DIAG_BY_FAMILY dumps and
//! lookups for AF_INET and AF_INET6, the older TCPDIAG_GETSOCK and the
//! bytecode filter that `ss` sends, and dumps for AF_UNIX, AF_PACKET and
//! AF_NETLINK.
//! Other families have no handler (ENOENT), as on a Linux without their
//! diag modules.
use super::netlink::{Done, Hdr, attr, msg};
use super::nlcheck::Fail;
use super::procnet::{Row, orphans, time_waits};
use super::raw::RawSocket;
use super::socket::{InetSocket, SocketOps};
use super::{NetNs, ipopts, sockopt};
use crate::errno::*;
use alloc::sync::Arc;
use alloc::vec::Vec;
use smoltcp::wire::{IpAddress, IpEndpoint};

const TCPDIAG_GETSOCK: u16 = 18;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const SOCK_DESTROY: u16 = 21;
const AF_MAX: u8 = 46;
const AF_UNSPEC: u8 = 0;
const INET_DIAG_PROTOCOL: u16 = 10;
const IPPROTO_RAW: u8 = 255;
const AF_UNIX: u8 = 1;
const AF_NETLINK: u8 = 16;
const AF_PACKET: u8 = 17;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const NLM_F_MULTI: u16 = 2;
const NLM_F_DUMP: u16 = 0x300;

// struct inet_diag_req_v2 and the older struct inet_diag_req.
const REQ_V2: usize = 56;
const REQ_OLD: usize = 60;
// The request's attributes.
const INET_DIAG_REQ_BYTECODE: u16 = 1;
const INET_DIAG_REQ_PROTOCOL: u16 = 3;

// Reply attributes.
const INET_DIAG_MEMINFO: u16 = 1;
const INET_DIAG_INFO: u16 = 2;
const INET_DIAG_CONG: u16 = 4;
const INET_DIAG_TOS: u16 = 5;
const INET_DIAG_TCLASS: u16 = 6;
const INET_DIAG_SKMEMINFO: u16 = 7;
const INET_DIAG_SHUTDOWN: u16 = 8;
const INET_DIAG_SKV6ONLY: u16 = 11;
const INET_DIAG_MARK: u16 = 15;
const INET_DIAG_CLASS_ID: u16 = 17;
const INET_DIAG_CGROUP_ID: u16 = 21;
const INET_DIAG_SOCKOPT: u16 = 22;

const IDIAG_TIMER_TIMEWAIT: u8 = 3;
const TCP_LISTEN: u8 = 10;
const TCP_CLOSE: u8 = 7;
const TCP_FIN_WAIT2: u8 = 5;
const TCP_SYN_RECV: u8 = 3;
const TCP_NEW_SYN_RECV: u8 = 12;
/// SOCK_BINDPORT_LOCK
const BINDPORT_LOCK: u32 = 8;

/// A socket as Lynux knows it, for a reply (`InetSocket::diag`).
pub struct Sock {
    pub v6: bool,
    pub stream: bool,
    /// TCP state, or for UDP ESTABLISHED (connected) or CLOSE.
    pub state: u8,
    pub local: IpEndpoint,
    pub remote: IpEndpoint,
    pub rq: u32,
    pub wq: u32,
    pub uid: u32,
    pub ino: u64,
    /// sk_shutdown: RCV_SHUTDOWN 1, SEND_SHUTDOWN 2.
    pub shutdown: u8,
    /// Its port was given to bind (SOCK_BINDPORT_LOCK).
    pub fixed: bool,
}

/// A TCP or UDP socket that is going: what its SKNLGRP_INET*_DESTROY group
/// hears once it is freed (sock_diag_broadcast_destroy, with
/// inet_diag_handler_get_info's message). Ports and addresses are as the
/// socket had them; the rest, as it ended.
#[derive(Clone)]
pub(crate) struct GoneNote {
    pub v6: bool,
    pub stream: bool,
    pub local: IpEndpoint,
    pub remote: IpEndpoint,
    pub ifindex: u32,
    pub cookie: u64,
    /// For TCP_INFO: the path's MTU and the headers' size.
    pub pmtu: u32,
    pub hdr: u32,
    /// TCP: the peer's FIN came, which counts in rcv_nxt.
    pub fin: bool,
    /// Someone was in its group as it closed (sock_diag_has_destroy_listeners).
    pub heard: bool,
}

/// SKNLGRP_INET_TCP_DESTROY and those after it.
pub(super) fn gone_group(v6: bool, stream: bool) -> u32 {
    1 + (!stream) as u32 + 2 * v6 as u32
}

impl GoneNote {
    /// The group and the message: SOCK_DIAG_BY_FAMILY with neither sequence
    /// nor port, the protocol, and TCP's TCP_INFO.
    pub(crate) fn message(
        &self,
        state: u8,
        rq: u32,
        wq: u32,
        info: Option<Vec<u8>>,
    ) -> (u32, Vec<u8>) {
        let head = Head {
            v6: self.v6,
            state,
            timer: 0,
            expires: 0,
            local: self.local,
            remote: self.remote,
            ifindex: self.ifindex,
            cookie: self.cookie,
            rq,
            wq,
            uid: 0,
            ino: 0,
        };
        let mut b = head.body();
        // Left zeroed, in any namespace.
        b[64..68].fill(0);
        attr(
            &mut b,
            INET_DIAG_PROTOCOL,
            &[if self.stream { 6 } else { 17 }],
        );
        if self.stream {
            attr(
                &mut b,
                INET_DIAG_INFO,
                &info.unwrap_or_else(super::tcpinfo::unused),
            );
        }
        let h = Hdr {
            ty: SOCK_DIAG_BY_FAMILY,
            flags: 0,
            seq: 0,
            pid: 0,
        };
        (
            gone_group(self.v6, self.stream),
            msg(SOCK_DIAG_BY_FAMILY, 0, &h, &b),
        )
    }
}

/// What the request asks (struct inet_diag_req_v2).
struct Req {
    family: u8,
    proto: u32,
    ext: u8,
    /// sdiag_raw_protocol, for raw lookups.
    raw_proto: u8,
    states: u32,
    sport: u16,
    dport: u16,
    src: [u8; 16],
    dst: [u8; 16],
    ifindex: u32,
    cookie: u64,
    bc: Option<Vec<u8>>,
}

/// One request (sock_diag_rcv_msg); replies go to `out`.
pub(super) fn request(
    ns: &Arc<NetNs>,
    h: &Hdr,
    b: &[u8],
    out: &mut Vec<Vec<u8>>,
) -> Result<Done, Fail> {
    match h.ty {
        TCPDIAG_GETSOCK => {
            // inet_diag_rcv_msg_compat: struct inet_diag_req, TCP. (Linux
            // has no DCCP any more: DCCPDIAG_GETSOCK is EINVAL.)
            if b.len() < REQ_OLD {
                return Err(EINVAL.into());
            }
            let dump = h.flags & NLM_F_DUMP != 0;
            let mut v2 = Vec::with_capacity(REQ_V2);
            // A dump is of both families (AF_UNSPEC); a lookup of its own.
            v2.push(if dump { AF_UNSPEC } else { b[0] });
            v2.extend_from_slice(&[6, b[3], 0]);
            v2.extend_from_slice(&b[52..56]);
            v2.extend_from_slice(&b[4..52]);
            let r = parse(&v2, &b[REQ_OLD..])?;
            inet(ns, h, r, dump, out)
        }
        SOCK_DIAG_BY_FAMILY | SOCK_DESTROY => {
            if b.len() < 2 {
                return Err(EINVAL.into());
            }
            if b[0] >= AF_MAX {
                return Err(EINVAL.into());
            }
            if b[0] == AF_UNIX {
                return unix(ns, h, b, out);
            }
            if b[0] == AF_PACKET {
                return packet(ns, h, b, out);
            }
            if b[0] == AF_NETLINK {
                return netlink(ns, h, b, out);
            }
            if !matches!(b[0], AF_INET | AF_INET6) {
                return Err(ENOENT.into());
            }
            // inet_diag_handler_cmd
            if b.len() < REQ_V2 {
                return Err(EINVAL.into());
            }
            let r = parse(&b[..REQ_V2], &b[REQ_V2..])?;
            let dump = h.ty == SOCK_DIAG_BY_FAMILY && h.flags & NLM_F_DUMP != 0;
            if h.ty == SOCK_DESTROY {
                return match r.proto {
                    6 | 17 => destroy(ns, &r).map(|_| Done::Ack).map_err(Fail::from),
                    255 => raw_destroy(ns, &r).map(|_| Done::Ack).map_err(Fail::from),
                    _ => Err(ENOENT.into()),
                };
            }
            inet(ns, h, r, dump, out)
        }
        _ => Err(EINVAL.into()),
    }
}

/// The request and its attributes (inet_diag_parse_attrs).
fn parse(b: &[u8], attrs: &[u8]) -> KResult<Req> {
    let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let mut r = Req {
        family: b[0],
        proto: b[1] as u32,
        ext: b[2],
        raw_proto: b[3],
        states: u32_at(4),
        sport: u16::from_be_bytes([b[8], b[9]]),
        dport: u16::from_be_bytes([b[10], b[11]]),
        src: b[12..28].try_into().unwrap(),
        dst: b[28..44].try_into().unwrap(),
        ifindex: u32_at(44),
        cookie: u32_at(48) as u64 | (u32_at(52) as u64) << 32,
        bc: None,
    };
    let mut off = 0;
    while off + 4 <= attrs.len() {
        let len = u16::from_le_bytes([attrs[off], attrs[off + 1]]) as usize;
        let ty = u16::from_le_bytes([attrs[off + 2], attrs[off + 3]]) & 0x3fff;
        if len < 4 || off + len > attrs.len() {
            break;
        }
        let data = &attrs[off + 4..off + len];
        match ty {
            INET_DIAG_REQ_PROTOCOL if data.len() != 4 => return Err(EINVAL),
            INET_DIAG_REQ_PROTOCOL => {
                r.proto = u32::from_le_bytes([data[0], data[1], data[2], data[3]])
            }
            INET_DIAG_REQ_BYTECODE => r.bc = Some(data.to_vec()),
            _ => {}
        }
        off += len.next_multiple_of(4);
    }
    Ok(r)
}

/// A dump or a lookup of TCP or UDP sockets.
fn inet(
    ns: &Arc<NetNs>,
    h: &Hdr,
    r: Req,
    dump: bool,
    out: &mut Vec<Vec<u8>>,
) -> Result<Done, Fail> {
    let admin = crate::task::cred::ns_capable(&ns.owner, crate::task::cred::CAP_NET_ADMIN);
    if r.proto == IPPROTO_RAW as u32 {
        return raw(ns, h, &r, dump, admin, out);
    }
    if !dump {
        return match r.proto {
            6 | 17 => one(ns, h, &r, admin, out)
                .map(|_| Done::Ack)
                .map_err(Fail::from),
            _ => Err(ENOENT.into()),
        };
    }
    if let Some(bc) = &r.bc {
        audit(bc, admin)?;
    }
    match r.proto {
        6 => tcp_dump(ns, h, &r, admin, out),
        17 => udp_dump(ns, h, &r, admin, out),
        // The dump ends with the error (__inet_diag_dump).
        _ => return Ok(Done::Dump(0, Some(ENOENT.into()))),
    }
    Ok(Done::Dump(0, None))
}

/// An address with a v4-mapped IPv6 one as IPv4.
fn unmap(a: IpAddress) -> IpAddress {
    match a {
        IpAddress::Ipv6(x) => x.to_ipv4_mapped().map_or(a, IpAddress::Ipv4),
        a => a,
    }
}

fn family(v6: bool) -> u8 {
    if v6 { AF_INET6 } else { AF_INET }
}

/// The address as idiag_src and idiag_dst have it: an IPv4 address in the
/// first word, an IPv6 socket's IPv4 peers as v4-mapped.
fn addr16(a: IpAddress, v6: bool) -> [u8; 16] {
    let mut b = [0u8; 16];
    match (a, v6) {
        (IpAddress::Ipv4(x), false) => b[..4].copy_from_slice(&x.octets()),
        (IpAddress::Ipv4(x), true) => b = x.to_ipv6_mapped().octets(),
        (IpAddress::Ipv6(x), _) => b = x.octets(),
    }
    b
}

/// A socket's option as getsockopt would give it.
fn opt(s: &dyn SocketOps, level: i32, name: i32, len: usize) -> Option<Vec<u8>> {
    let own = match level {
        1 => sockopt::get(s, name, len),
        _ => ipopts::get(s, level, name, len),
    };
    own.unwrap_or_else(|| s.getsockopt(level, name)).ok()
}

fn int(s: &dyn SocketOps, level: i32, name: i32) -> u32 {
    opt(s, level, name, 4)
        .and_then(|v| Some(u32::from_le_bytes(v.get(..4)?.try_into().ok()?)))
        .unwrap_or(0)
}

/// The fields a filter sees (struct inet_diag_entry).
struct Entry {
    v6: bool,
    saddr: [u8; 16],
    daddr: [u8; 16],
    sport: u16,
    dport: u16,
    ifindex: u32,
    userlocks: u32,
    mark: u32,
    cgroup: u64,
}

/// The head of a reply (struct inet_diag_msg) and the entry it's filtered
/// by.
struct Head {
    v6: bool,
    state: u8,
    timer: u8,
    expires: u32,
    local: IpEndpoint,
    remote: IpEndpoint,
    ifindex: u32,
    cookie: u64,
    rq: u32,
    wq: u32,
    uid: u32,
    ino: u64,
}

impl Head {
    fn body(&self) -> Vec<u8> {
        let mut m = Vec::with_capacity(72);
        m.extend_from_slice(&[family(self.v6), self.state, self.timer, 0]);
        m.extend_from_slice(&self.local.port.to_be_bytes());
        m.extend_from_slice(&self.remote.port.to_be_bytes());
        m.extend_from_slice(&addr16(self.local.addr, self.v6));
        m.extend_from_slice(&addr16(self.remote.addr, self.v6));
        m.extend_from_slice(&self.ifindex.to_le_bytes());
        m.extend_from_slice(&(self.cookie as u32).to_le_bytes());
        m.extend_from_slice(&((self.cookie >> 32) as u32).to_le_bytes());
        m.extend_from_slice(&self.expires.to_le_bytes());
        m.extend_from_slice(&self.rq.to_le_bytes());
        m.extend_from_slice(&self.wq.to_le_bytes());
        m.extend_from_slice(&crate::userns::munge(self.uid, false).to_le_bytes());
        m.extend_from_slice(&(self.ino as u32).to_le_bytes());
        m
    }
    fn entry(&self, userlocks: u32, mark: u32, cgroup: u64) -> Entry {
        Entry {
            v6: self.v6,
            saddr: addr16(self.local.addr, self.v6),
            daddr: addr16(self.remote.addr, self.v6),
            sport: self.local.port,
            dport: self.remote.port,
            ifindex: self.ifindex,
            userlocks,
            mark,
            cgroup,
        }
    }
}

/// A full socket: its head and attributes (inet_sk_diag_fill). `full`:
/// connection-oriented (inet_connection_sock), so with TCP_INFO and
/// congestion control.
struct Full<'a> {
    s: &'a dyn SocketOps,
    d: Sock,
    head: Head,
    full: bool,
    /// A raw socket's protocol (INET_DIAG_PROTOCOL).
    raw: Option<u8>,
}

/// Every socket of the namespace that a dump of `r` lists, in its order.
fn full_socks(ns: &NetNs, stream: bool) -> Vec<Arc<InetSocket>> {
    let all = ns.inet.lock();
    let socks = all.iter().filter_map(|w| w.upgrade());
    socks.filter(|s| s.kind().0 == stream).collect()
}

fn full<'a>(s: &'a InetSocket) -> Option<Full<'a>> {
    let d = s.diag()?;
    let ifindex = int(s, 1, 62); // SO_BINDTOIFINDEX
    let head = Head {
        v6: d.v6,
        state: d.state,
        timer: 0,
        expires: 0,
        local: d.local,
        remote: d.remote,
        ifindex,
        cookie: opt(s, 1, 57, 8) // SO_COOKIE
            .and_then(|v| Some(u64::from_le_bytes(v.get(..8)?.try_into().ok()?)))
            .unwrap_or(0),
        rq: d.rq,
        wq: d.wq,
        uid: d.uid,
        ino: d.ino,
    };
    // A TCP socket only bound is reported without its connection's state.
    let full = d.stream && d.state != TCP_CLOSE;
    Some(Full {
        s,
        d,
        head,
        full,
        raw: None,
    })
}

/// SO_COOKIE.
fn sock_cookie(s: &dyn SocketOps) -> u64 {
    opt(s, 1, 57, 8)
        .and_then(|v| Some(u64::from_le_bytes(v.get(..8)?.try_into().ok()?)))
        .unwrap_or(0)
}

fn raw_full(s: &RawSocket) -> Full<'_> {
    let d = s.diag();
    let head = Head {
        v6: d.v6,
        state: d.state,
        timer: 0,
        expires: 0,
        local: d.local,
        remote: d.remote,
        ifindex: int(s, 1, 62), // SO_BINDTOIFINDEX
        cookie: sock_cookie(s),
        rq: d.rq,
        wq: d.wq,
        uid: d.uid,
        ino: d.ino,
    };
    Full {
        s,
        d,
        head,
        full: false,
        raw: Some(s.diag_proto()),
    }
}

impl Full<'_> {
    fn entry(&self) -> Entry {
        let lock = if self.d.fixed { BINDPORT_LOCK } else { 0 };
        self.head.entry(lock, int(self.s, 1, 36), 1) // SO_MARK
    }

    fn reply(&self, h: &Hdr, flags: u16, ext: u8, admin: bool) -> Vec<u8> {
        let s = self.s;
        let mut b = self.head.body();
        attr(&mut b, INET_DIAG_SHUTDOWN, &[self.d.shutdown]);
        let has = |a: u16| ext as u32 & 1 << (a - 1) != 0;
        if has(INET_DIAG_TOS) {
            attr(&mut b, INET_DIAG_TOS, &[int(s, 0, 1) as u8]); // IP_TOS
        }
        if self.d.v6 {
            if has(INET_DIAG_TCLASS) {
                attr(&mut b, INET_DIAG_TCLASS, &[int(s, 41, 67) as u8]); // IPV6_TCLASS
            }
            if matches!(self.d.state, TCP_LISTEN | TCP_CLOSE) {
                attr(&mut b, INET_DIAG_SKV6ONLY, &[int(s, 41, 26) as u8]); // IPV6_V6ONLY
            }
        }
        if admin {
            attr(&mut b, INET_DIAG_MARK, &int(s, 1, 36).to_le_bytes());
        }
        if has(INET_DIAG_TCLASS) {
            // No net_cls classid: the priority (SO_PRIORITY).
            attr(&mut b, INET_DIAG_CLASS_ID, &int(s, 1, 12).to_le_bytes());
        }
        // The root cgroup's id: sockets aren't charged to others.
        attr(&mut b, INET_DIAG_CGROUP_ID, &1u64.to_le_bytes());
        attr(&mut b, INET_DIAG_SOCKOPT, &self.sockopt().to_le_bytes());
        let mem = opt(s, 1, 55, 36).unwrap_or_else(|| alloc::vec![0; 36]); // SO_MEMINFO
        let m = |i: usize| u32::from_le_bytes(mem[4 * i..4 * i + 4].try_into().unwrap());
        if has(INET_DIAG_MEMINFO) {
            // rmem_alloc, wmem_queued, forward_alloc, wmem_alloc.
            let mut v = Vec::new();
            for i in [0, 5, 4, 2] {
                v.extend_from_slice(&m(i).to_le_bytes());
            }
            attr(&mut b, INET_DIAG_MEMINFO, &v);
        }
        if has(INET_DIAG_SKMEMINFO) {
            attr(&mut b, INET_DIAG_SKMEMINFO, &mem[..36]);
        }
        if let Some(p) = self.raw {
            attr(&mut b, INET_DIAG_PROTOCOL, &[p]);
        }
        if self.full {
            if has(INET_DIAG_INFO) {
                let info = opt(s, 6, 11, 280).unwrap_or_default(); // TCP_INFO
                attr(&mut b, INET_DIAG_INFO, &info);
            }
            if has(INET_DIAG_CONG) {
                let mut c = opt(s, 6, 13, 16).unwrap_or_default(); // TCP_CONGESTION
                let n = c.iter().position(|&x| x == 0).unwrap_or(c.len());
                c.truncate(n);
                c.push(0);
                attr(&mut b, INET_DIAG_CONG, &c);
            }
        }
        msg(h.ty, flags, h, &b)
    }

    /// struct inet_diag_sockopt.
    fn sockopt(&self) -> u16 {
        let s = self.s;
        let on = |level, name| (int(s, level, name) != 0) as u16;
        // An IPv6 raw socket takes no IPv4 options: inet's defaults, with
        // hdrincl for IPPROTO_RAW (inet6_create).
        if self.raw.is_some() && self.d.v6 {
            return on(41, 78) << 2 // IPV6_FREEBIND
                | on(41, 36) << 3 // IPV6_HDRINCL
                | 1 << 4 // mc_loop
                | on(41, 75) << 5; // IPV6_TRANSPARENT
        }
        on(0, 11) // IP_RECVERR
            | (self.d.stream as u16) << 1 // is_icsk
            | on(0, 15) << 2 // IP_FREEBIND
            | on(0, 3) << 3 // IP_HDRINCL
            | on(0, 34) << 4 // IP_MULTICAST_LOOP
            | on(0, 19) << 5 // IP_TRANSPARENT
            | on(0, 49) << 6 // IP_MULTICAST_ALL
            | on(0, 22) << 7 // IP_NODEFRAG
            | on(0, 24) << 8 // IP_BIND_ADDRESS_NO_PORT
            | on(0, 26) << 9 // IP_RECVERR_RFC4884
    }
}

/// A socket without its program: one not yet accepted, an orphan, or one in
/// TIME-WAIT. Those in FIN-WAIT-2 or TIME-WAIT are timewait sockets, with
/// only their head.
struct Gone {
    head: Head,
    tw: bool,
    shutdown: u8,
    /// One not yet accepted: its smoltcp socket, live.
    child: Option<smoltcp::iface::SocketHandle>,
}

fn gone(ns: &NetNs, v6: bool) -> Vec<Gone> {
    let cookie = |r: &Row| {
        // Theirs, made up: stable while the connection lasts.
        let mut x: u64 = 0xcbf2_9ce4_8422_2325;
        for b in addr16(r.local.addr, v6)
            .iter()
            .chain(&addr16(r.remote.addr, v6))
        {
            x = (x ^ *b as u64).wrapping_mul(0x100_0000_01b3);
        }
        x ^ (r.local.port as u64) << 16 ^ r.remote.port as u64
    };
    let mut all = Vec::new();
    // Not yet accepted: open both ways, their program not yet known.
    for (r, h) in super::procnet::backlog_handles(ns, v6) {
        all.push(Gone {
            head: Head {
                v6,
                state: r.state,
                timer: 0,
                expires: 0,
                local: r.local,
                remote: r.remote,
                ifindex: 0,
                cookie: cookie(&r),
                rq: r.rx as u32,
                wq: r.tx as u32,
                uid: r.uid,
                ino: 0,
            },
            tw: false,
            // The peer's FIN has come (CLOSE_WAIT): RCV_SHUTDOWN.
            shutdown: (r.state == 8) as u8,
            child: Some(h),
        });
    }
    for r in orphans(ns, v6).iter().chain(time_waits(ns, v6).iter()) {
        let tw = r.left.is_some() || r.state == TCP_FIN_WAIT2;
        let expires = r.left.unwrap_or(if tw { 60_000 } else { 0 }) as u32;
        all.push(Gone {
            head: Head {
                v6,
                state: r.state,
                timer: if tw { IDIAG_TIMER_TIMEWAIT } else { 0 },
                expires,
                local: r.local,
                remote: r.remote,
                ifindex: 0,
                cookie: cookie(r),
                rq: if tw { 0 } else { r.rx as u32 },
                wq: if tw { 0 } else { r.tx as u32 },
                uid: if tw { 0 } else { r.uid },
                ino: 0,
            },
            tw,
            // Closed by its program.
            shutdown: 3,
            child: None,
        });
    }
    all
}

impl Gone {
    fn reply(&self, h: &Hdr, flags: u16, admin: bool) -> Vec<u8> {
        let mut b = self.head.body();
        if !self.tw {
            attr(&mut b, INET_DIAG_SHUTDOWN, &[self.shutdown]);
        }
        if admin {
            attr(&mut b, INET_DIAG_MARK, &0u32.to_le_bytes());
        }
        if !self.tw {
            attr(&mut b, INET_DIAG_CGROUP_ID, &1u64.to_le_bytes());
            let opts: u16 = if self.head.v6 { 0x12 } else { 0x52 };
            attr(&mut b, INET_DIAG_SOCKOPT, &opts.to_le_bytes());
        }
        msg(h.ty, flags, h, &b)
    }
}

/// Whether a socket of `v6` passes the request's family, ports and filter.
fn wanted(r: &Req, v6: bool, sport: u16, dport: Option<u16>, e: impl FnOnce() -> Entry) -> bool {
    if r.family != AF_UNSPEC && r.family != family(v6) {
        return false;
    }
    if r.sport != 0 && r.sport != sport {
        return false;
    }
    if let Some(d) = dport
        && r.dport != 0
        && r.dport != d
    {
        return false;
    }
    r.bc.as_deref().is_none_or(|bc| run(bc, &e()))
}

/// tcp_diag_dump: listeners, then sockets only bound, then the rest.
fn tcp_dump(ns: &NetNs, h: &Hdr, r: &Req, admin: bool, out: &mut Vec<Vec<u8>>) {
    let mut states = r.states;
    if states & 1 << TCP_SYN_RECV != 0 {
        states |= 1 << TCP_NEW_SYN_RECV;
    }
    let socks = full_socks(ns, true);
    let fulls: Vec<Full> = socks.iter().filter_map(|s| full(s)).collect();
    let ext = r.ext;
    // TCPF_LISTEN, not when asked for a peer's port.
    if states & 1 << TCP_LISTEN != 0 && r.dport == 0 {
        for f in fulls.iter().filter(|f| f.d.state == TCP_LISTEN) {
            if wanted(r, f.d.v6, f.head.local.port, None, || f.entry()) {
                out.push(f.reply(h, NLM_F_MULTI, ext, admin));
            }
        }
    }
    // TCPF_BOUND_INACTIVE
    if states & 1 << 13 != 0 {
        for f in fulls.iter().filter(|f| f.d.state == TCP_CLOSE) {
            // No port checks, as Linux.
            let any = Req {
                sport: 0,
                dport: 0,
                bc: r.bc.clone(),
                ..*r
            };
            if wanted(&any, f.d.v6, 0, None, || f.entry()) {
                out.push(f.reply(h, NLM_F_MULTI, ext, admin));
            }
        }
    }
    if states & !(1 << TCP_LISTEN) == 0 {
        return;
    }
    let others = |f: &&Full| !matches!(f.d.state, TCP_LISTEN | TCP_CLOSE);
    for f in fulls.iter().filter(others) {
        let (sport, dport) = (f.head.local.port, f.head.remote.port);
        if states & 1 << f.d.state != 0 && wanted(r, f.d.v6, sport, Some(dport), || f.entry()) {
            out.push(f.reply(h, NLM_F_MULTI, ext, admin));
        }
    }
    for v6 in [false, true] {
        for g in gone(ns, v6) {
            let (sport, dport) = (g.head.local.port, g.head.remote.port);
            if states & 1 << g.head.state != 0
                && wanted(r, v6, sport, Some(dport), || g.head.entry(0, 0, 0))
            {
                out.push(g.reply(h, NLM_F_MULTI, admin));
            }
        }
    }
}

/// udp_diag_dump: every bound UDP socket.
fn udp_dump(ns: &NetNs, h: &Hdr, r: &Req, admin: bool, out: &mut Vec<Vec<u8>>) {
    let socks = full_socks(ns, false);
    for f in socks.iter().filter_map(|s| full(s)) {
        let (sport, dport) = (f.head.local.port, f.head.remote.port);
        if r.states & 1 << f.d.state != 0 && wanted(r, f.d.v6, sport, Some(dport), || f.entry()) {
            out.push(f.reply(h, NLM_F_MULTI, r.ext, admin));
        }
    }
}

/// What a lookup found.
enum Found {
    Full(Arc<InetSocket>),
    Gone(Gone),
}

/// tcp_diag_find_one_icsk and the UDP lookups: the socket the id names,
/// if its cookie is the one given.
/// `as_tcp`: the request's addresses as TCP's lookup takes them, src the
/// socket's own (for UDP, udp_diag_destroy); else as udp_dump_one, the other
/// way round.
fn find(ns: &NetNs, r: &Req, as_tcp: bool) -> KResult<Found> {
    if !matches!(r.family, AF_INET | AF_INET6) {
        return Err(EINVAL);
    }
    let tcp = r.proto == 6;
    // An AF_INET6 request with v4-mapped addresses looks up IPv4 sockets.
    let v4m = |a: &[u8; 16]| a[..10] == [0; 10] && a[10..12] == [0xff; 2];
    let (v6, src, dst) = match r.family {
        AF_INET6 if as_tcp && v4m(&r.src) && v4m(&r.dst) => {
            let (mut s, mut d) = ([0u8; 16], [0u8; 16]);
            s[..4].copy_from_slice(&r.src[12..]);
            d[..4].copy_from_slice(&r.dst[12..]);
            (false, s, d)
        }
        f => (f == AF_INET6, r.src, r.dst),
    };
    let addr = |b: &[u8; 16]| match v6 {
        false => IpAddress::Ipv4(core::net::Ipv4Addr::new(b[0], b[1], b[2], b[3])),
        true => IpAddress::Ipv6(core::net::Ipv6Addr::from(*b)),
    };
    // TCP: a connection from dst to src, or a listener on src; UDP (its
    // addresses the other way round): the socket on dst that src reaches.
    let (me, peer) = match as_tcp {
        true => (
            IpEndpoint::new(addr(&src), r.sport),
            IpEndpoint::new(addr(&dst), r.dport),
        ),
        false => (
            IpEndpoint::new(addr(&dst), r.dport),
            IpEndpoint::new(addr(&src), r.sport),
        ),
    };
    // sock_diag_check_cookie: none given is ~0 in both words.
    let cookie_ok = |c: u64| r.cookie == u64::MAX || r.cookie == c;
    let stale = if as_tcp { ENOENT } else { ESTALE };
    let socks = full_socks(ns, tcp);
    // inet_sk_bound_dev_eq: a socket bound to a device only for it.
    let dev_ok = |f: &Full| f.head.ifindex == 0 || f.head.ifindex == r.ifindex;
    // An IPv6 socket's IPv4 addresses are its v4-mapped ones.
    let same = |a: IpAddress, b: IpAddress| a == b || unmap(a) == unmap(b);
    let local_ok = |f: &Full| {
        f.head.local.port == me.port
            && (same(f.head.local.addr, me.addr) || unmap(f.head.local.addr).is_unspecified())
            && dev_ok(f)
    };
    let remote_set = |f: &Full| !unmap(f.head.remote.addr).is_unspecified();
    // The best match, scored as compute_score: its own address over the
    // wildcard, a device over none, for UDP a connected socket over one not,
    // and for an IPv4 lookup, IPv4 sockets before IPv6 ones that take IPv4
    // too (not IPV6_V6ONLY).
    let pick = |want: &dyn Fn(&Full) -> bool| {
        let mut best: Option<(u32, Arc<InetSocket>, u64)> = None;
        for s in &socks {
            let Some(f) = full(s) else { continue };
            let fam_ok = f.d.v6 == v6 || (!v6 && int(s.as_ref(), 41, 26) == 0); // IPV6_V6ONLY
            if !fam_ok || !want(&f) {
                continue;
            }
            // Linux looks up its own address before the wildcard's.
            let own = same(f.head.local.addr, me.addr) as u32 * 16;
            let score = match tcp {
                true => own + 1 + (f.head.ifindex != 0) as u32 + (f.d.v6 == v6) as u32,
                false => {
                    own + 1
                        + (f.d.v6 == v6) as u32
                        + remote_set(&f) as u32 * 4
                        + (f.head.remote.port != 0) as u32 * 4
                        + (f.head.ifindex != 0) as u32 * 4
                }
            };
            if best.as_ref().is_none_or(|b| score > b.0) {
                best = Some((score, s.clone(), f.head.cookie));
            }
        }
        best.map(|(_, s, c)| (s, c))
    };
    let full_ok = |found: (Arc<InetSocket>, u64)| {
        if cookie_ok(found.1) {
            Ok(Found::Full(found.0))
        } else {
            Err(stale)
        }
    };
    let found = match tcp {
        // Not a socket only bound: Linux keeps those in the bind hash alone.
        true => pick(&|f| {
            !matches!(f.d.state, TCP_LISTEN | TCP_CLOSE)
                && f.head.local.port == me.port
                && f.head.remote.port == peer.port
                && same(f.head.local.addr, me.addr)
                && same(f.head.remote.addr, peer.addr)
                && dev_ok(f)
        }),
        false => pick(&|f| {
            local_ok(f)
                && (!remote_set(f) || same(f.head.remote.addr, peer.addr))
                && (f.head.remote.port == 0 || f.head.remote.port == peer.port)
        }),
    };
    if let Some(f) = found {
        return full_ok(f);
    }
    // inet_lookup: the established table (connections not yet accepted,
    // orphans and those in TIME-WAIT among them) before the listeners.
    if tcp {
        let mut g = gone(ns, v6);
        if !v6 {
            // Connections of IPv6 sockets to IPv4 peers.
            g.extend(gone(ns, true));
        }
        if let Some(g) = g.into_iter().find(|g| {
            g.head.local.port == me.port
                && g.head.remote.port == peer.port
                && same(g.head.local.addr, me.addr)
                && same(g.head.remote.addr, peer.addr)
        }) {
            return if cookie_ok(g.head.cookie) {
                Ok(Found::Gone(g))
            } else {
                Err(stale)
            };
        }
        if let Some(f) = pick(&|f| f.d.state == TCP_LISTEN && local_ok(f)) {
            return full_ok(f);
        }
    }
    Err(ENOENT)
}

/// tcp_diag_dump_one and udp_diag_dump_one.
fn one(ns: &NetNs, h: &Hdr, r: &Req, admin: bool, out: &mut Vec<Vec<u8>>) -> KResult<()> {
    match find(ns, r, r.proto == 6)? {
        Found::Full(s) => {
            let f = full(&s).ok_or(ENOENT)?;
            out.push(f.reply(h, 0, r.ext, admin));
        }
        Found::Gone(g) => out.push(g.reply(h, 0, admin)),
    }
    Ok(())
}

/// SOCK_DESTROY (tcp_diag_destroy and tcp_abort, udp_diag_destroy and
/// udp_abort): the socket is closed, ECONNABORTED for its program.
fn destroy(ns: &NetNs, r: &Req) -> KResult<()> {
    // udp_diag_destroy takes the addresses as TCP does, not as
    // udp_dump_one, and a cookie that doesn't match is ENOENT.
    let found = find(ns, r, true)?;
    if !crate::task::cred::ns_capable(&ns.owner, crate::task::cred::CAP_NET_ADMIN) {
        return Err(EPERM);
    }
    match found {
        Found::Full(s) => s.diag_abort(),
        // A connection in TIME-WAIT or waiting for a FIN is dropped; other
        // orphans are dead already, which tcp_abort leaves.
        Found::Gone(g) if g.tw => ns.with(|s| s.forget_time_wait(g.head.local, g.head.remote)),
        // One not yet accepted is reset, if it is still waiting: its
        // program will find it closed.
        Found::Gone(Gone {
            child: Some(h),
            head,
            ..
        }) => {
            ns.with(|s| s.abort_child(h, head.local, head.remote));
        }
        Found::Gone(_) => {}
    }
    Ok(())
}

// The filter's operations (struct inet_diag_bc_op: code, yes, no).
const BC_NOP: u8 = 0;
const BC_JMP: u8 = 1;
const BC_S_GE: u8 = 2;
const BC_S_LE: u8 = 3;
const BC_D_GE: u8 = 4;
const BC_D_LE: u8 = 5;
const BC_AUTO: u8 = 6;
const BC_S_COND: u8 = 7;
const BC_D_COND: u8 = 8;
const BC_DEV_COND: u8 = 9;
const BC_MARK_COND: u8 = 10;
const BC_S_EQ: u8 = 11;
const BC_D_EQ: u8 = 12;
const BC_CGROUP_COND: u8 = 13;

fn op(bc: &[u8], at: usize) -> (u8, usize, usize) {
    let yes = bc[at + 1] as usize;
    let no = u16::from_le_bytes([bc[at + 2], bc[at + 3]]) as usize;
    (bc[at], yes, no)
}

/// Every jump of the program lands on an operation or its end (valid_cc).
fn valid_cc(bc: &[u8], cc: usize) -> bool {
    let (mut at, mut len) = (0usize, bc.len() as isize);
    while len >= 0 {
        if cc as isize > len {
            return false;
        }
        if cc as isize == len {
            return true;
        }
        let yes = op(bc, at).1;
        if yes < 4 || yes & 3 != 0 {
            return false;
        }
        len -= yes as isize;
        at += yes;
    }
    false
}

/// inet_diag_bc_audit
fn audit(bc: &[u8], admin: bool) -> KResult<()> {
    if bc.len() < 4 {
        return Err(EINVAL);
    }
    let (mut at, mut len) = (0usize, bc.len() as isize);
    while len > 0 {
        if len < 4 {
            return Err(EINVAL);
        }
        let (code, yes, no) = op(bc, at);
        let mut min = 4isize;
        let rest = &bc[at + 4..];
        match code {
            BC_S_COND | BC_D_COND => {
                // struct inet_diag_hostcond: family, prefix_len, port, addr.
                min += 8;
                if len < min {
                    return Err(EINVAL);
                }
                let alen = match rest[0] {
                    AF_UNSPEC => 0,
                    AF_INET => 4,
                    AF_INET6 => 16,
                    _ => return Err(EINVAL),
                };
                min += alen;
                if len < min || rest[1] as isize > 8 * alen {
                    return Err(EINVAL);
                }
            }
            BC_DEV_COND => min += 4,
            BC_S_EQ | BC_S_GE | BC_S_LE | BC_D_EQ | BC_D_GE | BC_D_LE => min += 4,
            BC_MARK_COND if !admin => return Err(EPERM),
            BC_MARK_COND => min += 8,
            BC_CGROUP_COND => min += 8,
            BC_AUTO | BC_JMP | BC_NOP => {}
            _ => return Err(EINVAL),
        }
        if len < min {
            return Err(EINVAL);
        }
        let (yes, no) = (yes as isize, no as isize);
        if code != BC_NOP {
            if no < min || no > len + 4 || no & 3 != 0 {
                return Err(EINVAL);
            }
            if no < len && !valid_cc(bc, (len - no) as usize) {
                return Err(EINVAL);
            }
        }
        if yes < min || yes > len + 4 || yes & 3 != 0 {
            return Err(EINVAL);
        }
        at += yes as usize;
        len -= yes;
    }
    if len == 0 { Ok(()) } else { Err(EINVAL) }
}

/// bitstring_match: the first `bits` bits are the same.
fn prefix(a: &[u8], b: &[u8], bits: usize) -> bool {
    let (bytes, rest) = (bits / 8, bits % 8);
    if a[..bytes] != b[..bytes] {
        return false;
    }
    rest == 0 || (a[bytes] ^ b[bytes]) & (0xff << (8 - rest)) == 0
}

/// inet_diag_bc_run: whether the program accepts the socket.
fn run(bc: &[u8], e: &Entry) -> bool {
    let (mut at, mut len) = (0usize, bc.len() as isize);
    while len > 0 {
        let (code, yes_off, no_off) = op(bc, at);
        let arg = |k: usize| &bc[at + 4 + k..];
        let port = || u16::from_le_bytes([bc[at + 6], bc[at + 7]]);
        let yes = match code {
            BC_NOP => true,
            BC_JMP => false,
            BC_S_EQ => e.sport == port(),
            BC_S_GE => e.sport >= port(),
            BC_S_LE => e.sport <= port(),
            BC_D_EQ => e.dport == port(),
            BC_D_GE => e.dport >= port(),
            BC_D_LE => e.dport <= port(),
            BC_AUTO => e.userlocks & BINDPORT_LOCK == 0,
            BC_S_COND | BC_D_COND => {
                let c = arg(0);
                let (fam, plen) = (c[0], c[1] as usize);
                let cport = i32::from_le_bytes(c[4..8].try_into().unwrap());
                let (mine, addr) = match code {
                    BC_S_COND => (e.sport, &e.saddr),
                    _ => (e.dport, &e.daddr),
                };
                let caddr = &c[8..];
                if cport != -1 && cport != mine as i32 {
                    false
                } else if fam != AF_UNSPEC && fam != family(e.v6) {
                    // An IPv4 condition matches IPv4 peers of IPv6 sockets.
                    e.v6 && fam == AF_INET
                        && addr[..10] == [0; 10]
                        && addr[10..12] == [0xff; 2]
                        && prefix(&addr[12..], caddr, plen)
                } else {
                    plen == 0 || prefix(addr, caddr, plen)
                }
            }
            BC_DEV_COND => e.ifindex == u32::from_le_bytes(arg(0)[..4].try_into().unwrap()),
            BC_MARK_COND => {
                let c = arg(0);
                let mark = u32::from_le_bytes(c[..4].try_into().unwrap());
                let mask = u32::from_le_bytes(c[4..8].try_into().unwrap());
                e.mark & mask == mark
            }
            BC_CGROUP_COND => e.cgroup == u64::from_le_bytes(arg(0)[..8].try_into().unwrap()),
            _ => true,
        };
        let step = if yes { yes_off } else { no_off };
        len -= step as isize;
        at += step;
    }
    len == 0
}

/// raw_diag: a dump of the family's raw sockets, whatever their state and
/// protocol (sdiag_raw_protocol is for lookups), or the one a lookup names.
fn raw(
    ns: &NetNs,
    h: &Hdr,
    r: &Req,
    dump: bool,
    admin: bool,
    out: &mut Vec<Vec<u8>>,
) -> Result<Done, Fail> {
    // raw_diag_get_hinfo
    if !matches!(r.family, AF_INET | AF_INET6) {
        return Err(EINVAL.into());
    }
    if !dump {
        let s = raw_find(ns, r)?;
        out.push(raw_full(&s).reply(h, 0, r.ext, admin));
        return Ok(Done::Ack);
    }
    if let Some(bc) = &r.bc {
        audit(bc, admin)?;
    }
    for s in super::raw::diag_socks(ns, r.family == AF_INET6) {
        let f = raw_full(&s);
        let (sport, dport) = (f.head.local.port, f.head.remote.port);
        if wanted(r, f.d.v6, sport, Some(dport), || f.entry()) {
            out.push(f.reply(h, NLM_F_MULTI, r.ext, admin));
        }
    }
    Ok(Done::Dump(0, None))
}

/// raw_sock_get (raw_v4_match, raw_v6_match): of the protocol asked, not
/// connected elsewhere, bound to the source or nothing, and to the device
/// or none. Cookies aren't checked.
fn raw_find(ns: &NetNs, r: &Req) -> KResult<Arc<RawSocket>> {
    let v6 = r.family == AF_INET6;
    let addr = |b: &[u8; 16]| match v6 {
        false => IpAddress::Ipv4(core::net::Ipv4Addr::new(b[0], b[1], b[2], b[3])),
        true => IpAddress::Ipv6(core::net::Ipv6Addr::from(*b)),
    };
    let (src, dst) = (addr(&r.src), addr(&r.dst));
    // Newest first, as the protocol's table holds them.
    let socks = super::raw::diag_socks(ns, v6);
    let found = socks.into_iter().rev().find(|s| {
        let f = raw_full(s);
        s.diag_proto() == r.raw_proto
            && (f.head.remote.addr.is_unspecified() || f.head.remote.addr == dst)
            && (f.head.local.addr.is_unspecified() || f.head.local.addr == src)
            && (f.head.ifindex == 0 || f.head.ifindex == r.ifindex)
    });
    found.ok_or(ENOENT)
}

/// raw_diag_destroy: raw_abort.
fn raw_destroy(ns: &NetNs, r: &Req) -> KResult<()> {
    if !matches!(r.family, AF_INET | AF_INET6) {
        return Err(EINVAL);
    }
    let s = raw_find(ns, r)?;
    if !crate::task::cred::ns_capable(&ns.owner, crate::task::cred::CAP_NET_ADMIN) {
        return Err(EPERM);
    }
    s.diag_abort();
    Ok(())
}

// unix_diag: struct unix_diag_req and its attributes.
const UNIX_REQ: usize = 24;
const UNIX_DIAG_NAME: u16 = 0;
const UNIX_DIAG_VFS: u16 = 1;
const UNIX_DIAG_PEER: u16 = 2;
const UNIX_DIAG_ICONS: u16 = 3;
const UNIX_DIAG_RQLEN: u16 = 4;
const UNIX_DIAG_MEMINFO: u16 = 5;
const UNIX_DIAG_SHUTDOWN: u16 = 6;
const UNIX_DIAG_UID: u16 = 7;

/// unix_diag_handler_dump: a dump of the namespace's unix sockets in
/// `udiag_states`, or one by inode and cookie. They can't be destroyed.
fn unix(ns: &NetNs, h: &Hdr, b: &[u8], out: &mut Vec<Vec<u8>>) -> Result<Done, Fail> {
    if h.ty == SOCK_DESTROY {
        return Err(EOPNOTSUPP.into());
    }
    if b.len() < UNIX_REQ {
        return Err(EINVAL.into());
    }
    let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap_or_default());
    let (states, ino, show) = (u32_at(4), u32_at(8), u32_at(12));
    let cookie = u32_at(16) as u64 | (u32_at(20) as u64) << 32;
    let (socks, embryos) = super::unix::diag_socks(ns.id);
    if h.flags & NLM_F_DUMP != 0 {
        for s in &socks {
            let d = s.diag(&embryos);
            if states & 1 << d.state != 0 {
                out.push(unix_reply(h, NLM_F_MULTI, s, &d, show));
            }
        }
        return Ok(Done::Dump(0, None));
    }
    // unix_diag_get_exact
    if ino == 0 {
        return Err(EINVAL.into());
    }
    let s = socks
        .iter()
        .find(|s| s.diag_ino() as u32 == ino)
        .ok_or(ENOENT)?;
    if cookie != u64::MAX && cookie != sock_cookie(&**s) {
        return Err(ESTALE.into());
    }
    let d = s.diag(&embryos);
    out.push(unix_reply(h, 0, s, &d, show));
    Ok(Done::Ack)
}

/// sk_diag_fill.
fn unix_reply(
    h: &Hdr,
    flags: u16,
    s: &super::unix::UnixSocket,
    d: &super::unix::Diag,
    show: u32,
) -> Vec<u8> {
    let mut b = Vec::with_capacity(64);
    b.extend_from_slice(&[AF_UNIX, d.ty, d.state, 0]);
    b.extend_from_slice(&(d.ino as u32).to_le_bytes());
    let cookie = sock_cookie(s);
    b.extend_from_slice(&(cookie as u32).to_le_bytes());
    b.extend_from_slice(&((cookie >> 32) as u32).to_le_bytes());
    let has = |bit: u32| show & bit != 0;
    if has(1)
        && let Some(n) = &d.name
    {
        attr(&mut b, UNIX_DIAG_NAME, n);
    }
    if has(2)
        && let Some((dev, ino)) = d.vfs
    {
        let mut v = (ino as u32).to_le_bytes().to_vec();
        v.extend_from_slice(&(crate::fs::kdev(dev) as u32).to_le_bytes());
        attr(&mut b, UNIX_DIAG_VFS, &v);
    }
    if has(4)
        && let Some(p) = d.peer
    {
        attr(&mut b, UNIX_DIAG_PEER, &(p as u32).to_le_bytes());
    }
    if has(8)
        && let Some(icons) = &d.icons
    {
        let v: Vec<u8> = icons
            .iter()
            .flat_map(|i| (*i as u32).to_le_bytes())
            .collect();
        attr(&mut b, UNIX_DIAG_ICONS, &v);
    }
    if has(16) {
        let mut v = d.rq.0.to_le_bytes().to_vec();
        v.extend_from_slice(&d.rq.1.to_le_bytes());
        attr(&mut b, UNIX_DIAG_RQLEN, &v);
    }
    if has(32) {
        let mut mem = opt(s, 1, 55, 36).unwrap_or_default(); // SO_MEMINFO
        mem.resize(36, 0);
        attr(&mut b, UNIX_DIAG_MEMINFO, &mem);
    }
    attr(&mut b, UNIX_DIAG_SHUTDOWN, &[d.shutdown]);
    if has(64) {
        attr(
            &mut b,
            UNIX_DIAG_UID,
            &crate::userns::munge(d.uid, false).to_le_bytes(),
        );
    }
    msg(h.ty, flags, h, &b)
}

/// packet_diag_handler_dump: dumps only, with no protocol; nothing can be
/// destroyed.
fn packet(ns: &NetNs, h: &Hdr, b: &[u8], out: &mut Vec<Vec<u8>>) -> Result<Done, Fail> {
    if h.ty == SOCK_DESTROY {
        return Err(EOPNOTSUPP.into());
    }
    // struct packet_diag_req
    if b.len() < 20 {
        return Err(EINVAL.into());
    }
    if b[1] != 0 {
        return Err(EINVAL.into());
    }
    if h.flags & NLM_F_DUMP == 0 {
        return Err(EOPNOTSUPP.into());
    }
    let show = u32::from_le_bytes(b[8..12].try_into().unwrap_or_default());
    // may_report_filterinfo
    let admin = crate::task::cred::ns_capable(&ns.owner, crate::task::cred::CAP_NET_ADMIN);
    for s in super::packet::diag_socks(ns.id) {
        let (ty, proto, ino) = s.diag_head();
        let mut m = alloc::vec![AF_PACKET, ty];
        m.extend_from_slice(&proto.to_le_bytes());
        m.extend_from_slice(&(ino as u32).to_le_bytes());
        let cookie = sock_cookie(&*s);
        m.extend_from_slice(&(cookie as u32).to_le_bytes());
        m.extend_from_slice(&((cookie >> 32) as u32).to_le_bytes());
        s.diag_attrs(show, &mut m);
        if show & 0x10 != 0 {
            let mut mem = opt(&*s, 1, 55, 36).unwrap_or_default(); // SO_MEMINFO
            mem.resize(36, 0);
            attr(&mut m, 6, &mem); // PACKET_DIAG_MEMINFO
        }
        if show & 0x20 != 0 {
            // sock_diag_put_filterinfo: an empty attribute for a caller who
            // may not see filters.
            if !admin {
                attr(&mut m, 7, &[]); // PACKET_DIAG_FILTER
            } else if let Some(f) = s.diag_filter() {
                attr(&mut m, 7, &f);
            }
        }
        out.push(msg(h.ty, NLM_F_MULTI, h, &m));
    }
    Ok(Done::Dump(0, None))
}

/// netlink_diag_handler_dump: dumps only, of one protocol or all
/// (NDIAG_PROTO_ALL); nothing can be destroyed. Each protocol lists its
/// bound sockets, then its group members, bound or not, as Linux 7.0 walks
/// the hash and then mc_list (a bound member comes twice).
fn netlink(ns: &NetNs, h: &Hdr, b: &[u8], out: &mut Vec<Vec<u8>>) -> Result<Done, Fail> {
    if h.ty == SOCK_DESTROY {
        return Err(EOPNOTSUPP.into());
    }
    // struct netlink_diag_req
    if b.len() < 20 {
        return Err(EINVAL.into());
    }
    if h.flags & NLM_F_DUMP == 0 {
        return Err(EOPNOTSUPP.into());
    }
    let want = b[1];
    if want != 255 && want >= 32 {
        // MAX_LINKS
        return Ok(Done::Dump(0, Some(ENOENT.into())));
    }
    let show = u32::from_le_bytes(b[8..12].try_into().unwrap_or_default());
    let mut socks = super::netlink::diag_socks(ns.id);
    socks.retain(|(_, d)| want == 255 || d.proto == want);
    socks.sort_by_key(|(_, d)| (d.proto, d.pid));
    // The kernel's sockets come first: SOCK_DGRAM, port 0, no groups.
    for (proto, ino, cookie) in super::netlink::kernel_socks(ns.id) {
        if want != 255 && proto != want {
            continue;
        }
        let mut m = alloc::vec![AF_NETLINK, 2, proto, 7];
        m.extend_from_slice(&[0u8; 12]);
        m.extend_from_slice(&(ino as u32).to_le_bytes());
        m.extend_from_slice(&(cookie as u32).to_le_bytes());
        m.extend_from_slice(&((cookie >> 32) as u32).to_le_bytes());
        if show & 1 != 0 {
            attr(&mut m, 0, &[0u8; 36]); // NETLINK_DIAG_MEMINFO
        }
        if show & 8 != 0 {
            attr(&mut m, 4, &0u32.to_le_bytes()); // NETLINK_DIAG_FLAGS
        }
        out.push(msg(h.ty, NLM_F_MULTI, h, &m));
    }
    let mut rows: Vec<(u8, bool, usize)> = Vec::new();
    for (k, (_, d)) in socks.iter().enumerate() {
        if d.pid != 0 {
            rows.push((d.proto, false, k));
        }
        if d.groups != 0 {
            rows.push((d.proto, true, k));
        }
    }
    rows.sort_by_key(|r| (r.0, r.1));
    for (_, _, k) in rows {
        let (s, d) = &socks[k];
        // struct netlink_diag_msg
        let mut m = alloc::vec![AF_NETLINK, d.ty, d.proto, d.state];
        m.extend_from_slice(&d.pid.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes()); // dst_portid: the kernel
        m.extend_from_slice(&d.dst_group.to_le_bytes());
        m.extend_from_slice(&(d.ino as u32).to_le_bytes());
        let cookie = sock_cookie(&**s);
        m.extend_from_slice(&(cookie as u32).to_le_bytes());
        m.extend_from_slice(&((cookie >> 32) as u32).to_le_bytes());
        if show & 2 != 0 && d.group_set {
            attr(&mut m, 1, &d.groups.to_le_bytes()); // NETLINK_DIAG_GROUPS
        }
        if show & 1 != 0 {
            let mut mem = opt(&**s, 1, 55, 36).unwrap_or_default(); // SO_MEMINFO
            mem.resize(36, 0);
            attr(&mut m, 0, &mem); // NETLINK_DIAG_MEMINFO
        }
        if show & 8 != 0 {
            attr(&mut m, 4, &d.flags.to_le_bytes()); // NETLINK_DIAG_FLAGS
        }
        out.push(msg(h.ty, NLM_F_MULTI, h, &m));
    }
    Ok(Done::Dump(0, None))
}
