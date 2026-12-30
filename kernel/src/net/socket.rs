//! BSD socket objects: AF_INET/AF_INET6 TCP/UDP over smoltcp.
use super::cmsg::SendCtl;
use super::reuse::Member;
use super::rules::{Flow, bits};
use super::{NET_WQ, NetNs, Stack};
use crate::errno::*;
use crate::fs::*;
use crate::sync::SpinLock;
use crate::task::wait::{WaitError, WaitQueue, wait_event};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};
use smoltcp::iface::SocketHandle;
use smoltcp::socket::{tcp, udp};
use smoltcp::wire::{IpAddress, IpEndpoint, IpListenEndpoint, IpVersion};

pub const AF_UNIX: u16 = 1;
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;
pub const SOCK_STREAM: u32 = 1;
pub const SOCK_DGRAM: u32 = 2;

pub const MSG_OOB: u32 = 1;
pub const MSG_MORE: u32 = 0x8000;
pub const MSG_PEEK: u32 = 2;
pub const MSG_TRUNC: u32 = 0x20;
pub const MSG_DONTWAIT: u32 = 0x40;
const MSG_DONTROUTE: u32 = 4;
pub const MSG_WAITALL: u32 = 0x100;
pub const MSG_NOSIGNAL: u32 = 0x4000;
pub const POLLRDHUP: u16 = 0x2000;

pub const SOL_SOCKET: i32 = 1;
const SO_TYPE: i32 = 3;
const SO_ERROR: i32 = 4;
const SO_SNDBUF: i32 = 7;
const SO_RCVBUF: i32 = 8;
const SO_DOMAIN: i32 = 39;
const SO_ACCEPTCONN: i32 = 30;
const IPPROTO_TCP: i32 = 6;
pub const IPPROTO_IPV6: i32 = 41;
const IPV6_V6ONLY: i32 = 26;
const TCP_NODELAY: i32 = 1;

const TCP_RX: usize = 256 * 1024;
const TCP_TX: usize = 128 * 1024;

#[derive(Clone, Debug, PartialEq)]
pub enum SockAddr {
    Unspec,
    Inet(Ipv4Addr, u16),
    /// Address, port, scope id.
    Inet6(Ipv6Addr, u16, u32),
    Unix(alloc::string::String),
    /// Port id, multicast groups.
    Netlink(u32, u32),
    /// Another family's sockaddr, as is (AF_PACKET's sockaddr_ll).
    Raw(Vec<u8>),
}

impl SockAddr {
    pub fn from_user(addr: u64, len: u32) -> KResult<SockAddr> {
        if len < 2 {
            return Err(EINVAL);
        }
        let b = crate::uaccess::read_vec(addr, (len as usize).min(128))?;
        match u16::from_le_bytes([b[0], b[1]]) {
            0 => Ok(SockAddr::Unspec),
            AF_INET => {
                if b.len() < 16 {
                    return Err(EINVAL);
                }
                Ok(SockAddr::Inet(
                    Ipv4Addr::new(b[4], b[5], b[6], b[7]),
                    u16::from_be_bytes([b[2], b[3]]),
                ))
            }
            AF_UNIX => {
                let p = &b[2..];
                let end = p.iter().position(|&c| c == 0).unwrap_or(p.len());
                // Abstract names start with NUL: keep them as "@name".
                let s = if end == 0 && p.len() > 1 {
                    let mut s = alloc::string::String::from("@");
                    s.push_str(&alloc::string::String::from_utf8_lossy(&p[1..]));
                    s
                } else {
                    alloc::string::String::from_utf8_lossy(&p[..end]).into_owned()
                };
                Ok(SockAddr::Unix(s))
            }
            AF_INET6 => {
                if b.len() < 24 {
                    return Err(EINVAL);
                }
                let a: [u8; 16] = b[8..24].try_into().unwrap();
                let scope = b
                    .get(24..28)
                    .map_or(0, |s| u32::from_le_bytes(s.try_into().unwrap()));
                Ok(SockAddr::Inet6(
                    Ipv6Addr::from(a),
                    u16::from_be_bytes([b[2], b[3]]),
                    scope,
                ))
            }
            super::netlink::AF_NETLINK => {
                if b.len() < 12 {
                    return Err(EINVAL);
                }
                let w = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
                Ok(SockAddr::Netlink(w(4), w(8)))
            }
            super::packet::AF_PACKET => Ok(SockAddr::Raw(b)),
            _ => Err(EAFNOSUPPORT),
        }
    }
    /// Where to send; `inet`: by an IPv4 UDP socket, which takes no family
    /// for its own (udp_sendmsg).
    pub fn dest(addr: u64, len: u32, inet: impl Fn() -> bool) -> KResult<SockAddr> {
        let a = SockAddr::from_user(addr, len)?;
        if a != SockAddr::Unspec || !inet() {
            return Ok(a);
        }
        if len < 16 {
            return Err(EINVAL);
        }
        let port: [u8; 2] = crate::uaccess::read(addr + 2)?;
        let ip: [u8; 4] = crate::uaccess::read(addr + 4)?;
        Ok(SockAddr::Inet(ip.into(), u16::from_be_bytes(port)))
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            SockAddr::Raw(b) => b.clone(),
            SockAddr::Unspec => vec![0, 0],
            SockAddr::Inet(ip, port) => {
                let mut v = vec![0u8; 16];
                v[..2].copy_from_slice(&AF_INET.to_le_bytes());
                v[2..4].copy_from_slice(&port.to_be_bytes());
                v[4..8].copy_from_slice(&ip.octets());
                v
            }
            SockAddr::Inet6(ip, port, scope) => {
                let mut v = vec![0u8; 28];
                v[..2].copy_from_slice(&AF_INET6.to_le_bytes());
                v[2..4].copy_from_slice(&port.to_be_bytes());
                v[8..24].copy_from_slice(&ip.octets());
                v[24..28].copy_from_slice(&scope.to_le_bytes());
                v
            }
            SockAddr::Netlink(pid, groups) => {
                let mut v = vec![0u8; 12];
                v[..2].copy_from_slice(&super::netlink::AF_NETLINK.to_le_bytes());
                v[4..8].copy_from_slice(&pid.to_le_bytes());
                v[8..12].copy_from_slice(&groups.to_le_bytes());
                v
            }
            SockAddr::Unix(p) => {
                let mut v = AF_UNIX.to_le_bytes().to_vec();
                if let Some(a) = p.strip_prefix('@') {
                    v.push(0);
                    v.extend_from_slice(a.as_bytes());
                } else if !p.is_empty() {
                    v.extend_from_slice(p.as_bytes());
                    v.push(0);
                }
                v
            }
        }
    }
    /// Store into a user sockaddr buffer with value-result length.
    pub fn to_user(&self, addr: u64, lenp: u64) -> KResult<()> {
        name_to_user(&self.to_bytes(), addr, lenp)
    }
}

/// Store a sockaddr's bytes with a value-result length.
pub fn name_to_user(b: &[u8], addr: u64, lenp: u64) -> KResult<()> {
    if addr == 0 || lenp == 0 {
        return Ok(());
    }
    let len: u32 = crate::uaccess::read(lenp)?;
    let n = (len as usize).min(b.len());
    crate::uaccess::write_bytes(addr, &b[..n])?;
    crate::uaccess::write::<u32>(lenp, b.len() as u32)
}

/// Ancillary data carried by sendmsg/recvmsg.
#[derive(Default)]
pub struct Ancillary {
    /// SCM_RIGHTS: open files in flight.
    pub fds: Vec<Arc<crate::fd::File>>,
    /// SCM_CREDENTIALS (pid, uid, gid), delivered when SO_PASSCRED is set.
    pub cred: Option<[u32; 3]>,
    /// SCM_PIDFD: the sender, when SO_PASSPIDFD is set.
    pub pidfd: Option<crate::pidfd::PidRef>,
    /// SCM_INQ, the last one: what is left to read, when SO_INQ is set.
    pub inq: Option<u32>,
    /// Other control messages, received or to send: (level, type, data).
    pub extra: Vec<(i32, i32, Vec<u8>)>,
    /// When the data received arrived (CLOCK_REALTIME ns), if known.
    pub stamp: Option<u64>,
}

/// Operations shared by all socket families.
pub trait SocketOps: Send + Sync {
    /// The network namespace the socket belongs to.
    fn netns(&self) -> Arc<NetNs>;
    fn timeouts(&self) -> &super::timeout::Timeouts;
    /// A setsockopt succeeded (listeners refresh what new connections
    /// copy).
    fn options_changed(&self) {}
    /// SO_MEMINFO's receive memory and drops, where kept (UDP).
    fn meminfo(&self) -> Option<(u32, u32)> {
        None
    }
    /// Make `e` the pending error.
    fn set_error(&self, _e: Errno) {}
    /// When the data of the last receive arrived (CLOCK_REALTIME ns), for
    /// sockets that do not put it in their Ancillary.
    fn rx_stamp(&self) -> Option<u64> {
        None
    }
    /// Bytes left to read, for sockets that report it with a receive
    /// (Linux's msg_get_inq: TCP and unix streams).
    fn inq(&self) -> Option<usize> {
        None
    }
    fn is_tcp(&self) -> bool {
        false
    }
    /// SIOCINQ, SIOCOUTQ, SIOCOUTQNSD and SIOCATMARK.
    fn queue_ioctl(&self, cmd: u32) -> KResult<usize> {
        let _ = cmd;
        Err(ENOTTY)
    }
    /// Its file has a new owner (F_SETOWN).
    fn owned(&self, _: crate::fasync::Fown) {}
    /// Whether SIOCGSTAMP works (inet and packet sockets).
    fn stamps(&self) -> bool {
        true
    }
    fn sendmsg(
        &self,
        buf: &[u8],
        flags: u32,
        to: Option<SockAddr>,
        nonblock: bool,
        anc: Ancillary,
    ) -> KResult<usize> {
        if !anc.fds.is_empty() || !anc.extra.is_empty() {
            return Err(EINVAL);
        }
        self.sendto(buf, flags, to, nonblock)
    }
    fn recvmsg(
        &self,
        buf: &mut [u8],
        flags: u32,
        nonblock: bool,
    ) -> KResult<(usize, SockAddr, u32, Ancillary)> {
        let (n, a, f) = self.recvfrom(buf, flags, nonblock)?;
        Ok((n, a, f, Ancillary::default()))
    }
    fn bind(&self, addr: SockAddr) -> KResult<()>;
    fn connect(&self, addr: SockAddr, nonblock: bool) -> KResult<()>;
    fn listen(&self, backlog: usize) -> KResult<()>;
    fn accept(&self, nonblock: bool) -> KResult<(Arc<dyn Node>, SockAddr)>;
    fn sendto(
        &self,
        buf: &[u8],
        flags: u32,
        to: Option<SockAddr>,
        nonblock: bool,
    ) -> KResult<usize>;
    fn recvfrom(
        &self,
        buf: &mut [u8],
        flags: u32,
        nonblock: bool,
    ) -> KResult<(usize, SockAddr, u32)>;
    fn shutdown(&self, how: u32) -> KResult<()>;
    fn sockname(&self) -> KResult<SockAddr>;
    fn peername(&self) -> KResult<SockAddr>;
    /// Its address family.
    fn domain(&self) -> u32 {
        let v = self.getsockopt(SOL_SOCKET, SO_DOMAIN).unwrap_or_default();
        v.try_into().map_or(0, u32::from_le_bytes)
    }
    /// A send's data couldn't be read (udp_flush_pending_frames).
    fn bad_buffer(&self) {}
    fn setsockopt(&self, level: i32, name: i32, val: &[u8]) -> KResult<()>;
    fn getsockopt(&self, level: i32, name: i32) -> KResult<Vec<u8>>;
    /// Its peer's supplementary groups and process (SO_PEERGROUPS,
    /// SO_PEERPIDFD).
    fn peer(&self) -> Option<(Vec<u32>, crate::pidfd::PidRef)> {
        None
    }
    /// Choose with this among the sockets on its port, None: by hash
    /// (SO_ATTACH_REUSEPORT_CBPF and so on).
    fn steer(&self, _: Option<super::reuse::Steer>) -> KResult<()> {
        Err(EINVAL)
    }
    /// Its socket filter (SO_ATTACH_FILTER).
    fn filter(&self) -> Option<&super::filter::SockFilter> {
        None
    }
}

pub const SIOCINQ: u32 = 0x541b; // FIONREAD
pub const SIOCOUTQ: u32 = 0x5411; // TIOCOUTQ
pub const SIOCOUTQNSD: u32 = 0x894b;
pub const SIOCATMARK: u32 = 0x8905;

/// The ioctls every socket has (sock_ioctl): its queues, owner and last
/// packet's time. None: not one of them.
pub fn ioctl(f: &crate::fd::File, cmd: u32, arg: u64) -> Option<KResult<u64>> {
    use crate::fasync::{OwnerType, getown, setown};
    use crate::uaccess;
    let s = f.node.as_socket()?;
    Some(match cmd {
        SIOCINQ | SIOCOUTQ | SIOCOUTQNSD | SIOCATMARK => s
            .queue_ioctl(cmd)
            .and_then(|n| uaccess::write(arg, n.min(i32::MAX as usize) as i32))
            .map(|_| 0),
        // FIOSETOWN, SIOCSPGRP
        0x8901 | 0x8902 => uaccess::read::<i32>(arg).and_then(|who| match who {
            i32::MIN => Err(EINVAL),
            w if w < 0 => setown(f, OwnerType::Pgrp, -w).map(|_| 0),
            w => setown(f, OwnerType::Pid, w).map(|_| 0),
        }),
        // FIOGETOWN, SIOCGPGRP
        0x8903 | 0x8904 => uaccess::write(arg, getown(f) as i32).map(|_| 0),
        // SIOCGSTAMP and SIOCGSTAMPNS, old and new
        0x8906 | 0x8010_8906 if s.stamps() => s.timeouts().gstamp(false, arg),
        0x8907 | 0x8010_8907 if s.stamps() => s.timeouts().gstamp(true, arg),
        _ => return None,
    })
}

/// The next datagram's length, for SIOCINQ.
pub fn next_len(s: &dyn SocketOps) -> usize {
    s.recvfrom(&mut [], MSG_PEEK | MSG_TRUNC, true)
        .map_or(0, |r| r.0)
}

pub(super) fn wait<T>(
    deadline: Option<u64>,
    cond: impl FnMut() -> Option<KResult<T>>,
) -> KResult<T> {
    wait_on(&[&NET_WQ], deadline, cond)
}

/// A finite socket timeout suppresses syscall restart even with SA_RESTART.
pub(super) fn wait_on<T>(
    queues: &[&WaitQueue],
    deadline: Option<u64>,
    cond: impl FnMut() -> Option<KResult<T>>,
) -> KResult<T> {
    match wait_event(queues, deadline, true, cond) {
        Ok(r) => r,
        Err(WaitError::Interrupted) if deadline.is_some() => Err(EINTR),
        Err(WaitError::Interrupted) => Err(ERESTARTSYS),
        Err(WaitError::TimedOut) => Err(EAGAIN),
    }
}

const REUSEADDR: u8 = 1;
const REUSEPORT: u8 = 2;

/// A local endpoint claimed by bind/autobind/listen.
#[derive(Clone)]
pub(crate) struct Claim {
    stream: bool,
    addr: Option<IpAddress>, // None = INADDR_ANY / in6addr_any
    port: u16,
    reuse: u8,
    listening: bool,
    /// The IP version it takes, if not both.
    only: Option<IpVersion>,
    /// Given to bind, not picked.
    fixed: bool,
    who: Arc<Member>,
    /// Its socket is closed: it lasts as long as the connection
    /// (`Orphan::tie`, `TimeWait::tie`).
    left: Option<alloc::sync::Weak<()>>,
}

impl Claim {
    fn over(&self) -> bool {
        self.left.as_ref().is_some_and(|w| w.strong_count() == 0)
    }

    /// Receive as one of those alike, if it is to share the port
    /// (udp_reuseport_add_sock, inet_reuseport_add_sock).
    fn join(&self, t: &[Claim]) {
        if self.reuse & REUSEPORT == 0 {
            return;
        }
        let alike = |e: &&Claim| {
            (e.stream, e.port, e.addr, e.only) == (self.stream, self.port, self.addr, self.only)
                && e.listening == self.listening
                && e.reuse & REUSEPORT != 0
                && (e.who.uid, e.who.v6) == (self.who.uid, self.who.v6)
                && e.who.device.get() == self.who.device.get()
                && e.who.ino != self.who.ino
        };
        self.who.join(t.iter().find(alike).map(|e| &*e.who));
    }
}

/// Whether claim `n` may coexist with existing claim `e` on the same port (socket(7)):
/// SO_REUSEPORT on both if one user has them; for TCP, SO_REUSEADDR on both unless `e` listens;
/// for UDP, SO_REUSEADDR on both.
fn compatible(e: &Claim, n: &Claim) -> bool {
    if e.reuse & n.reuse & REUSEPORT != 0 && e.who.uid == n.who.uid {
        return true;
    }
    e.reuse & n.reuse & REUSEADDR != 0 && !(n.stream && e.listening)
}

/// Whether `n` can't have a port because `e` has it.
fn excludes(e: &Claim, n: &Claim) -> bool {
    e.stream == n.stream
        && e.who.ino != n.who.ino
        && !e.over()
        && (e.only.is_none() || n.only.is_none() || e.only == n.only)
        && (e.addr.is_none() || n.addr.is_none() || e.addr == n.addr)
        && match (e.who.device.get(), n.who.device.get()) {
            (0, _) | (_, 0) => true,
            (a, b) => a == b,
        }
        && !compatible(e, n)
}

fn clashes(t: &[Claim], n: &Claim) -> bool {
    t.iter().any(|e| e.port == n.port && excludes(e, n))
}

/// Claim `port` (0: an ephemeral one) for a socket; EADDRINUSE on conflict.
fn reserve(
    ns: &NetNs,
    stream: bool,
    (addr, only): (Option<IpAddress>, Option<IpVersion>),
    port: u16,
    reuse: u8,
    who: &Arc<Member>,
) -> KResult<u16> {
    reserve_but(ns, stream, (addr, only), port, reuse, who, None)
}

/// As `reserve`, for a connection if there is `busy`: picked ports of
/// connections that are ending may be used again, unless they are in it.
fn reserve_but(
    ns: &NetNs,
    stream: bool,
    (addr, only): (Option<IpAddress>, Option<IpVersion>),
    port: u16,
    reuse: u8,
    who: &Arc<Member>,
    busy: Option<&alloc::collections::BTreeSet<u16>>,
) -> KResult<u16> {
    let mut t = ns.ports.lock();
    t.retain(|e| !e.over());
    let mut c = Claim {
        stream,
        addr,
        port,
        reuse,
        listening: false,
        only,
        fixed: port != 0,
        who: who.clone(),
        left: None,
    };
    if port == 0 {
        let plain = Claim {
            reuse: 0,
            ..c.clone()
        };
        let taken = |e: &&Claim| match busy {
            Some(_) => {
                let ending = e.left.is_some() && !e.fixed;
                e.stream && e.who.ino != who.ino && !ending
            }
            None => excludes(e, &plain),
        };
        let mut not: alloc::collections::BTreeSet<_> =
            t.iter().filter(taken).map(|e| e.port).collect();
        not.extend(busy.into_iter().flatten());
        c.port = (0..16384)
            .map(|_| ns.local_port())
            .find(|p| !not.contains(p))
            .ok_or(EADDRINUSE)?;
    } else if clashes(&t, &c) {
        return Err(EADDRINUSE);
    }
    // A TCP socket receives once it listens.
    if !stream {
        c.join(&t);
    }
    let port = c.port;
    t.push(c);
    Ok(port)
}

/// Mark a TCP socket's claim as listening; EADDRINUSE if another socket on the
/// endpoint listens (or is bound) without SO_REUSEPORT on both.
fn claim_listen(ns: &NetNs, ino: u64) -> KResult<()> {
    let mut t = ns.ports.lock();
    let i = t.iter().position(|e| e.who.ino == ino).ok_or(EINVAL)?;
    let n = Claim {
        listening: true,
        ..t[i].clone()
    };
    if clashes(&t, &n) {
        return Err(EADDRINUSE);
    }
    n.join(&t);
    t[i].listening = true;
    Ok(())
}

fn release(ns: &NetNs, ino: u64) {
    ns.ports.lock().retain(|e| {
        if e.who.ino == ino {
            e.who.leave();
        }
        e.who.ino != ino
    });
}

/// The socket is closed, but its connection keeps the port until `tie` goes.
fn leave(ns: &NetNs, ino: u64, tie: &Arc<()>) {
    for e in ns.ports.lock().iter_mut().filter(|e| e.who.ino == ino) {
        e.who.leave();
        (e.listening, e.left) = (false, Some(Arc::downgrade(tie)));
    }
}

/// No longer listening, but the port stays claimed.
fn unclaim_listen(ns: &NetNs, ino: u64) {
    for e in ns.ports.lock().iter_mut().filter(|e| e.who.ino == ino) {
        e.who.leave();
        e.listening = false;
    }
}

const SO_PROTOCOL: i32 = 38;
const SO_PASSCRED: i32 = 16;
const SO_INCOMING_CPU: i32 = 49;
const SO_LINGER: i32 = 13;
const SO_RCVLOWAT: i32 = 18;
const SO_SNDLOWAT: i32 = 19;
const TCP_MAXSEG: i32 = 2;
const TCP_CORK: i32 = 3;
const TCP_KEEPIDLE: i32 = 4;
const TCP_KEEPINTVL: i32 = 5;
const TCP_KEEPCNT: i32 = 6;
const TCP_SYNCNT: i32 = 7;
const TCP_LINGER2: i32 = 8;
const TCP_RTO_MAX_MS: i32 = 44;
const TCP_RTO_MIN_US: i32 = 45;
const TCP_DELACK_MAX_US: i32 = 46;
const TCP_DEFER_ACCEPT: i32 = 9;
const TCP_WINDOW_CLAMP: i32 = 10;
const TCP_QUICKACK: i32 = 12;
const TCP_INFO: i32 = 11;
const TCP_CONGESTION: i32 = 13;
const TCP_USER_TIMEOUT: i32 = 18;
const TCP_MD5SIG: i32 = 14;
const TCP_THIN_LINEAR_TIMEOUTS: i32 = 16;
const TCP_THIN_DUPACK: i32 = 17;
const TCP_REPAIR: i32 = 19;
const TCP_REPAIR_QUEUE: i32 = 20;
const TCP_QUEUE_SEQ: i32 = 21;
const TCP_REPAIR_OPTIONS: i32 = 22;
const TCP_FASTOPEN: i32 = 23;
const TCP_TIMESTAMP: i32 = 24;
const TCP_CC_INFO: i32 = 26;
const TCP_SAVE_SYN: i32 = 27;
const TCP_SAVED_SYN: i32 = 28;
const TCP_REPAIR_WINDOW: i32 = 29;
const TCP_FASTOPEN_CONNECT: i32 = 30;
const TCP_ULP: i32 = 31;
const TCP_MD5SIG_EXT: i32 = 32;
const TCP_FASTOPEN_KEY: i32 = 33;
const TCP_FASTOPEN_NO_COOKIE: i32 = 34;
const TCP_ZEROCOPY_RECEIVE: i32 = 35;
const TCP_INQ: i32 = 36;
const TCP_TX_DELAY: i32 = 37;
const TCP_AO_ADD_KEY: i32 = 38;
const TCP_AO_DEL_KEY: i32 = 39;
const TCP_AO_INFO: i32 = 40;
const TCP_AO_GET_KEYS: i32 = 41;
const TCP_AO_REPAIR: i32 = 42;
pub const IP_TTL: i32 = 2;
const IPV6_UNICAST_HOPS: i32 = 16;
pub const IPV6_FLOWINFO: i32 = 11;
pub const IPV6_DONTFRAG: i32 = 62;
const IPV6_MTU: i32 = 24;
const IPV6_MTU_DISCOVER: i32 = 23;
pub const IPV6_RECVPKTINFO: i32 = 49;
pub const IPV6_RECVHOPLIMIT: i32 = 51;
pub const IPV6_RECVTCLASS: i32 = 66;
pub const IPV6_TCLASS: i32 = 67;
pub const IP_TOS: i32 = 1;
pub const IP_PKTINFO: i32 = 8;
pub const IPV6_PKTINFO: i32 = 50;
pub const IPV6_HOPLIMIT: i32 = 52;
pub const IPV6_RECVORIGDSTADDR: i32 = 74;
pub const IP_RECVORIGDSTADDR: i32 = 20;
const IP_MTU_DISCOVER: i32 = 10;
const IP_MTU: i32 = 14;
pub const IP_MULTICAST_IF: i32 = 32;
pub const IP_MULTICAST_TTL: i32 = 33;
pub const IP_MULTICAST_LOOP: i32 = 34;
pub const IP_MSFILTER: i32 = 41;
const MCAST_JOIN_GROUP: i32 = 42;
pub const MCAST_MSFILTER: i32 = 48;
const MCAST_LEAVE_GROUP: i32 = 45;
const IP_MULTICAST_ALL: i32 = 49;

const SO_KEEPALIVE: i32 = 9;

/// What a socket's options change in its smoltcp socket: Nagle, the hop
/// limit (IP_TTL) and keepalive probes.
#[derive(Clone, Copy, Default)]
pub struct Tune {
    pub nodelay: bool,
    cork: bool,
    hop: Option<u8>,
    keepalive: Option<tcp::Keep>,
    /// IP_TOS and IPV6_TCLASS: a packet carries its family's (a
    /// dual-stack listener's spare doesn't know the peer's yet).
    tos4: u8,
    tos6: u8,
    /// TCP_USER_TIMEOUT in ms (None: unset or 0).
    user_timeout: Option<u64>,
    limits: tcp::Limits,
    /// net.ipv4.tcp_timestamps
    pub stamps: bool,
    /// net.ipv4.tcp_early_retrans
    tail: bool,
    /// The mark, user and interface its routes depend on.
    flow: smoltcp::phy::FlowMeta,
    /// SO_OOBINLINE
    urgent_inline: bool,
    /// The window scale offered (tcp_select_initial_window's rcv_wscale).
    wscale: Option<u8>,
    /// net.ipv4.tcp_window_scaling
    pub win_scaling: bool,
    /// TCP_DELACK_MAX_US
    ack_max: smoltcp::time::Duration,
}

impl Tune {
    /// Record this TCP_USER_TIMEOUT for smoltcp socket `h`.
    pub fn note_user_timeout(
        &self,
        map: &mut alloc::collections::BTreeMap<SocketHandle, u64>,
        h: SocketHandle,
    ) {
        match self.user_timeout {
            Some(v) => map.insert(h, v),
            None => map.remove(&h),
        };
    }

    // Mapped addresses have already been normalized to IPv4.
    fn for_tcp(ns: &super::NetNs, st: &St, v6: bool, opts: &super::sockopt::Opts) -> Tune {
        let addr = st.remote.map(|ep| ep.addr).or(st.bound);
        let v6 = addr.map_or(v6, |ip| matches!(ip, IpAddress::Ipv6(_)));
        let mut tune = Self::of(ns, st, v6)
            .with(opts)
            .stamped(ns)
            .scaled(ns, st, opts);
        tune.flow.no_source = st.picked;
        tune
    }

    /// tcp_select_initial_window: the window may grow to tcp_rmem's maximum
    /// (or rmem_max, if more), or to a receive buffer set before; the scale
    /// offered is what fits that in 16 bits.
    fn scaled(mut self, ns: &super::NetNs, st: &St, opts: &super::sockopt::Opts) -> Tune {
        let rmem = ns.sysctl_ints("ipv4/tcp_rmem", [4096, 131072, 13990592]);
        let mut space = match opts.get(super::sockopt::BUF_LOCK).unwrap_or(0) & 2 {
            0 => rmem[2].max(super::sockopt::RMEM_MAX.load(core::sync::atomic::Ordering::Relaxed)),
            // Doubled when set (else tcp_rmem's default); tcp_full_space
            // has half for data.
            _ => opts.get(super::sockopt::RCVBUF).unwrap_or(rmem[1]) / 2,
        };
        // TCP_WINDOW_CLAMP
        if let Some(&c) = st.opts.get(&(IPPROTO_TCP, TCP_WINDOW_CLAMP))
            && c > 0
        {
            space = space.min(c as i64);
        }
        self.win_scaling = ns.sysctl_ints("ipv4/tcp_window_scaling", [1]) != [0];
        let log2 = 63 - (space.max(1) as u64).leading_zeros() as i64;
        self.wscale = Some((log2 - 15).clamp(0, 14) as u8);
        self
    }

    fn stamped(mut self, ns: &super::NetNs) -> Tune {
        let get = |name, def| ns.sysctl_ints(name, [def])[0];
        self.limits.syn_linear = get("ipv4/tcp_syn_linear_timeouts", 4) as u8;
        self.limits.retries = get("ipv4/tcp_retries2", 15).clamp(0, 255) as u8;
        self.stamps = ns.sysctl_ints("ipv4/tcp_timestamps", [1]) != [0];
        self.tail = matches!(ns.sysctl_ints("ipv4/tcp_early_retrans", [3]), [3 | 4]);
        self
    }

    fn with(mut self, opts: &super::sockopt::Opts) -> Tune {
        let f = opts.flow();
        self.flow = smoltcp::phy::FlowMeta {
            mark: f.mark,
            uid: Some(f.uid),
            tos: [self.tos4, self.tos6],
            oif: opts.dev(),
            no_source: false,
        };
        self.urgent_inline = opts.get(10).is_some_and(|v| v != 0);
        self
    }

    fn of(ns: &super::NetNs, st: &St, v6: bool) -> Tune {
        let get = |l, n| st.opts.get(&(l, n)).copied();
        let user_timeout = get(IPPROTO_TCP, TCP_USER_TIMEOUT)
            .filter(|&v| v > 0)
            .map(|v| v as u64);
        let tcp = |n| get(IPPROTO_TCP, n).unwrap_or_else(|| opt_default(ns, IPPROTO_TCP, n)) as u64;
        let secs = |n| Duration::from_secs((tcp(n) as i64).max(0) as u64);
        use smoltcp::time::Duration;
        Tune {
            ack_max: Duration::from_micros(tcp(TCP_DELACK_MAX_US)),
            cork: get(IPPROTO_TCP, TCP_CORK) == Some(1),
            nodelay: st.nodelay,
            // smoltcp refuses a hop limit of 0 (Linux sends it): 1.
            hop: if v6 {
                get(IPPROTO_IPV6, IPV6_UNICAST_HOPS)
            } else {
                get(0, IP_TTL)
            }
            .map(|v| v.max(1) as u8),
            tos4: get(0, IP_TOS).unwrap_or(0) as u8,
            tos6: get(IPPROTO_IPV6, IPV6_TCLASS).unwrap_or(0) as u8,
            user_timeout,
            limits: tcp::Limits {
                rto_min: tcp(TCP_RTO_MIN_US).div_ceil(1000).max(1) as u32,
                rto_max: tcp(TCP_RTO_MAX_MS) as u32,
                syn_retries: tcp(TCP_SYNCNT) as u8,
                ..Default::default()
            },
            stamps: false,
            tail: false,
            keepalive: get(SOL_SOCKET, SO_KEEPALIVE)
                .filter(|&v| v != 0)
                .map(|_| tcp::Keep {
                    // The settings can be negative: at once.
                    idle: secs(TCP_KEEPIDLE),
                    interval: secs(TCP_KEEPINTVL),
                    count: tcp(TCP_KEEPCNT).min(255) as u8,
                    user_timeout: user_timeout.map(Duration::from_millis),
                }),
            flow: Default::default(),
            urgent_inline: false,
            wscale: None,
            win_scaling: true,
        }
    }

    /// Whether the next connection may have timestamps.
    pub fn stamp(&self, t: &mut tcp::Socket) {
        t.set_tsval_generator(self.stamps.then_some(super::tcp_clock as fn() -> u32));
    }

    pub fn tcp(&self, t: &mut tcp::Socket) {
        t.set_nagle_enabled(!self.nodelay);
        t.cork = self.cork;
        t.set_ack_delay_max(self.ack_max);
        t.set_hop_limit(self.hop);
        t.set_meta_id(super::rxmeta::tos_meta(self.tos4, self.tos6).id);
        t.set_flow(self.flow);
        t.limits = self.limits;
        self.stamp(t);
        t.tail_probe = self.tail;
        t.urgent_inline = self.urgent_inline;
        t.set_keep(super::now(), self.keepalive);
        t.set_win_scaling(self.win_scaling);
        t.set_win_shift(self.wscale);
    }

    fn udp(&self, u: &mut udp::Socket) {
        u.set_hop_limit(self.hop);
    }
}

/// Where a datagram with an output interface goes (`oif_route`).
enum OifRoute {
    Normal,
    /// Out lo to an address another interface owns: received on lo.
    ViaLo,
    /// Dropped (sent where it can't arrive).
    Lost,
}

/// Options kept per socket: SOL_SOCKET flags and values, TCP's (stream
/// sockets) and IP's.
fn stored_opt(stream: bool, level: i32, name: i32) -> bool {
    match level {
        SOL_SOCKET => matches!(name, 5 | 6 | 9 | 10 | 12 | 13 | 18 | 19 | 29 | 36 | 46 | 60),
        IPPROTO_TCP => {
            stream
                && matches!(
                    name,
                    2..=10 | 12 | 13 | 16 | 18 | 23 | 25 | 27 | 30 | 34 | 36 | 37 | 44..=46
                )
        }
        0 => matches!(name, 1 | 2 | 8 | 10 | 11 | 12 | 13 | 15 | 19 | 20 | 24),
        IPPROTO_IPV6 => matches!(
            name,
            IPV6_UNICAST_HOPS
                | IPV6_MTU_DISCOVER
                | super::icmperr::IPV6_RECVERR
                | IPV6_DONTFRAG
                | IPV6_RECVPKTINFO
                | IPV6_RECVHOPLIMIT
                | IPV6_RECVTCLASS
                | IPV6_TCLASS
                | IPV6_RECVORIGDSTADDR
        ),
        _ => false,
    }
}

/// The entry of /proc/sys/net an option never set follows, and its default.
fn tcp_setting(name: i32) -> Option<(&'static str, i32)> {
    Some(match name {
        TCP_KEEPIDLE => ("ipv4/tcp_keepalive_time", 7200),
        TCP_KEEPINTVL => ("ipv4/tcp_keepalive_intvl", 75),
        TCP_KEEPCNT => ("ipv4/tcp_keepalive_probes", 9),
        TCP_SYNCNT => ("ipv4/tcp_syn_retries", 6),
        TCP_LINGER2 => ("ipv4/tcp_fin_timeout", 60),
        TCP_RTO_MAX_MS => ("ipv4/tcp_rto_max_ms", 120_000),
        TCP_RTO_MIN_US => ("ipv4/tcp_rto_min_us", 200_000),
        _ => return None,
    })
}

/// Linux's value for an option never set.
fn opt_default(ns: &super::NetNs, level: i32, name: i32) -> i32 {
    if level == IPPROTO_TCP
        && let Some((path, def)) = tcp_setting(name)
    {
        return ns.sysctl_ints(path, [def as i64])[0] as i32;
    }
    match (level, name) {
        (SOL_SOCKET, SO_RCVLOWAT | SO_SNDLOWAT) => 1,
        (IPPROTO_TCP, TCP_DELACK_MAX_US) => 200_000,
        (IPPROTO_TCP, TCP_QUICKACK) => 1,
        (0, IP_TTL) => 64,
        (IPPROTO_IPV6, IPV6_UNICAST_HOPS) => 64,
        // IP_PMTUDISC_WANT.
        (0, IP_MTU_DISCOVER) | (IPPROTO_IPV6, IPV6_MTU_DISCOVER) => 1,
        _ => 0,
    }
}

/// TCP_DEFER_ACCEPT keeps a count of SYN-ACK retransmissions (initial
/// timeout 1 s, doubling to at most 120 s): seconds to that count.
fn secs_to_retrans(secs: i32) -> u8 {
    let (mut res, mut timeout, mut period) = (0u8, 1, 1);
    if secs > 0 {
        res = 1;
        while secs > period && res < 255 {
            res += 1;
            timeout = (timeout * 2).min(120);
            period += timeout;
        }
    }
    res
}

fn retrans_to_secs(mut n: u8) -> i32 {
    if n == 0 {
        return 0;
    }
    let (mut timeout, mut period) = (1, 1);
    while {
        n -= 1;
        n > 0
    } {
        timeout = (timeout * 2).min(120);
        period += timeout;
    }
    period
}

/// Whether a TCP socket in this state takes `v` for option `name`, given in
/// `len` bytes. Repair mode, MD5 and AO keys and ULPs: not here.
/// `over`: its connection has ended.
fn check_tcp(st: &St, over: bool, name: i32, v: i32, len: usize) -> KResult<()> {
    let connected = st.remote.is_some() && !st.listening && !over;
    let closed = !connected && !st.listening;
    // A structure at least that long: there is no such option.
    let keyed = |size| Err(if len < size { EINVAL } else { ENOPROTOOPT });
    let fits = match name {
        TCP_MD5SIG | TCP_MD5SIG_EXT => return keyed(216),
        TCP_AO_ADD_KEY..=TCP_AO_INFO if connected => return Err(EISCONN),
        TCP_AO_ADD_KEY => return keyed(288),
        TCP_AO_DEL_KEY => return keyed(144),
        TCP_AO_INFO => return keyed(56),
        TCP_AO_REPAIR => st.listening || len >= 16,
        TCP_REPAIR | TCP_REPAIR_QUEUE | TCP_REPAIR_WINDOW | TCP_TIMESTAMP => return Err(EPERM),
        TCP_QUEUE_SEQ => !closed,
        TCP_REPAIR_OPTIONS => false,
        TCP_ULP => return Err(ENOENT),
        TCP_THIN_LINEAR_TIMEOUTS | TCP_THIN_DUPACK | TCP_INQ => matches!(v, 0 | 1),
        TCP_SAVE_SYN => matches!(v, 0..=2),
        TCP_FASTOPEN => !connected && v >= 0,
        TCP_FASTOPEN_CONNECT => closed && matches!(v, 0 | 1),
        TCP_FASTOPEN_NO_COOKIE => !connected && matches!(v, 0 | 1),
        TCP_WINDOW_CLAMP => closed || v != 0,
        TCP_TX_DELAY => (0..1 << 28).contains(&v),
        _ => true,
    };
    match (fits, name) {
        (false, _) => Err(EINVAL),
        (true, TCP_AO_REPAIR | TCP_QUEUE_SEQ) => Err(EPERM),
        _ => Ok(()),
    }
}

/// setsockopt for a kept option, validated as Linux does.
fn set_stored(st: &mut St, stream: bool, level: i32, name: i32, val: &[u8]) -> KResult<()> {
    if level == SOL_SOCKET && name == SO_LINGER {
        if val.len() < 8 {
            return Err(EINVAL);
        }
        let on = i32::from_le_bytes(val[..4].try_into().unwrap());
        let secs = i32::from_le_bytes(val[4..8].try_into().unwrap());
        // As Linux: turning lingering off keeps the old time.
        st.linger = if on != 0 { (1, secs) } else { (0, st.linger.1) };
        return Ok(());
    }
    if level == IPPROTO_TCP && name == TCP_CONGESTION {
        let n = val.split(|&b| b == 0).next().unwrap_or(&[]);
        st.cong = match n {
            b"cubic" => "cubic",
            b"reno" => "reno",
            _ => return Err(ENOENT),
        };
        return Ok(());
    }
    if val.len() < 4 {
        return Err(EINVAL);
    }
    let v = i32::from_le_bytes(val[..4].try_into().unwrap());
    let v = match (level, name) {
        (SOL_SOCKET, SO_SNDLOWAT) => return Err(ENOPROTOOPT),
        // Negative: INT_MAX, then at most half the largest receive buffer.
        (SOL_SOCKET, SO_RCVLOWAT) => {
            let v = if v < 0 { i32::MAX } else { v };
            if stream { v.min(TCP_RCVLOWAT_CAP) } else { v }
        }
        // Flags.
        (SOL_SOCKET, 5 | 6 | 9 | 10 | 29 | 46 | 60) | (IPPROTO_TCP, TCP_CORK) => (v != 0) as i32,
        (IPPROTO_TCP, TCP_KEEPIDLE | TCP_KEEPINTVL) if !(1..=32767).contains(&v) => {
            return Err(EINVAL);
        }
        (IPPROTO_TCP, TCP_KEEPCNT | TCP_SYNCNT) if !(1..=127).contains(&v) => return Err(EINVAL),
        (IPPROTO_TCP, TCP_MAXSEG) if v != 0 && !(88..=32767).contains(&v) => return Err(EINVAL),
        (IPPROTO_TCP, TCP_USER_TIMEOUT) if v < 0 => return Err(EINVAL),
        (IPPROTO_TCP, TCP_RTO_MAX_MS) if !(1000..=120_000).contains(&v) => return Err(EINVAL),
        // Whole ms (jiffies), at least two.
        (IPPROTO_TCP, TCP_RTO_MIN_US | TCP_DELACK_MAX_US) => {
            if !(1001..=200_000).contains(&v) {
                return Err(EINVAL);
            }
            (v as u32).div_ceil(1000) as i32 * 1000
        }
        (IPPROTO_TCP, TCP_DEFER_ACCEPT) => retrans_to_secs(secs_to_retrans(v)),
        // TCP_FIN_TIMEOUT_MAX is 120 s; 0 means the default.
        (IPPROTO_TCP, TCP_LINGER2) if v == 0 => {
            st.opts.remove(&(level, name));
            return Ok(());
        }
        (IPPROTO_TCP, TCP_LINGER2) => v.clamp(-1, 120),
        // At least half of SOCK_MIN_RCVBUF.
        (IPPROTO_TCP, TCP_WINDOW_CLAMP) if v != 0 => v.max(1152),
        (IPPROTO_TCP, 12 | 16) => (v != 0) as i32,
        (0, IP_TTL) if v == -1 => 64,
        (IPPROTO_IPV6, IPV6_UNICAST_HOPS) if v == -1 => 64,
        (IPPROTO_IPV6, IPV6_UNICAST_HOPS) if !(0..=255).contains(&v) => return Err(EINVAL),
        (0, IP_TTL) if !(1..=255).contains(&v) => return Err(EINVAL),
        (0, IP_MTU_DISCOVER) | (IPPROTO_IPV6, IPV6_MTU_DISCOVER) if !(0..=5).contains(&v) => {
            return Err(EINVAL);
        }
        // TCP keeps the ECN bits its own (none here), as Linux.
        (0, IP_TOS) if stream => v & 0xfc,
        (0, IP_TOS) => v & 0xff,
        (IPPROTO_IPV6, IPV6_TCLASS) if v == -1 => 0,
        (IPPROTO_IPV6, IPV6_TCLASS) if !(0..=255).contains(&v) => return Err(EINVAL),
        (IPPROTO_IPV6, IPV6_TCLASS) if stream => v & 0xfc,
        (0, 8 | 11 | 12 | 13 | 15 | 19 | 20 | 24) => (v != 0) as i32,
        (
            IPPROTO_IPV6,
            super::icmperr::IPV6_RECVERR
            | IPV6_DONTFRAG
            | IPV6_RECVPKTINFO
            | IPV6_RECVHOPLIMIT
            | IPV6_RECVTCLASS
            | IPV6_RECVORIGDSTADDR,
        ) => (v != 0) as i32,
        _ => v,
    };
    st.opts.insert((level, name), v);
    Ok(())
}

/// Half of tcp_rmem's maximum: the most SO_RCVLOWAT can be.
const TCP_RCVLOWAT_CAP: i32 = 3 << 20;

pub(super) fn int_opt(v: i32) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

fn loopback(ip: IpAddress) -> IpAddress {
    match ip {
        IpAddress::Ipv4(_) => IpAddress::Ipv4(Ipv4Addr::LOCALHOST),
        IpAddress::Ipv6(_) => IpAddress::Ipv6(Ipv6Addr::LOCALHOST),
    }
}

/// A dual-stack socket's bound address against a destination of the other
/// family. Bound to a v4-mapped address, a native IPv6 destination fails
/// with EAFNOSUPPORT (Linux `ip6_dst_lookup_tail`); bound to a native IPv6
/// address, an IPv4 destination has no route, ENETUNREACH (smoltcp would
/// panic on the mixed families), nor has one with IPV6_V6ONLY.
fn family_mismatch(only: Option<IpVersion>, dest: IpAddress) -> Option<Errno> {
    match (only?, dest) {
        (IpVersion::Ipv4, IpAddress::Ipv6(_)) => Some(EAFNOSUPPORT),
        (IpVersion::Ipv6, IpAddress::Ipv4(_)) => Some(ENETUNREACH),
        _ => None,
    }
}

/// Linux: sending/connecting to the unspecified address means the local host.
/// (`mapped`: IPv4's, bound to an IPv4-mapped address).
fn dest_ep(mapped: bool, ip: IpAddress, port: u16) -> IpEndpoint {
    let ip = match ip.is_unspecified() && mapped {
        true => IpAddress::Ipv4(Ipv4Addr::UNSPECIFIED),
        false => ip,
    };
    IpEndpoint::new(
        if ip.is_unspecified() {
            loopback(ip)
        } else {
            ip
        },
        port,
    )
}

/// The listener options a new connection copies (Linux's sk_clone_lock
/// at the end of the handshake).
#[derive(Clone)]
pub struct Snap {
    nodelay: bool,
    opts: alloc::collections::BTreeMap<(i32, i32), i32>,
    linger: (i32, i32),
    timeouts: super::timeout::Copied,
    /// The listener's own; each connection gets a copy.
    pub filter: Arc<super::filter::SockFilter>,
}

impl Snap {
    /// For a connection: with a filter of its own.
    pub fn own(mut self) -> Snap {
        self.filter = Arc::new(self.filter.copy());
        self
    }
}

/// What connect goes by (sock->state).
#[derive(Default, Clone, Copy, PartialEq)]
enum Phase {
    #[default]
    Unconnected,
    /// connect was called, and hasn't yet told how it went.
    Connecting,
    Connected,
    /// Shut down after a failed connect: only AF_UNSPEC helps.
    Stuck,
}

/// A TCP connection as found under `st`'s lock. Another thread may since
/// have disconnected, and the handle be another socket's.
#[derive(Clone, Copy)]
struct Conn {
    h: SocketHandle,
    epoch: u32,
}

#[derive(Default)]
struct St {
    /// TCP_FASTOPEN_KEY
    fastopen_key: Vec<u8>,
    handle: Option<SocketHandle>,
    port: u16,
    /// Address given to bind (None: any).
    bound: Option<IpAddress>,
    /// The same as a source (inet_saddr): no group, nor what was a broadcast
    /// address then.
    saddr: Option<IpAddress>,
    v6only: bool,
    /// IPv6: bound to an IPv4-mapped address, maybe ::ffff:0.0.0.0.
    mapped: bool,
    remote: Option<IpEndpoint>,
    /// A connected socket's address (UDP: if not bound to one).
    local: Option<IpAddress>,
    /// An IPv6 connect chose it, after finding the route.
    picked: bool,
    /// TCP listen: sockets live in the stack's `listen_q` under our inode.
    listening: bool,
    /// The handshake isn't known to be over.
    connecting: bool,
    /// sk_err.
    err: i32,
    shut_rd: bool,
    nodelay: bool,
    /// REUSEADDR | REUSEPORT bits.
    reuse: u8,
    /// Options kept as set (Linux defaults otherwise).
    opts: alloc::collections::BTreeMap<(i32, i32), i32>,
    linger: (i32, i32),
    phase: Phase,
    /// The connection is over, and `err` says why if it wasn't a FIN.
    over: bool,
    shut_wr: bool,
    /// Disconnected by connect to AF_UNSPEC, not otherwise.
    asked: bool,
    /// The port was given to bind: a disconnect keeps it.
    fixed: bool,
    /// The port was given back on disconnect, and is only for getsockname.
    stale: bool,
    /// TCP_CONGESTION.
    cong: &'static str,
    /// Listening: the options its accept queue copies into connections as
    /// they complete (shared with the stack's ListenQ).
    snap: Option<Arc<SpinLock<Snap>>>,
    /// Accepted from a listener bound to an address (SOCK_BINDADDR_LOCK,
    /// which the clone keeps).
    addr_lock: bool,
    /// The connection a disconnect ended: what its destroy notice keeps.
    last: Option<Last>,
}

/// A TCP connection that `disconnect` ended, as Linux's socket keeps it.
#[derive(Clone)]
struct Last {
    local: IpEndpoint,
    remote: IpEndpoint,
    /// Not yet acked, and the peer's window.
    unacked: u32,
    window: u32,
    /// By SOCK_DESTROY (tcp_abort: tcp_done, not tcp_disconnect).
    aborted: bool,
    /// TCP_INFO as it ended.
    info: Vec<u8>,
}

pub struct InetSocket {
    /// Counted in /proc/slabinfo's sock_inode_cache.
    _live: super::SockLive,
    timeouts: super::timeout::Timeouts,
    /// When the data of the last receive arrived (CLOCK_REALTIME ns; 0:
    /// not known).
    rx_stamp: core::sync::atomic::AtomicU64,
    stream: bool,
    /// AF_INET6 (IPv4 peers appear as v4-mapped addresses).
    v6: bool,
    st: SpinLock<St>,
    ino: u64,
    /// The network namespace it was created in.
    ns: Arc<NetNs>,
    member: Arc<Member>,
    filter: Arc<super::filter::SockFilter>,
    /// Its ICMP errors (TCP: only those queued).
    errors: Arc<super::icmperr::Errors>,
    /// St.shut_rd, for a receive holding the stack's lock.
    shut_rd: core::sync::atomic::AtomicBool,
    /// Shut down for writing (UDP; TCP has St.shut_wr).
    shut_wr: core::sync::atomic::AtomicBool,
    lo: super::LoHolds,
    /// How many connections it gave up (`disconnect`); changes under the stack's lock.
    epoch: core::sync::atomic::AtomicU32,
    /// IPv4 multicast state (AF_INET sockets).
    mc: Arc<super::mcast::Mc>,
    /// UDP: a datagram made of several sends.
    cork: SpinLock<Cork>,
}

/// UDP_CORK and MSG_MORE: the datagram so far.
#[derive(Default)]
struct Cork {
    /// UDP_CORK
    on: bool,
    pending: Option<Corked>,
}

/// As the first send said (inet_cork).
struct Corked {
    dest: IpEndpoint,
    scope: u32,
    ctl: SendCtl,
    flags: u32,
    data: Vec<u8>,
    /// The socket was connected to another family since: it goes nowhere.
    lost: bool,
}

/// What a UDP receive learned about its datagram, kept with that receive
/// for recvmsg's control messages.
#[derive(Default, Clone, Copy)]
struct RxMeta {
    /// Destination address, ipi_spec_dst and interface index.
    dst: Option<(IpAddress, IpAddress, u32)>,
    /// The sender, if to an IPv4 group or broadcast address: its
    /// ipi_spec_dst depends on it.
    group_from: Option<Ipv4Addr>,
    /// Destination port (IP_ORIGDSTADDR).
    port: u16,
    /// TTL (hop limit) and TOS (traffic class), when seen arriving.
    hops: Option<(u8, u8)>,
    /// IPv6's traffic class and flow label as they came (0: not known).
    flow: [u8; 4],
    sent: super::rxmeta::Sent,
    /// It is several of a send's datagrams, of this size (0: no).
    gro: u16,
}

impl InetSocket {
    /// IP_MSFILTER and MCAST_MSFILTER read (`Mc::filter`).
    pub fn mc_filter(&self, name: i32, val: &[u8]) -> KResult<Vec<u8>> {
        self.mc.filter(&self.ns, name, val)
    }

    /// What a connection completing now copies from this listener.
    fn snap_of(&self, st: &St) -> Snap {
        Snap {
            filter: self.filter.clone(),
            nodelay: st.nodelay,
            opts: st.opts.clone(),
            linger: st.linger,
            timeouts: self.timeouts.copied(),
        }
    }

    /// The control messages Linux adds for datagram `m`, in its order:
    /// IPV6_PKTINFO (ip6_datagram_recv_common_ctl); then for an IPv4
    /// datagram IP_PKTINFO, IP_TTL, IP_TOS, IP_ORIGDSTADDR
    /// (ip_cmsg_recv_offset), for an IPv6 one IPV6_HOPLIMIT, IPV6_TCLASS,
    /// IPV6_ORIGDSTADDR.
    /// SO_RCVMARK's and SO_RCVPRIORITY's come first (sock_recv_cmsgs).
    fn pktinfo(&self, anc: &mut Ancillary, m: &RxMeta) {
        use super::sockopt::{MARK, PRIORITY, RCVMARK, RCVPRIORITY};
        for (on, ty, v) in [
            (RCVMARK, MARK, m.sent.mark),
            (RCVPRIORITY, PRIORITY, m.sent.prio),
        ] {
            if self.timeouts.opts.on(on) {
                anc.extra.push((SOL_SOCKET, ty, v.to_ne_bytes().to_vec()));
            }
        }
        // udp_cmsg_recv
        if m.gro != 0 && self.mc.st.lock().gro {
            anc.extra
                .push((17, UDP_GRO, (m.gro as i32).to_ne_bytes().to_vec()));
        }
        let Some((dst, spec, ifindex)) = m.dst else {
            return;
        };
        // A datagram whose header was not seen (an IPv4 fragment): a
        // guess, Linux's defaults.
        let (ttl, tos) = m.hops.unwrap_or((64, 0));
        let port = m.port;
        let on = {
            let st = self.st.lock();
            let o = |l, n| st.opts.get(&(l, n)).is_some_and(|&v| v != 0);
            let kept = |n| {
                (self.timeouts.opts.kept(IPPROTO_IPV6, n))
                    .is_some_and(|v| v.iter().any(|&b| b != 0))
            };
            [
                o(0, 8),
                self.v6 && o(IPPROTO_IPV6, IPV6_RECVPKTINFO),
                o(0, 12),
                o(0, 13),
                self.v6 && o(IPPROTO_IPV6, IPV6_RECVHOPLIMIT),
                self.v6 && o(IPPROTO_IPV6, IPV6_RECVTCLASS),
                o(0, IP_RECVORIGDSTADDR),
                self.v6 && o(IPPROTO_IPV6, IPV6_RECVORIGDSTADDR),
                // Kept with the other IPv6 options: IPV6_FLOWINFO,
                // IPV6_2292PKTINFO, IPV6_2292HOPLIMIT.
                self.v6 && kept(11),
                self.v6 && kept(2),
                self.v6 && kept(8),
            ]
        };
        let v4_of = |a: IpAddress| match a {
            IpAddress::Ipv4(x) => Some(x),
            IpAddress::Ipv6(x) => x.to_ipv4_mapped(),
        };
        if on[1] {
            let a = match dst {
                IpAddress::Ipv4(x) => x.to_ipv6_mapped(),
                IpAddress::Ipv6(x) => x,
            };
            let mut d = a.octets().to_vec();
            d.extend_from_slice(&ifindex.to_le_bytes());
            anc.extra.push((IPPROTO_IPV6, 50, d)); // IPV6_PKTINFO
        }
        if let Some(a) = v4_of(dst) {
            if on[0]
                && let Some(sp) = v4_of(spec)
            {
                let back = m.group_from.and_then(|a| self.ns.spec_dst(a, ifindex));
                let sp = back.unwrap_or(sp);
                let mut d = ifindex.to_le_bytes().to_vec();
                d.extend_from_slice(&sp.octets());
                d.extend_from_slice(&a.octets());
                anc.extra.push((0, 8, d)); // IP_PKTINFO
            }
            if on[2] {
                anc.extra
                    .push((0, IP_TTL, (ttl as i32).to_ne_bytes().to_vec()));
            }
            if on[3] {
                anc.extra.push((0, 1, alloc::vec![tos])); // IP_TOS
            }
            if on[6] {
                // struct sockaddr_in.
                let mut d = 2u16.to_ne_bytes().to_vec();
                d.extend_from_slice(&port.to_be_bytes());
                d.extend_from_slice(&a.octets());
                d.extend_from_slice(&[0; 8]);
                anc.extra.push((0, IP_RECVORIGDSTADDR, d));
            }
        } else {
            if on[4] {
                anc.extra
                    .push((IPPROTO_IPV6, 52, (ttl as i32).to_ne_bytes().to_vec())); // IPV6_HOPLIMIT
            }
            if on[5] {
                anc.extra
                    .push((IPPROTO_IPV6, 67, (tos as i32).to_ne_bytes().to_vec())); // IPV6_TCLASS
            }
            // ip6_datagram_recv_specific_ctl's order: the flow information
            // if any, then RFC 2292's.
            if on[8] && m.flow != [0; 4] {
                anc.extra
                    .push((IPPROTO_IPV6, IPV6_FLOWINFO, m.flow.to_vec()));
            }
            if on[9]
                && let IpAddress::Ipv6(a) = dst
            {
                let mut d = a.octets().to_vec();
                d.extend_from_slice(&ifindex.to_le_bytes());
                anc.extra.push((IPPROTO_IPV6, 2, d)); // IPV6_2292PKTINFO
            }
            if on[10] {
                anc.extra
                    .push((IPPROTO_IPV6, 8, (ttl as i32).to_ne_bytes().to_vec())); // IPV6_2292HOPLIMIT
            }
            if on[7]
                && let IpAddress::Ipv6(a) = dst
            {
                // struct sockaddr_in6 (no flow label or scope).
                let mut d = 10u16.to_ne_bytes().to_vec();
                d.extend_from_slice(&port.to_be_bytes());
                d.extend_from_slice(&[0; 4]);
                d.extend_from_slice(&a.octets());
                d.extend_from_slice(&[0; 4]);
                anc.extra.push((IPPROTO_IPV6, IPV6_RECVORIGDSTADDR, d));
            }
        }
    }

    /// What TCP's segments are cut for: the stack's.
    fn tcp_mtu(&self, to: IpAddress) -> u32 {
        if self.ns.is_local(to) { 65535 } else { 1500 }
    }

    /// A socket in the caller's network namespace.
    pub fn new(stream: bool, v6: bool) -> Arc<InetSocket> {
        Self::new_in(super::current(), stream, v6, Default::default())
    }

    fn new_in(
        ns: Arc<NetNs>,
        stream: bool,
        v6: bool,
        filter: Arc<super::filter::SockFilter>,
    ) -> Arc<InetSocket> {
        let uid = if crate::task::has_current() {
            crate::task::cred::current_cred().0.fsuid
        } else {
            0
        };
        let ino = crate::fs::procfs_ino();
        let timeouts = super::timeout::Timeouts::default();
        let device = timeouts.opts.bound.clone();
        let errors = Arc::new(super::icmperr::Errors::new(v6, &timeouts.opts));
        let mc = super::mcast::Mc::new(ns.id, !stream, v6, device.clone(), &errors);
        let s = Arc::new(InetSocket {
            _live: super::SockLive::new(),
            timeouts,
            rx_stamp: Default::default(),
            stream,
            v6,
            st: SpinLock::new(St {
                opts: match stream {
                    // Taken as they are now (tcp_init_sock).
                    true => [TCP_RTO_MAX_MS, TCP_RTO_MIN_US]
                        .map(|n| ((IPPROTO_TCP, n), opt_default(&ns, IPPROTO_TCP, n)))
                        .into(),
                    false => Default::default(),
                },
                ..Default::default()
            }),
            ino,
            ns: ns.clone(),
            member: Member::new(ino, uid, v6, device.clone()),
            filter,
            errors,
            shut_rd: Default::default(),
            shut_wr: Default::default(),
            lo: Default::default(),
            epoch: Default::default(),
            cork: Default::default(),
            mc,
        });
        let mut all = ns.inet.lock();
        all.retain(|w| w.strong_count() > 0);
        all.push(Arc::downgrade(&s));
        s
    }

    /// A /proc/net row: (local, remote, TCP state code, tx and rx queue),
    /// or None for a socket Linux would not list (unbound, closed).
    pub(super) fn proc_row(&self) -> Option<super::procnet::Row> {
        use super::procnet::Row;
        // Locked throughout, or a TCP socket's handle may go.
        let st = self.st.lock();
        let bound = st.bound.or(st.local);
        let (h, port, remote, listening) = (st.handle, st.port, st.remote, st.listening);
        let any = || {
            if self.v6 {
                IpAddress::Ipv6(Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddress::Ipv4(Ipv4Addr::UNSPECIFIED)
            }
        };
        let unspec = IpEndpoint::new(any(), 0);
        if listening {
            let rx = self.ns.with(|s| {
                s.listen_q.get(&self.ino).map_or(0, |q| {
                    q.handles
                        .iter()
                        .filter(|&&h| super::ListenQ::ready(&s.sockets, h))
                        .count()
                })
            });
            let local = IpEndpoint::new(bound.unwrap_or(self.any_of(&st)), port);
            return Some(Row::new(self, local, unspec, 0x0a, 0, rx));
        }
        let h = h.filter(|_| port != 0)?;
        if self.stream {
            let (l, r, state, tx, rx) = self.ns.with(|s| {
                let t = s.sockets.get::<tcp::Socket>(h);
                (
                    t.local_endpoint(),
                    t.remote_endpoint(),
                    t.state(),
                    t.send_queue(),
                    t.recv_queue(),
                )
            });
            let code = super::procnet::tcp_code(state)?;
            Some(Row::new(self, l?, r.unwrap_or(unspec), code, tx, rx))
        } else {
            let (ep, tx, rx, drops) = self.ns.with(|s| {
                let u = s.sockets.get::<udp::Socket>(h);
                (u.endpoint(), u.send_queue(), u.rqueue(), u.drops())
            });
            let local = IpEndpoint::new(ep.addr.or(bound).unwrap_or(self.any_of(&st)), ep.port);
            // A connected UDP socket is ESTABLISHED, else CLOSE.
            let code = if remote.is_some() { 1 } else { 7 };
            let mut row = Row::new(self, local, remote.unwrap_or(unspec), code, tx, rx);
            row.drops = drops;
            Some(row)
        }
    }

    /// What NETLINK_SOCK_DIAG tells of it beyond its options: as
    /// `proc_row`, also a TCP socket bound but neither listening nor
    /// connected (TCP_CLOSE), and the listener's backlog in place of its tx
    /// queue; with sk_shutdown and whether its port was given to bind.
    pub(super) fn diag(&self) -> Option<super::sockdiag::Sock> {
        let row = self.proc_row();
        let st = self.st.lock();
        let tcp_state = st
            .handle
            .filter(|_| self.stream)
            .map(|h| self.ns.with(|s| s.sockets.get::<tcp::Socket>(h).state()));
        let mut shutdown = 0u8;
        if st.shut_rd || self.shut_rd.load(core::sync::atomic::Ordering::Relaxed) {
            shutdown |= 1;
        }
        if st.shut_wr || self.shut_wr.load(core::sync::atomic::Ordering::Relaxed) {
            shutdown |= 2;
        }
        {
            use smoltcp::socket::tcp::State::*;
            match tcp_state {
                Some(CloseWait) => shutdown |= 1,
                Some(FinWait1 | FinWait2) => shutdown |= 2,
                Some(Closing | LastAck | TimeWait) => shutdown |= 3,
                _ => {}
            }
        }
        let (uid, ino) = self.proc_ids();
        let mut d = super::sockdiag::Sock {
            v6: self.v6,
            stream: self.stream,
            state: 0,
            local: IpEndpoint::new(self.any_of(&st), 0),
            remote: IpEndpoint::new(self.any_of(&st), 0),
            rq: 0,
            wq: 0,
            uid,
            ino,
            shutdown,
            fixed: st.fixed,
        };
        match row {
            Some(r) => {
                (d.local, d.remote, d.state) = (r.local, r.remote, r.state);
                (d.rq, d.wq) = (r.rx as u32, r.tx as u32);
                if st.listening {
                    let max = self
                        .ns
                        .with(|s| s.listen_q.get(&self.ino).map_or(0, |q| q.max));
                    d.wq = max as u32;
                }
            }
            // Bound, and not connected: in Linux's bind table, as TCP_CLOSE.
            None if self.stream
                && st.port != 0
                && !st.stale
                && !st.listening
                && (st.handle.is_none() || st.fixed)
                && matches!(tcp_state, None | Some(smoltcp::socket::tcp::State::Closed)) =>
            {
                d.local = IpEndpoint::new(st.bound.unwrap_or(self.any_of(&st)), st.port);
                d.state = 7;
            }
            None => return None,
        }
        Some(d)
    }

    /// SOCK_DESTROY (tcp_abort): closed at once, a connection reset, with
    /// ECONNABORTED and both directions shut for its program; a port given
    /// to bind stays bound. A UDP socket is disconnected (udp_abort).
    pub(super) fn diag_abort(&self) {
        if !self.stream {
            // udp_abort: the error, then __udp_disconnect.
            self.errors.put(ECONNABORTED);
            let _ = SocketOps::connect(self, SockAddr::Unspec, true);
            super::wake();
            return;
        }
        let mut st = self.st.lock();
        self.disconnect(&mut st);
        if let Some(l) = &mut st.last {
            l.aborted = true;
        }
        st.err = ECONNABORTED.0;
        (st.shut_rd, st.shut_wr) = (true, true);
        self.shut_rd
            .store(true, core::sync::atomic::Ordering::Relaxed);
        self.errors.head.tell(0);
        super::wake();
    }

    pub(super) fn kind(&self) -> (bool, bool) {
        (self.stream, self.v6)
    }

    pub(super) fn proc_ids(&self) -> (u32, u64) {
        (self.timeouts.opts.owner().0, self.ino)
    }

    /// A user address for this socket's family; v4-mapped becomes IPv4.
    fn ip_of(&self, a: SockAddr) -> KResult<(IpAddress, u16)> {
        match (self.v6, a) {
            (false, SockAddr::Inet(ip, p)) => Ok((IpAddress::Ipv4(ip), p)),
            (true, SockAddr::Inet6(ip, p, _)) => Ok((
                ip.to_ipv4_mapped()
                    .map_or(IpAddress::Ipv6(ip), IpAddress::Ipv4),
                p,
            )),
            _ => Err(EAFNOSUPPORT),
        }
    }

    fn sa(&self, ip: IpAddress, port: u16) -> SockAddr {
        match (self.v6, ip) {
            (false, IpAddress::Ipv4(a)) => SockAddr::Inet(a, port),
            (true, IpAddress::Ipv4(a)) => SockAddr::Inet6(a.to_ipv6_mapped(), port, 0),
            (_, IpAddress::Ipv6(a)) => SockAddr::Inet6(a, port, 0),
        }
    }

    fn ep_addr(&self, e: IpEndpoint) -> SockAddr {
        self.sa(e.addr, e.port)
    }

    /// Apply the socket's options to its smoltcp socket(s): the
    /// connection, or a listener's spares.
    fn retune(&self, st: &St) {
        let tune = Tune::for_tcp(&self.ns, st, self.v6, &self.timeouts.opts);
        let ino = self.ino;
        let stream = self.stream;
        if !stream {
            // SO_RCVBUF: what its datagrams may take.
            if let Some(h) = st.handle {
                let n = self.timeouts.opts.rcvbuf();
                self.ns
                    .with(|s| s.sockets.get_mut::<udp::Socket>(h).set_rcvbuf(n));
            }
            return;
        }
        self.ns.with(|s| {
            if let Some(h) = st.handle {
                tune.tcp(s.sockets.get_mut::<tcp::Socket>(h));
                tune.note_user_timeout(&mut s.user_to, h);
            }
            if let Some(q) = s.listen_q.get_mut(&ino) {
                q.tune = tune;
                for &h in &q.handles {
                    let t = s.sockets.get_mut::<tcp::Socket>(h);
                    if t.state() == tcp::State::Listen {
                        tune.tcp(t);
                        tune.note_user_timeout(&mut s.user_to, h);
                    }
                }
            }
        });
    }

    /// TCP: what is held back is sent.
    fn let_go(&self, st: &St) {
        if let Some(h) = st.handle.filter(|_| self.stream && !st.listening) {
            self.ns
                .with(|s| s.sockets.get_mut::<tcp::Socket>(h).let_go());
        }
    }

    /// The IP version it takes connections and datagrams of; None: both.
    fn only(&self, st: &St) -> Option<IpVersion> {
        self.only_at(st, st.bound)
    }

    fn only_at(&self, st: &St, bound: Option<IpAddress>) -> Option<IpVersion> {
        match bound {
            _ if !self.v6 || st.mapped => Some(IpVersion::Ipv4),
            Some(_) => Some(IpVersion::Ipv6),
            None => st.v6only.then_some(IpVersion::Ipv6),
        }
    }

    /// The address it has, bound to none.
    fn any_of(&self, st: &St) -> IpAddress {
        match st.mapped {
            true => IpAddress::Ipv4(Ipv4Addr::UNSPECIFIED),
            false => self.any(),
        }
    }

    fn any(&self) -> IpAddress {
        if self.v6 {
            IpAddress::Ipv6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddress::Ipv4(Ipv4Addr::UNSPECIFIED)
        }
    }

    pub(super) fn new_tcp(tune: Tune) -> tcp::Socket<'static> {
        let mut t = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; TCP_RX]),
            tcp::SocketBuffer::new(vec![0u8; TCP_TX]),
        );
        tune.tcp(&mut t);
        // Timeouts follow the connection state (Stack::tcp_timeouts).
        t
    }

    fn new_udp() -> udp::Socket<'static> {
        udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 256], vec![0u8; 128 * 1024]),
            // More than MAX_SEGMENTS.
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 160], vec![0u8; 128 * 1024]),
        )
    }

    /// UDP: make sure a smoltcp socket exists and is bound.
    fn udp_handle(&self, s: &mut Stack, st: &mut St) -> KResult<SocketHandle> {
        if let Some(h) = st.handle
            && !s.sockets.get::<udp::Socket>(h).is_unbound()
        {
            return Ok(h);
        }
        if st.port == 0 {
            let at = (st.bound, self.only(st));
            st.port = reserve(&self.ns, false, at, 0, st.reuse, &self.member)?;
        }
        let ep = IpListenEndpoint {
            addr: st.bound,
            port: st.port,
        };
        let h = match st.handle {
            Some(h) => h, // it lost its port to a disconnect
            None => {
                let h = s.sockets.add(Self::new_udp());
                s.errors.insert(h, Arc::downgrade(&self.errors));
                *st.handle.insert(h)
            }
        };
        let u = s.sockets.get_mut::<udp::Socket>(h);
        u.set_rcvbuf(self.timeouts.opts.rcvbuf());
        u.rebind(ep);
        u.set_only(self.only(st));
        u.set_choose(self.ino, self.member.clone());
        u.set_device(self.member.device.clone());
        u.set_place(self.member.place());
        u.set_gro(self.mc.st.lock().gro);
        self.errors.set_only(self.only(st));
        self.mc_sync(st);
        Ok(h)
    }

    /// Mirror the bound port, address and peer for multicast delivery and
    /// ICMP errors.
    fn mc_sync(&self, st: &St) {
        self.errors.set_remote(st.remote);
        let mut m = self.mc.st.lock();
        m.port = st.port;
        m.bound = st.bound.or(st.local);
        m.remote = st.remote;
        m.only = self.only(st);
    }

    /// Where IPv4 multicast to `group` goes out: the interface (by
    /// IP_MULTICAST_IF, else the route) and the source address.
    fn mc_out(
        &self,
        group: Ipv4Addr,
        bound: Option<IpAddress>,
        oif: u32,
    ) -> KResult<(u32, Ipv4Addr)> {
        let (ifindex, ifaddr) = {
            let m = self.mc.st.lock();
            (m.ifindex, m.ifaddr)
        };
        // Without IP_MULTICAST_IF, by the interface of the source.
        let own = match (ifindex, bound) {
            (0, Some(a)) if ifaddr.is_unspecified() => self.ns.owner(a),
            _ => None,
        };
        let dev = match oif {
            0 => own.or_else(|| self.ns.mc_dev(group, ifaddr, ifindex)),
            _ => Some(self.ns.route(group, oif)?.oif),
        };
        let dev = dev.ok_or(ENETUNREACH)?;
        let src = match bound {
            Some(IpAddress::Ipv4(a)) if !a.is_multicast() => a,
            _ if !ifaddr.is_unspecified() => ifaddr,
            // Whatever that is.
            _ => return Ok((dev, self.ns.group_source(dev))),
        };
        self.ns.check_own4(src)?;
        Ok((dev, src))
    }

    /// Send to an IPv4 multicast group: on the wire with IP_MULTICAST_TTL,
    /// and to this host's members (on lo always, elsewhere with
    /// IP_MULTICAST_LOOP).
    fn mc_send(
        &self,
        buf: &[u8],
        group: Ipv4Addr,
        port: u16,
        nonblock: bool,
        ctl: &SendCtl,
    ) -> KResult<usize> {
        let bound = self.st.lock().saddr.filter(|_| !ctl.any);
        let bound = ctl.src.or(bound);
        // IP_PKTINFO's interface over IP_MULTICAST_IF's (no default
        // lookup needed); the source: spec_dst, the bound address,
        // IP_MULTICAST_IF's address, else one picked on the interface.
        let (dev, src) = if ctl.oif != 0 {
            let ifaddr = self.mc.st.lock().ifaddr;
            let given = match bound {
                Some(IpAddress::Ipv4(a)) if !a.is_multicast() => a,
                _ => ifaddr,
            };
            self.ns.check_own4(given)?;
            let src = match given.is_unspecified() {
                true => self.ns.group_source(ctl.oif),
                false => given,
            };
            (ctl.oif, src)
        } else {
            self.mc_out(group, bound, 0)?
        };
        // An IP_TTL control message counts for multicast too.
        let (ttl, mc_loop) = {
            let m = self.mc.st.lock();
            (if ctl.mc_ttl { ctl.ttl } else { m.ttl }, m.mc_loop)
        };
        self.send_many(
            buf,
            (group, port),
            (dev, src),
            (ttl, mc_loop),
            nonblock,
            ctl,
        )
    }

    /// The interface it is bound to; 0: none.
    fn dev(&self) -> u32 {
        self.timeouts.opts.dev()
    }

    /// What the route of a packet to `to` depends on, out of `oif` (0: any).
    fn flow(&self, st: &St, to: IpEndpoint, oif: u32) -> Flow {
        let v6 = matches!(to.addr, IpAddress::Ipv6(_));
        let tos = if v6 {
            (IPPROTO_IPV6, IPV6_TCLASS)
        } else {
            (0, IP_TOS)
        };
        // Bound to a group: not a source. The route an IPv6 connect found
        // before it had one stays.
        let src = st.saddr.or(st.local);
        let src = src.filter(|s| {
            matches!(s, IpAddress::Ipv6(_)) == v6 && !(st.picked && st.remote == Some(to))
        });
        Flow {
            src: src.map_or(0, bits),
            dst: bits(to.addr),
            oif,
            tos: st.opts.get(&tos).copied().unwrap_or(0) as u8,
            proto: if self.stream { 6 } else { 17 },
            sport: st.port,
            dport: to.port,
            ..self.timeouts.opts.flow()
        }
    }

    /// Whether there is a route to `ip`, under SO_DONTROUTE a direct one.
    fn reachable(&self, ip: IpAddress, f: &Flow) -> KResult<()> {
        self.ns.routable(ip, f)?;
        match self.timeouts.opts.on(super::sockopt::DONTROUTE) {
            true => self.direct(ip),
            false => Ok(()),
        }
    }

    /// ENETUNREACH if IPv4 address `ip` is behind a gateway.
    fn direct(&self, ip: IpAddress) -> KResult<()> {
        match ip {
            IpAddress::Ipv4(a) if !self.ns.on_link(a) => Err(ENETUNREACH),
            _ => Ok(()),
        }
    }

    /// Whether `src` is a loopback address and `dst` not on this host:
    /// no packet may leave so.
    fn martian(&self, src: Option<IpAddress>, dst: IpAddress, f: &Flow) -> bool {
        matches!(src, Some(IpAddress::Ipv4(a)) if a.is_loopback())
            && matches!(dst, IpAddress::Ipv4(a) if !a.is_loopback())
            && matches!(self.ns.route_of(f), Err(EINVAL))
    }

    /// Whether `ip` names many hosts.
    fn is_group(&self, ip: IpAddress) -> bool {
        ip.is_multicast() || self.ns.is_broadcast(ip)
    }

    /// The interface to send to broadcast address `ip` on; EACCES without
    /// SO_BROADCAST. None: not a broadcast address. 255.255.255.255 goes by
    /// the interface of `src`, if there is one.
    fn broadcast(&self, ip: IpAddress, oif: u32, src: Option<IpAddress>) -> KResult<Option<u32>> {
        let IpAddress::Ipv4(a) = ip else {
            return Ok(None);
        };
        let dev = match a.is_broadcast() && oif != 0 {
            true => Some(oif),
            false => (src.filter(|_| a.is_broadcast()))
                .and_then(|s| self.ns.owner(s))
                .or_else(|| self.ns.broadcast_dev(a)),
        };
        if dev.is_some() && !self.timeouts.opts.on(super::sockopt::BROADCAST) {
            return Err(EACCES);
        }
        Ok(dev)
    }

    /// Send to a multicast group or broadcast address: on the wire, and if
    /// `looped` to this host's sockets.
    fn send_many(
        &self,
        buf: &[u8],
        (group, port): (Ipv4Addr, u16),
        (dev, src): (u32, Ipv4Addr),
        (ttl, looped): (u8, bool),
        nonblock: bool,
        ctl: &SendCtl,
    ) -> KResult<usize> {
        let tos = ctl.tos;
        let whole = (self.errors).says_whole(28 + buf.len(), self.ns.dev_mtu(dev, true));
        wait(self.timeouts.send.deadline(), || {
            let mut st = self.st.lock();
            self.ns.with(|s| {
                let h = match self.udp_handle(s, &mut st) {
                    Ok(h) => h,
                    Err(e) => return Some(Err(e)),
                };
                let from = IpEndpoint::new(IpAddress::Ipv4(src), st.port);
                let (_, wire) = super::mcast::ways(s, group.into(), (dev, looped), ttl);
                if wire {
                    let u = s.sockets.get_mut::<udp::Socket>(h);
                    // smoltcp has no 0: the driver sets the real one.
                    u.set_hop_limit(Some(ttl.max(1)));
                    let mut meta = udp::UdpMetadata {
                        endpoint: IpEndpoint::new(IpAddress::Ipv4(group), port),
                        local_address: Some(IpAddress::Ipv4(src)),
                        meta: super::rxmeta::send_meta(tos, tos, Some(ttl)),
                    };
                    (meta.meta.mark, meta.meta.priority) = (ctl.sent.mark, ctl.sent.prio);
                    meta.meta.train = ctl.sent.train;
                    let r = u.send_slice(buf, meta);
                    Tune::of(&self.ns, &st, false).udp(u);
                    match r {
                        Ok(()) => {}
                        Err(udp::SendError::BufferFull) if nonblock => return Some(Err(EAGAIN)),
                        Err(udp::SendError::BufferFull) => return None,
                        Err(_) => return Some(Err(ENETUNREACH)),
                    }
                }
                if dev == 1 || looped {
                    // The looped copy carries IP_MULTICAST_TTL and the TOS.
                    let d = super::mcast::Sent {
                        from,
                        to: group.into(),
                        port,
                        ifindex: dev,
                        data: buf,
                        hops: (ttl, tos),
                        sent: ctl.sent,
                    };
                    super::mcast::loop_udp(s, &d, whole);
                }
                super::bump(&self.ns.stats.udp_out);
                Some(Ok(buf.len()))
            })
        })
    }

    /// A send (UDP, or TCP's) with control messages `extra`: IP_TOS for
    /// an IPv4 destination, IPV6_TCLASS for an IPv6 one (Linux's
    /// ip_cmsg_send and ip6_datagram_send_ctl; other levels are ignored).
    fn send_with(
        &self,
        buf: &[u8],
        flags: u32,
        to: Option<SockAddr>,
        nonblock: bool,
        extra: &[(i32, i32, Vec<u8>)],
    ) -> KResult<usize> {
        let nonblock = nonblock || flags & MSG_DONTWAIT != 0;
        if self.stream {
            return self.tcp_send(buf, flags, nonblock);
        }
        let hold = {
            let mut c = self.cork.lock();
            let hold = c.on || flags & MSG_MORE != 0;
            if let Some(p) = c.pending.as_mut() {
                if flags & MSG_OOB != 0 && matches!(p.dest.addr, IpAddress::Ipv4(_)) {
                    return Err(EOPNOTSUPP);
                }
                // Wherever this one was to go.
                if p.data.len() + buf.len() > longest(p.dest) {
                    c.pending = None;
                    return Err(EMSGSIZE);
                }
                p.data.extend_from_slice(buf);
                drop(c);
                if !hold {
                    self.uncork(nonblock)?;
                }
                return Ok(buf.len());
            }
            hold
        };
        let mut scope = 0;
        let to = match to {
            Some(SockAddr::Inet(..)) if self.v6 && self.st.lock().v6only => {
                return Err(ENETUNREACH);
            }
            Some(SockAddr::Inet(ip, port)) if self.v6 => {
                Some(SockAddr::Inet6(ip.to_ipv6_mapped(), port, 0))
            }
            Some(SockAddr::Unspec) if self.v6 => None,
            Some(SockAddr::Inet6(..)) | None => to,
            Some(_) if self.v6 => return Err(EINVAL),
            _ => to,
        };
        let dest = match to {
            Some(a) => {
                scope = super::scope::scope_of(&a);
                let (ip, port) = self.ip_of(a)?;
                if port == 0 {
                    return Err(EINVAL);
                }
                let ep = dest_ep(self.st.lock().mapped, ip, port);
                self.lo.take(&self.ns, ep.addr)?;
                ep
            }
            None => self.st.lock().remote.ok_or(EDESTADDRREQ)?,
        };
        // IPv4 counts the IP header in its 16-bit length. IPv6 does not.
        let v6 = matches!(dest.addr, IpAddress::Ipv6(_));
        if !v6 && flags & MSG_OOB != 0 {
            return Err(EOPNOTSUPP);
        }
        if buf.len() > 0xffff && !v6 {
            return Err(EMSGSIZE);
        }
        let ctl = self.send_ctl(v6, extra)?;
        // IPv6's has to agree with the address's, or the socket's.
        let dev = if scope != 0 { scope } else { self.dev() };
        if v6 && dev != 0 && ctl.oif != 0 && ctl.oif != dev {
            return Err(EINVAL);
        }
        if !hold {
            return self.udp_out(buf, flags, (dest, scope), ctl, nonblock, false);
        }
        if buf.len() > longest(dest) {
            return Err(EMSGSIZE);
        }
        if let Some(e) = family_mismatch(self.only(&self.st.lock()), dest.addr) {
            return Err(e);
        }
        self.send_lost(0, false)?; // bound
        let mut c = self.cork.lock();
        if c.pending.is_some() {
            // Another thread's meanwhile.
            return Err(EINVAL);
        }
        c.pending = Some(Corked {
            dest,
            scope,
            ctl,
            flags,
            data: buf.to_vec(),
            lost: false,
        });
        Ok(buf.len())
    }

    /// Send the datagram made so far (udp_push_pending_frames).
    fn uncork(&self, nonblock: bool) -> KResult<()> {
        let Some(mut p) = self.cork.lock().pending.take() else {
            return Ok(());
        };
        if p.lost {
            return Ok(());
        }
        if matches!(p.dest.addr, IpAddress::Ipv4(_)) && !p.ctl.mc_ttl {
            // Today's.
            p.ctl.ttl = self.send_ctl(false, &[])?.ttl;
        }
        self.udp_out(&p.data, p.flags, (p.dest, p.scope), p.ctl, nonblock, true)?;
        Ok(())
    }

    /// A UDP option as set (0: never).
    fn kept_udp(&self, name: i32) -> i32 {
        let v = self.timeouts.opts.kept(17, name);
        v.and_then(|v| Some(i32::from_le_bytes(v[..].try_into().ok()?)))
            .unwrap_or(0)
    }

    /// Whether `len` bytes can go in datagrams of `gso` (0: in one) by an
    /// interface with `mtu` (udp_send_skb, udp_v6_send_skb).
    fn segments(&self, v6: bool, len: usize, gso: u16, mtu: u32) -> KResult<()> {
        let gso = gso as usize;
        if gso == 0 {
            return Ok(());
        }
        let head = if v6 { 48 } else { 28 };
        if head + len.min(gso) > mtu as usize {
            return Err(EMSGSIZE);
        }
        let no_sum = match v6 {
            true => self.kept_udp(101) != 0,
            false => self.timeouts.opts.on(11), // SO_NO_CHECK
        };
        if len > gso * MAX_SEGMENTS || no_sum {
            return Err(EINVAL);
        }
        Ok(())
    }

    /// Send a datagram; `late`: held back before, so a shutdown since then
    /// doesn't stop it, nor does an error.
    fn udp_out(
        &self,
        buf: &[u8],
        flags: u32,
        (dest, scope): (IpEndpoint, u32),
        mut ctl: SendCtl,
        nonblock: bool,
        late: bool,
    ) -> KResult<usize> {
        let v6 = matches!(dest.addr, IpAddress::Ipv6(_));
        if (ctl.src).is_some_and(|a| matches!(a, IpAddress::Ipv6(_)) != v6) {
            return Err(EINVAL);
        }
        let pending = || (!late).then(|| self.errors.take()).flatten();
        let shut = || !late && self.shut_wr.load(core::sync::atomic::Ordering::Relaxed);
        let dontfrag = ctl.dontfrag.unwrap_or_else(|| self.errors.dontfrag());
        // With the UDP header. In segments, only each has to fit.
        let gso = ctl.gso;
        let fits = |mtu: u32| {
            let mtu = if gso != 0 { u32::MAX } else { mtu };
            self.errors.fits(dest, 8 + buf.len(), mtu, dontfrag)
        };
        let segments = |mtu: u32| self.segments(v6, buf.len(), gso, mtu);
        // Received together, unless too long for one packet of lo's
        // (gso_features_check, with the Ethernet header).
        let headers = if v6 { 62 } else { 42 };
        if gso != 0 && buf.len() > gso as usize && headers + buf.len() < 65536 {
            static TRAIN: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
            let id = TRAIN.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            ctl.sent.train = (id | 1 << 31, gso);
        }
        let given = ctl.src;
        if ctl.src.is_none() && ctl.oif == 0 && !ctl.any {
            // Connected: from the address picked then (inet_saddr).
            let local = self.st.lock().local;
            // To a group maybe from none.
            let ours = |a: &IpAddress| matches!(a, IpAddress::Ipv6(_)) == v6;
            ctl.src = local.filter(|a| ours(a) && !a.is_unspecified());
        }
        let group = match v6 && dest.addr.is_multicast() {
            true => self.mc.st.lock().oif6,
            false => 0,
        };
        let oifs = [ctl.oif, scope, self.dev(), group];
        ctl.oif = oifs.into_iter().find(|&i| i != 0).unwrap_or(0);
        if let Some(a) = ctl.src {
            self.lo.take(&self.ns, a)?;
        }
        let tos = ctl.tos;
        let bound = {
            let st = self.st.lock();
            st.saddr.filter(|_| !ctl.any)
        };
        if let (IpAddress::Ipv4(_), Some(IpAddress::Ipv4(a))) = (dest.addr, ctl.src.or(bound)) {
            self.ns.check_own4(a)?;
        }
        if let (IpAddress::Ipv4(a), true) = (dest.addr, ctl.oif != 0) {
            self.ns.route(a, ctl.oif)?; // up
        }
        if let IpAddress::Ipv4(g) = dest.addr
            && g.is_multicast()
        {
            if let Some(e) = family_mismatch(self.only(&self.st.lock()), dest.addr) {
                return Err(e);
            }
            let dev = match ctl.oif {
                0 => self.mc_out(g, ctl.src.or(bound), 0)?.0,
                dev => dev,
            };
            fits(self.ns.dev_mtu(dev, true))?;
            if let Some(e) = pending() {
                return Err(e);
            }
            if shut() {
                return Err(EPIPE);
            }
            segments(self.ns.dev_mtu(dev, true))?;
            return each(buf, gso, |b| self.mc_send(b, g, dest.port, nonblock, &ctl));
        }
        if let Some(dev) = self.broadcast(dest.addr, ctl.oif, ctl.src.or(bound))?
            && let IpAddress::Ipv4(a) = dest.addr
        {
            fits(self.ns.dev_mtu(dev, true))?;
            if let Some(e) = pending() {
                return Err(e);
            }
            if shut() {
                return Err(EPIPE);
            }
            if let Some(e) = family_mismatch(self.only(&self.st.lock()), dest.addr) {
                return Err(e);
            }
            let src = match ctl.src.or(bound) {
                Some(IpAddress::Ipv4(s)) => s,
                _ if a.is_broadcast() => self.ns.group_source(dev),
                // The subnet's own.
                _ => self.ns.route(a, dev)?.src.ok_or(ENETUNREACH)?,
            };
            let to = (a, dest.port);
            segments(self.ns.dev_mtu(dev, true))?;
            return each(buf, gso, |b| {
                self.send_many(b, to, (dev, src), (ctl.ttl, true), nonblock, &ctl)
            });
        }
        if flags & MSG_DONTROUTE != 0 {
            self.direct(dest.addr)?;
        }
        // To another address of a subnet of lo's: from lo's own.
        if ctl.src.is_none()
            && bound.is_none()
            && let IpAddress::Ipv4(to) = dest.addr
            && self.lo.has(to)
        {
            let src = self.ns.route(to, 0).ok().and_then(|h| h.src);
            ctl.src = src.map(IpAddress::Ipv4);
        }
        let mut flow = self.flow(&self.st.lock(), dest, ctl.oif);
        (flow.tos, flow.mark) = (ctl.tos, ctl.sent.mark);
        flow.src = match given {
            Some(a) => bits(a),
            None if ctl.any => 0,
            None => flow.src,
        };
        if self.martian(ctl.src.or(bound), dest.addr, &flow) {
            return Err(EINVAL);
        }
        let mut via_lo = false;
        if ctl.oif != 0 {
            match self.oif_route(dest.addr, &mut ctl, &flow)? {
                OifRoute::Normal => {}
                OifRoute::ViaLo => via_lo = true,
                OifRoute::Lost => {
                    let mtu = self.ns.path_mtu(dest.addr, &flow);
                    fits(mtu)?;
                    let n = self.send_lost(buf.len(), late)?;
                    return segments(mtu).map(|_| n);
                }
            }
            if let Some(a) = ctl.src {
                self.lo.take(&self.ns, a)?;
            }
        }
        if ctl.oif == 0 {
            self.reachable(dest.addr, &flow)?;
        }
        if ctl.src.is_none() && bound.is_none() {
            ctl.src = match dest.addr {
                IpAddress::Ipv6(_) => Some(self.ns.source6(&flow)?),
                IpAddress::Ipv4(_) if flow.src != 0 => self.st.lock().local,
                IpAddress::Ipv4(_) => self.ns.route_of(&flow)?.src.map(IpAddress::Ipv4),
            };
        }
        if let Some(e) = family_mismatch(self.only(&self.st.lock()), dest.addr) {
            return Err(e);
        }
        let mtu = self.ns.path_mtu(dest.addr, &flow);
        fits(mtu)?;
        // To an IPv6 group: the interface, and whether sockets of this host
        // hear it.
        let group = match v6 {
            true => self.mc.group(&self.ns, dest.addr, &flow)?,
            false => None,
        };
        if group.is_some() && !ctl.mc_ttl {
            ctl.ttl = self.mc.st.lock().hops6;
        }
        if ctl.oif == 0 && self.ns.lost(dest.addr, &flow) {
            let n = self.send_lost(buf.len(), late)?;
            return segments(mtu).map(|_| n);
        }
        wait(self.timeouts.send.deadline(), || {
            if let Some(e) = pending() {
                return Some(Err(e));
            }
            if shut() {
                return Some(Err(EPIPE));
            }
            if let Err(e) = segments(mtu) {
                return Some(Err(e));
            }
            let mut st = self.st.lock();
            self.ns.with(|s| {
                let h = match self.udp_handle(s, &mut st) {
                    Ok(h) => h,
                    Err(e) => return Some(Err(e)),
                };
                let (here, wire) = match (group, dest.addr) {
                    (Some(by), IpAddress::Ipv6(g)) => super::mcast::ways(s, g.into(), by, ctl.ttl),
                    _ => (false, true),
                };
                // Once it is sent.
                let from = ctl.src.or(st.bound).map(|a| IpEndpoint::new(a, st.port));
                let copy = |s: &mut super::Stack, buf: &[u8]| {
                    if let (true, Some((ifindex, _)), Some(from)) = (here, group, from) {
                        let d = super::mcast::Sent {
                            from,
                            to: dest.addr,
                            port: dest.port,
                            ifindex,
                            data: buf,
                            hops: (ctl.ttl, tos),
                            sent: ctl.sent,
                        };
                        super::mcast::loop_udp(s, &d, true);
                    }
                    Some(Ok(buf.len()))
                };
                let parts = parts(buf, gso);
                if wire && parts.len() > 1 {
                    let u = s.sockets.get::<udp::Socket>(h);
                    if !u.has_room(parts.len(), buf.len(), gso as usize) {
                        return nonblock.then_some(Err(EAGAIN));
                    }
                }
                let tune = Tune::of(&self.ns, &st, v6);
                let send = |s: &mut super::Stack, buf: &[u8]| {
                    if !wire {
                        return copy(s, buf);
                    }
                    if let IpAddress::Ipv6(dst) = dest.addr
                        && buf.len() + 48 > super::STACK_MTU
                    {
                        use smoltcp::wire::{IpProtocol, Ipv6Repr, UdpRepr};
                        if group.is_none() && !s.iface.has_ip_addr(dest.addr) {
                            return Some(Err(EMSGSIZE));
                        }
                        let src = match ctl.src.or(st.bound) {
                            Some(IpAddress::Ipv6(a)) => a,
                            Some(_) => return Some(Err(EAFNOSUPPORT)),
                            None => s.iface.get_source_address_ipv6(&dst),
                        };
                        let udp = UdpRepr {
                            src_port: st.port,
                            dst_port: dest.port,
                        };
                        let ip = Ipv6Repr {
                            src_addr: src,
                            dst_addr: dst,
                            next_header: IpProtocol::Udp,
                            payload_len: udp.header_len() + buf.len(),
                            hop_limit: ctl.ttl,
                        };
                        s.dev.send_udp6(ip, udp, buf, tos, ctl.sent);
                        return copy(s, buf);
                    }
                    let u = s.sockets.get_mut::<udp::Socket>(h);
                    // A dual-stack sender can alternate families on each send.
                    tune.udp(u);
                    let mut meta = udp::UdpMetadata {
                        endpoint: dest,
                        local_address: ctl.src,
                        meta: super::rxmeta::send_meta_via(tos, tos, Some(ctl.ttl), via_lo),
                    };
                    (meta.meta.mark, meta.meta.priority) = (ctl.sent.mark, ctl.sent.prio);
                    (meta.meta.flow, meta.meta.train) = (flow.meta(), ctl.sent.train);
                    match u.send_slice(buf, meta) {
                        Ok(()) => copy(s, buf),
                        Err(udp::SendError::BufferFull) if nonblock => Some(Err(EAGAIN)),
                        Err(udp::SendError::BufferFull) => None,
                        Err(_) => Some(Err(ENETUNREACH)),
                    }
                };
                for part in parts {
                    let r = send(s, part);
                    if !matches!(r, Some(Ok(_))) {
                        return r;
                    }
                }
                // /proc/net/snmp's Udp is IPv4 only (mapped addresses are IPv4 here).
                if !v6 {
                    super::bump(&self.ns.stats.udp_out);
                }
                Some(Ok(buf.len()))
            })
        })
    }

    /// A datagram of `len` bytes that goes out of an interface where nobody
    /// takes it: gone, but the send still autobinds the socket.
    fn send_lost(&self, len: usize, late: bool) -> KResult<usize> {
        if !late && let Some(e) = self.errors.take() {
            return Err(e);
        }
        if !late && self.shut_wr.load(core::sync::atomic::Ordering::Relaxed) {
            return Err(EPIPE);
        }
        let mut st = self.st.lock();
        self.ns.with(|s| self.udp_handle(s, &mut st))?;
        Ok(len)
    }

    /// (Non-local) `dst` is routed through interface `oif` anyway.
    fn routed_by(&self, dst: IpAddress, f: &Flow) -> bool {
        match dst {
            IpAddress::Ipv4(_) => {
                (self.ns.route_of(&Flow { oif: 0, ..*f })).is_ok_and(|h| h.oif == f.oif)
            }
            _ => false,
        }
    }

    /// A unicast datagram to `dst` out interface `ctl.oif` (IP_PKTINFO /
    /// IPV6_PKTINFO), as Linux's route lookup with an output interface:
    /// a local address the interface owns, or one routed through it, goes
    /// as usual. Otherwise IPv6 has no route; IPv4 assumes `dst` is on
    /// the interface's link (ip_route_output_key_hash_rcu): out lo, a
    /// local address is received there and anything else dropped; out
    /// another interface, a local address (lo's) is lost on the wire. A
    /// source is then picked on the interface (inet_select_addr).
    fn oif_route(&self, dst: IpAddress, ctl: &mut SendCtl, flow: &Flow) -> KResult<OifRoute> {
        if let IpAddress::Ipv6(_) = dst {
            let e = self.ns.way6(flow)?;
            // This host's address by another's route: lost on the wire.
            let lost = e.ty != super::fib::LOCAL && self.ns.is_local(dst);
            return Ok(if lost {
                OifRoute::Lost
            } else {
                OifRoute::Normal
            });
        }
        let owner = self.ns.owner(dst);
        if owner == Some(ctl.oif) || owner.is_none() && self.routed_by(dst, flow) {
            return Ok(OifRoute::Normal);
        }
        let lo = self.ns.is_loopback_link(ctl.oif);
        let r = match (owner.is_some(), lo) {
            (true, true) => OifRoute::ViaLo,
            // Without a route the stack can't send it.
            (false, false) if self.ns.routable(dst, &Flow { oif: 0, ..*flow }).is_err() => {
                self.ns.route_of(flow)?;
                OifRoute::Lost
            }
            (false, false) => OifRoute::Normal,
            _ => OifRoute::Lost,
        };
        if ctl.src.is_none() && flow.src == 0 {
            ctl.src = self.ns.select_v4(ctl.oif).map(IpAddress::Ipv4);
        }
        Ok(r)
    }

    /// What a datagram goes out with: the socket's IP_TOS and IP_TTL (or
    /// IPV6_TCLASS and IPV6_UNICAST_HOPS for an IPv6 destination), unless
    /// a control message gives them, and a source address from
    /// IP_PKTINFO / IPV6_PKTINFO. Checked as Linux's ip_cmsg_send and
    /// ip6_datagram_send_ctl; the other family's are ignored.
    fn send_ctl(&self, v6: bool, extra: &[(i32, i32, Vec<u8>)]) -> KResult<SendCtl> {
        let mut ctl = {
            let st = self.st.lock();
            let get = |l, n| {
                st.opts
                    .get(&(l, n))
                    .copied()
                    .unwrap_or_else(|| opt_default(&self.ns, l, n))
            };
            SendCtl {
                dontfrag: None,
                tos: if v6 {
                    get(IPPROTO_IPV6, IPV6_TCLASS)
                } else {
                    get(0, IP_TOS)
                } as u8,
                ttl: if v6 {
                    get(IPPROTO_IPV6, IPV6_UNICAST_HOPS)
                } else {
                    get(0, IP_TTL)
                } as u8,
                mc_ttl: false,
                src: None,
                any: false,
                oif: 0,
                gso: self.kept_udp(UDP_SEGMENT) as u16,
                sent: self.timeouts.opts.sent(),
            }
        };
        // udp_cmsg_send
        for (_, ty, d) in extra.iter().filter(|c| c.0 == 17) {
            match (*ty, &d[..]) {
                (UDP_SEGMENT, &[a, b]) => ctl.gso = u16::from_ne_bytes([a, b]),
                _ => return Err(EINVAL),
            }
        }
        ctl.read(&self.ns, v6, extra)?;
        Ok(ctl)
    }

    /// A queued multicast datagram's length after the socket filter (None:
    /// dropped).
    fn mc_filtered(&self, d: &super::mcast::Dgram, port: u16) -> Option<usize> {
        if !self.filter.active() {
            return Some(d.data.len());
        }
        let (hdr, net, proto) = udp_headers(d.from, port, Some(d.to), d.data.len());
        let mut pkt = hdr.to_vec();
        pkt.extend_from_slice(&d.data);
        let p = super::filter::Packet {
            data: &pkt,
            net: &net,
            protocol: proto,
            dev: Some(super::filter::dev_for(d.from.addr, d.to)),
        };
        self.filter.accept(&p, 8).map(|k| k - 8)
    }

    /// Take note of a handshake or connection that is over.
    fn settle(&self, st: &mut St) {
        let Some(h) = st.handle.filter(|_| self.stream && !st.over) else {
            return;
        };
        let end = self.ns.with(|s| {
            let t = s.sockets.get::<tcp::Socket>(h);
            let end = st.remote.and_then(|r| s.tcp_end(r, st.port));
            let synced = t.synchronized();
            (
                t.state(),
                t.fin_received(),
                synced,
                end,
                (t.soft_error(), t.gave_up(), t.was_cut()),
            )
        });
        use tcp::State::*;
        let (state, fin, synced, end, (soft, gave_up, cut)) = end;
        if matches!(state, SynSent | SynReceived) {
            return;
        }
        let refused = st.connecting && !synced;
        st.connecting = false;
        if state != Closed {
            return;
        }
        st.over = true;
        st.err = match end.filter(|_| !gave_up) {
            _ if cut => ECONNRESET.0,
            // Only our half was open still (tcp_reset).
            Some(super::TcpEnd::Rst) if fin && !st.shut_wr => EPIPE.0,
            _ if fin && !gave_up => return,
            Some(super::TcpEnd::Fin) => return,
            Some(super::TcpEnd::Rst) if refused => ECONNREFUSED.0,
            Some(super::TcpEnd::Rst) => ECONNRESET.0,
            Some(super::TcpEnd::Error(e)) => e.0,
            // tcp_write_err
            None if soft != 0 => soft,
            None => ETIMEDOUT.0,
        };
        // There is one sk_err.
        self.errors.take();
    }

    /// The pending error, once (sock_error).
    fn take_err(&self, st: &mut St) -> Option<Errno> {
        self.settle(st);
        let e = Some(Errno(core::mem::take(&mut st.err))).filter(|e| e.0 != 0);
        e.or_else(|| self.errors.take_if(self.stream))
    }

    fn conn(&self, st: &St) -> Option<Conn> {
        let epoch = self.epoch.load(core::sync::atomic::Ordering::Relaxed);
        st.handle.map(|h| Conn { h, epoch })
    }

    /// Whether `c` is still its connection; ask with the stack locked.
    fn is_now(&self, c: Conn) -> bool {
        self.epoch.load(core::sync::atomic::Ordering::Relaxed) == c.epoch
    }

    /// A socket bound to ::ffff:0.0.0.0 keeps the address it connected from
    /// (SOCK_BINDADDR_LOCK).
    fn keep_local(&self, st: &mut St) {
        // So does a TCP one bound to a group.
        let group = self.stream && st.bound.is_some() && st.saddr.is_none();
        if !(group || st.mapped && st.bound.is_none()) || st.local.is_none() {
            return;
        }
        (st.bound, st.saddr) = (st.local, st.local);
        let mut ports = self.ns.ports.lock();
        for e in ports.iter_mut().filter(|e| e.who.ino == self.ino) {
            e.addr = st.bound;
        }
    }

    /// Its destroy notice's head, for `local` and `remote`.
    fn gone_note(
        &self,
        st: &St,
        local: IpEndpoint,
        remote: IpEndpoint,
        heard: bool,
    ) -> super::sockdiag::GoneNote {
        // As TCP_INFO: an IPv6 socket's IPv4 peers have IPv4 headers.
        let (pmtu, hdr) = match st.remote {
            Some(r) if r.addr.version() == smoltcp::wire::IpVersion::Ipv6 => {
                (self.tcp_mtu(r.addr), 60)
            }
            Some(r) => (self.tcp_mtu(r.addr), 40),
            None => (1500, 40),
        };
        super::sockdiag::GoneNote {
            heard,
            v6: self.v6,
            stream: self.stream,
            local,
            remote,
            ifindex: self
                .timeouts
                .opts
                .bound
                .0
                .load(core::sync::atomic::Ordering::Relaxed),
            cookie: self.timeouts.opts.cookie(),
            pmtu,
            hdr,
            fin: false,
        }
    }

    /// No address and no port.
    fn unspec(&self) -> IpEndpoint {
        let a = if self.v6 {
            IpAddress::Ipv6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddress::Ipv4(Ipv4Addr::UNSPECIFIED)
        };
        IpEndpoint::new(a, 0)
    }

    /// Where it is bound: the address given to bind (else none) and its port.
    fn bound_end(&self, st: &St) -> IpEndpoint {
        IpEndpoint::new(st.bound.unwrap_or(self.unspec().addr), st.port)
    }

    /// A listener's destroy notice, for it and its connections not accepted.
    fn listener_note(&self, st: &St, heard: bool) -> super::sockdiag::GoneNote {
        self.gone_note(st, self.bound_end(st), self.unspec(), heard)
    }

    /// Someone is in its destroy group (sock_diag_has_destroy_listeners).
    fn heard(&self) -> bool {
        let group = super::sockdiag::gone_group(self.v6, self.stream);
        super::netlink::diag_heard(self.ns.id, group)
    }

    /// tcp_disconnect: a fresh socket again, but for its options, a port
    /// given to bind, and an error to report.
    fn disconnect(&self, st: &mut St) {
        self.settle(st);
        let mut held = self.lo.take_all();
        self.keep_local(st);
        if let Some(a) = st.bound {
            let _ = self.lo.take(&self.ns, a); // held already: can't fail
        }
        let h = st.handle.take();
        let who = (self.timeouts.opts.owner().0, self.v6);
        let heard = self.heard();
        let of = self.listener_note(st, heard);
        let ended = self.gone_note(st, of.local, of.remote, heard);
        let mut last = None;
        let reset = self.ns.with(|s| {
            self.epoch
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            s.drop_listener(self.ino, &of);
            use tcp::State::*;
            let mut reset = false;
            if let Some(h) = h {
                s.tcp_errors.remove(&h);
                let t = s.sockets.get_mut::<tcp::Socket>(h);
                // What its destroy notice will say, in any state.
                if let (Some(l), Some(r)) = (t.local_endpoint(), t.remote_endpoint()) {
                    last = Some(Last {
                        local: l,
                        remote: r,
                        unacked: t.send_queue() as u32,
                        window: t.info().remote_window as u32,
                        aborted: false,
                        info: super::tcpinfo::connection(
                            Closed,
                            &t.info(),
                            ended.pmtu,
                            ended.hdr,
                            super::now(),
                        ),
                    });
                }
                match t.state() {
                    Established | CloseWait | FinWait1 | FinWait2 | SynReceived => {
                        reset = true;
                        t.abort();
                        // Until the RST is out.
                        s.orphan(h, core::mem::take(&mut held), who, None);
                    }
                    state => {
                        reset = state == SynSent;
                        s.sockets.remove(h);
                    }
                }
            }
            held.into_iter().for_each(|a| s.release_lo(a));
            reset
        });
        if reset {
            self.errors.take();
            st.err = ECONNRESET.0;
        }
        if st.fixed {
            unclaim_listen(&self.ns, self.ino);
        } else if st.port != 0 {
            release(&self.ns, self.ino);
            st.stale = true;
        }
        (st.remote, st.local, st.snap) = (None, None, None);
        // Again with no connection: still the last one, now disconnected.
        st.last = last.or(st.last.take().map(|l| Last {
            aborted: false,
            ..l
        }));
        st.picked = false;
        (st.listening, st.connecting, st.over) = (false, false, false);
        (st.shut_rd, st.shut_wr) = (false, false);
        self.shut_rd
            .store(false, core::sync::atomic::Ordering::Relaxed);
        (st.phase, st.asked) = (Phase::Unconnected, false);
        self.errors.head.tell(0);
        super::wake();
    }

    /// Claim a port for connect or listen, unless it has one.
    /// For a connection to `to`, if any.
    fn take_port(&self, st: &mut St, to: Option<IpEndpoint>) -> KResult<()> {
        if st.port == 0 || st.stale {
            let at = (st.bound, self.only(st));
            let busy = to.map(|r| {
                let get = |name, def| self.ns.sysctl_ints(name, [def])[0];
                let lo = match r.addr {
                    IpAddress::Ipv4(a) => a.is_loopback(),
                    IpAddress::Ipv6(a) => a.is_loopback(),
                };
                let reuse = match get("ipv4/tcp_tw_reuse", 2) {
                    0 => false,
                    1 => true,
                    _ => lo,
                };
                let delay = get("ipv4/tcp_tw_reuse_delay", 1000).max(0) as u64;
                self.ns.with(|s| s.busy_ports(r, reuse.then_some(delay)))
            });
            st.port = reserve_but(&self.ns, true, at, 0, st.reuse, &self.member, busy.as_ref())
                .map_err(|e| if to.is_some() { EADDRNOTAVAIL } else { e })?;
            st.stale = false;
        }
        Ok(())
    }

    /// The connection connect was called for before, if it still is to tell
    /// how that went.
    fn begun(&self, st: &St) -> KResult<Option<Conn>> {
        match st.phase {
            Phase::Connecting => self.conn(st).ok_or(EINVAL).map(Some),
            Phase::Connected => Err(EISCONN),
            Phase::Stuck => Err(EINVAL),
            Phase::Unconnected if st.listening => Err(EISCONN),
            Phase::Unconnected => Ok(None),
        }
    }

    /// The rest of connect, first called or called again: wait for the
    /// handshake and tell how it went.
    fn finish_connect(&self, c: Conn, nonblock: bool, busy: Errno) -> KResult<()> {
        let done = || {
            self.ns.with(|s| {
                !self.is_now(c)
                    || !matches!(
                        s.sockets.get::<tcp::Socket>(c.h).state(),
                        tcp::State::SynSent | tcp::State::SynReceived
                    )
            })
        };
        if nonblock {
            if !done() {
                return Err(busy);
            }
        } else {
            match wait(self.timeouts.send.deadline(), || done().then_some(Ok(()))) {
                // The connection continues in the background.
                Err(ERESTARTSYS | EINTR) => return Err(EINTR),
                Err(EAGAIN) => return Err(busy),
                r => r?,
            }
        }
        let mut st = self.st.lock();
        if !self.ns.with(|_| self.is_now(c)) {
            // Another thread disconnected, or shut it down.
            if st.asked {
                return Err(EPIPE);
            }
            return Err(self.take_err(&mut st).unwrap_or(ECONNABORTED));
        }
        self.settle(&mut st);
        let state = |s: &mut Stack| s.sockets.get::<tcp::Socket>(c.h).state();
        if matches!(
            self.ns.with(state),
            tcp::State::Closed | tcp::State::TimeWait
        ) {
            let e = self.take_err(&mut st).unwrap_or(ECONNABORTED);
            self.disconnect(&mut st);
            return Err(e);
        }
        st.phase = Phase::Connected;
        Ok(())
    }

    fn tcp_recv(&self, buf: &mut [u8], flags: u32, nonblock: bool) -> KResult<usize> {
        let c = {
            let mut st = self.st.lock();
            match self.conn(&st) {
                Some(c) => c,
                None => {
                    return match self.take_err(&mut st) {
                        Some(e) => Err(e),
                        None if st.shut_rd => Ok(0),
                        None => Err(ENOTCONN),
                    };
                }
            }
        };
        let h = c.h;
        let peek = flags & MSG_PEEK != 0;
        let opts = &self.timeouts.opts;
        let mut done = 0;
        let dl = self.timeouts.recv.deadline();
        let r = wait(dl, || {
            self.ns.with(|s| {
                if !self.is_now(c) {
                    return Some(Err(EPIPE));
                }
                let at = s.arrival.get(&h).copied().unwrap_or(0);
                let t = s.sockets.get_mut::<tcp::Socket>(h);
                // SO_PEEK_OFF: past what earlier peeks saw. Read and moved
                // under the stack's lock.
                let skip = opts.peek_off().filter(|_| peek).unwrap_or(0);
                let past = skip > 0 && t.recv_queue() <= skip;
                let at_mark = done > 0 && t.at_mark();
                let (n, stop) = match t.can_recv() && !past && !at_mark {
                    true => t.read(&mut buf[done..], peek.then_some(skip)),
                    false => (0, at_mark),
                };
                // Of an urgent byte alone nothing is read.
                let past = past || n == 0 && t.can_recv();
                if n > 0 || t.can_recv() && buf.is_empty() {
                    if done == 0 {
                        self.rx_stamp
                            .store(at, core::sync::atomic::Ordering::Relaxed);
                    }
                    if peek {
                        opts.peeked(n);
                    } else {
                        opts.consumed(n);
                    }
                    done += n;
                    let more = flags & MSG_WAITALL != 0 && !self.errors.is_pending();
                    if more && !peek && !stop && done < buf.len() && t.may_recv() && !nonblock {
                        return None;
                    }
                    Some(Ok(done))
                } else if done == 0
                    && t.state() == tcp::State::Closed
                    && (past || matches!(t.recv_slice(&mut []), Err(tcp::RecvError::InvalidState)))
                {
                    // Closed with no FIN taken: sorted out below.
                    Some(Err(ECONNRESET))
                } else if done == 0
                    && let Some(e) = self.errors.take()
                {
                    Some(Err(e))
                } else if stop && done > 0 {
                    Some(Ok(done))
                } else if !t.may_recv()
                    && !matches!(t.state(), tcp::State::SynSent | tcp::State::SynReceived)
                    || past && fin_seen(t.state())
                    || (done > 0 && (flags & MSG_WAITALL == 0 || self.errors.is_pending()))
                    || self.shut_rd.load(core::sync::atomic::Ordering::Relaxed)
                {
                    // What came before (or after) SHUT_RD is still read.
                    Some(Ok(done))
                } else if nonblock {
                    Some(Err(EAGAIN))
                } else {
                    None
                }
            })
        });
        match r {
            Err(_) if done > 0 => Ok(done),
            // The error once; EOF after that or a FIN.
            Err(ECONNRESET) => self.take_err(&mut self.st.lock()).map_or(Ok(0), Err),
            r => r,
        }
    }

    /// Take the urgent byte (tcp_recv_urg): never waits.
    fn recv_urgent(&self, buf: &mut [u8], flags: u32) -> KResult<(usize, u32)> {
        let st = self.st.lock();
        if st.listening {
            return Err(ENOTCONN);
        }
        let h = st.handle.ok_or(EINVAL)?;
        self.ns.with(|s| {
            let t = s.sockets.get_mut::<tcp::Socket>(h);
            if t.urgent_inline {
                return Err(EINVAL);
            }
            let Some(b) = t.urgent_byte() else {
                return match t.urgent_coming() {
                    true if st.shut_rd || fin_seen(t.state()) => Ok((0, 0)),
                    true => Err(EAGAIN),
                    false => Err(EINVAL),
                };
            };
            if flags & MSG_PEEK == 0 {
                t.take_urgent();
            }
            Ok(match buf.first_mut() {
                Some(to) => {
                    *to = b;
                    (1, MSG_OOB)
                }
                None => (0, MSG_OOB | MSG_TRUNC),
            })
        })
    }

    fn tcp_send(&self, buf: &[u8], flags: u32, nonblock: bool) -> KResult<usize> {
        let dl = self.timeouts.send.deadline();
        let c = {
            let mut st = self.st.lock();
            self.settle(&mut st);
            match self.conn(&st) {
                Some(c) => c,
                None => return Err(self.take_err(&mut st).unwrap_or(EPIPE)),
            }
        };
        let h = c.h;
        let gone = |s: &mut Stack| {
            !self.is_now(c) || {
                let state = s.sockets.get::<tcp::Socket>(h).state();
                !matches!(state, tcp::State::SynSent | tcp::State::SynReceived)
            }
        };
        if !nonblock && !self.ns.with(gone) {
            // Wait for a pending nonblocking connect to finish.
            wait(dl, || self.ns.with(gone).then_some(Ok(())))?;
        }
        {
            // A refused connect or a reset is reported first, without
            // SIGPIPE (sk_err before the EPIPE check).
            let mut st = self.st.lock();
            if let Some(e) = self.take_err(&mut st) {
                return Err(e);
            }
            if st.shut_wr {
                return Err(EPIPE);
            }
        }
        let mut done = 0;
        while done < buf.len() {
            let r = wait(dl, || {
                self.ns.with(|s| {
                    if !self.is_now(c) {
                        return Some(Err(EPIPE));
                    }
                    let t = s.sockets.get_mut::<tcp::Socket>(h);
                    if !t.may_send() {
                        if matches!(t.state(), tcp::State::SynSent | tcp::State::SynReceived) {
                            return if nonblock { Some(Err(EAGAIN)) } else { None };
                        }
                        Some(Err(EPIPE))
                    } else if t.can_send() {
                        let n = t.send_slice(&buf[done..]).unwrap_or(0);
                        if n > 0 && flags & MSG_OOB != 0 {
                            t.mark_urgent();
                        }
                        if n > 0 {
                            // Not what filled the buffer.
                            t.more_follows(flags & MSG_MORE != 0 && done + n == buf.len());
                        }
                        Some(Ok(n))
                    } else if done == 0
                        && let Some(e) = self.errors.take()
                    {
                        Some(Err(e))
                    } else if nonblock || self.errors.is_pending() {
                        // An error after some was sent is for the next call.
                        Some(Err(EAGAIN))
                    } else {
                        None
                    }
                })
            });
            match r {
                Ok(n) => done += n,
                Err(e) if done > 0 && e != EPIPE => return Ok(done),
                Err(EPIPE) => {
                    if flags & MSG_NOSIGNAL == 0 {
                        crate::task::signal::send_thread(
                            &crate::task::current_arc(),
                            crate::task::signal::SIGPIPE,
                        );
                    }
                    return if done > 0 { Ok(done) } else { Err(EPIPE) };
                }
                Err(e) => return Err(e),
            }
        }
        Ok(done)
    }
}

impl InetSocket {
    /// Read the oldest entry of the error queue (Linux ip_recv_error,
    /// ipv6_recv_error); never waits, and MSG_PEEK changes nothing.
    fn recv_error(&self, buf: &mut [u8]) -> KResult<(usize, SockAddr, u32, Ancillary)> {
        let (n, to, flags, anc) = self.errors.read(buf)?;
        let from = self.ns.sender(self.ep_addr(to));
        Ok((n, from, flags, anc))
    }

    /// `udp_take`, with the sender's scope id.
    fn udp_recv(
        &self,
        buf: &mut [u8],
        flags: u32,
        nonblock: bool,
        report: bool,
    ) -> KResult<(usize, SockAddr, u32, RxMeta)> {
        let (n, from, f, m) = self.udp_take(buf, flags, nonblock, report)?;
        Ok((n, self.ns.sender(from), f, m))
    }

    /// Receive a UDP datagram, with what was learned about it.
    /// `report`: a pending error first, and SO_PEEK_OFF goes (not for
    /// FIONREAD).
    fn udp_take(
        &self,
        buf: &mut [u8],
        flags: u32,
        nonblock: bool,
        report: bool,
    ) -> KResult<(usize, SockAddr, u32, RxMeta)> {
        let nonblock = nonblock || flags & MSG_DONTWAIT != 0;
        wait(self.timeouts.recv.deadline(), || {
            if let Some(e) = self.errors.take_if(report) {
                return Some(Err(e));
            }
            let mut st = self.st.lock();
            self.ns.with(|s| {
                let h = match st.handle.map_or_else(|| self.udp_handle(s, &mut st), Ok) {
                    Ok(h) => h,
                    Err(e) => return Some(Err(e)),
                };
                let at = s.arrival.get(&h).copied().unwrap_or(0);
                self.rx_stamp
                    .store(at, core::sync::atomic::Ordering::Relaxed);
                let u = s.sockets.get_mut::<udp::Socket>(h);
                let to = u.endpoint();
                // Multicast datagrams, queued outside smoltcp.
                {
                    let mut m = self.mc.st.lock();
                    while let Some(d) = m.q.front() {
                        let Some(k) = self.mc_filtered(d, to.port) else {
                            m.pop();
                            continue;
                        };
                        let n = k.min(buf.len());
                        buf[..n].copy_from_slice(&d.data[..n]);
                        let fl = if k > buf.len() { MSG_TRUNC } else { 0 };
                        let len = if flags & MSG_TRUNC != 0 { k } else { n };
                        let from = d.from;
                        let hops = Some(d.hops);
                        let meta = RxMeta {
                            dst: Some((d.to, d.to, d.ifindex)),
                            group_from: match d.from.addr {
                                IpAddress::Ipv4(a) => Some(a),
                                _ => None,
                            },
                            port: to.port,
                            hops,
                            flow: [0; 4],
                            sent: d.sent,
                            gro: match d.sent.train.1 {
                                size if d.data.len() > size as usize => size,
                                _ => 0,
                            },
                        };
                        if flags & MSG_PEEK == 0 {
                            m.pop();
                            super::bump(&self.ns.stats.udp_in);
                        }
                        return Some(Ok((len, self.ep_addr(from), fl, meta)));
                    }
                }
                // SO_PEEK_OFF: past what earlier peeks saw, so maybe in a
                // later datagram.
                let peek = flags & MSG_PEEK != 0;
                let off = self.timeouts.opts.peek_off().filter(|_| peek && report);
                let (mut skip, mut nth) = (off.unwrap_or(0), 0);
                loop {
                    // UDP_GRO: the datagrams of one send together.
                    let train = u.peek_nth(if peek { nth } else { 0 });
                    let train = train.map_or((0, 0), |(_, m)| m.meta.train);
                    let (mut joined, mut parts) = (Vec::new(), 1);
                    let r = if train.0 != 0 {
                        let mut first = None;
                        parts = 0;
                        while let Ok((d, m)) = u.peek_nth(if peek { nth + parts } else { 0 })
                            && m.meta.train == train
                        {
                            joined.extend_from_slice(d);
                            let id = m.meta.id;
                            first.get_or_insert((m.endpoint, m.local_address, id));
                            if !peek {
                                if parts > 0 {
                                    super::rxmeta::take(id, false);
                                }
                                let _ = u.recv();
                            }
                            parts += 1;
                        }
                        first
                            .map(|(from, to, id)| (&joined[..], from, to, id))
                            .ok_or(udp::RecvError::Exhausted)
                    } else if peek {
                        u.peek_nth(nth)
                            .map(|(d, m)| (d, m.endpoint, m.local_address, m.meta.id))
                    } else {
                        u.recv()
                            .map(|(d, m)| (d, m.endpoint, m.local_address, m.meta.id))
                    };
                    let note = r.as_ref().ok().and_then(|r| super::rxmeta::take(r.3, peek));
                    let hops = note.map(|n| (n.ttl, n.tos));
                    let flow = note.map_or([0; 4], |n| n.flow);
                    let via_lo = note.is_some_and(|n| n.via_lo);
                    let id = r.as_ref().map_or(0, |r| r.3);
                    let r = r.map(|(d, from, dst, _)| (d, from, dst));
                    let r = match r {
                        // The filter sees the UDP header and payload.
                        Ok((d, from, dst)) if self.filter.active() => {
                            let (hdr, net, proto) = udp_headers(from, to.port, to.addr, d.len());
                            let mut pkt = hdr.to_vec();
                            pkt.extend_from_slice(d);
                            let p = super::filter::Packet {
                                data: &pkt,
                                net: &net,
                                protocol: proto,
                                dev: Some(super::filter::dev_for(
                                    from.addr,
                                    dst.or(to.addr).unwrap_or(Ipv4Addr::UNSPECIFIED.into()),
                                )),
                            };
                            match self.filter.accept(&p, 8) {
                                None => {
                                    match nth {
                                        0 if peek => (0..parts).for_each(|_| discard(u)),
                                        _ if peek => nth += parts,
                                        _ => {}
                                    }
                                    continue;
                                }
                                Some(k) => Ok((&d[..k - 8], from, dst)),
                            }
                        }
                        r => r,
                    };
                    match r {
                        // An empty one is passed once peeked at.
                        Ok((d, _, _))
                            if skip > 0 && skip >= d.len()
                                || off.is_some()
                                    && d.is_empty()
                                    && note.is_some_and(|n| n.peeked) =>
                        {
                            skip -= d.len();
                            nth += parts;
                        }
                        Ok((d, from, dst)) => {
                            // Received on the interface that owns the
                            // address (lo when sent out lo to it).
                            let lo = super::filter::is_loopback(from.addr)
                                || s.iface.has_ip_addr(from.addr);
                            let guess = if lo { 1 } else { 2 };
                            let ifindex = |a| match via_lo {
                                true => 1,
                                false => self.ns.owner(a).unwrap_or(guess),
                            };
                            let spec = dst.filter(|a| !a.is_multicast()).or(dst);
                            let meta = RxMeta {
                                dst: dst.map(|a| (a, spec.unwrap_or(a), ifindex(a))),
                                port: to.port,
                                hops,
                                flow,
                                sent: note.map(|n| n.sent).unwrap_or_default(),
                                gro: if parts > 1 { train.1 } else { 0 },
                                group_from: None,
                            };
                            if flags & MSG_PEEK == 0
                                && matches!(from.addr, smoltcp::wire::IpAddress::Ipv4(_))
                            {
                                super::bump(&self.ns.stats.udp_in);
                            }
                            if peek && report && d.is_empty() {
                                super::rxmeta::peeked(id);
                            }
                            let n = (d.len() - skip).min(buf.len());
                            buf[..n].copy_from_slice(&d[skip..skip + n]);
                            let fl = if d.len() > buf.len() && d.len() - skip >= buf.len() {
                                MSG_TRUNC
                            } else {
                                0
                            };
                            let len = if flags & MSG_TRUNC != 0 { d.len() } else { n };
                            return Some(Ok((len, self.ep_addr(from), fl, meta)));
                        }
                        Err(_) if nonblock => return Some(Err(EAGAIN)),
                        // Shut down: ends a wait.
                        Err(_) if self.shut_rd.load(core::sync::atomic::Ordering::Relaxed) => {
                            return Some(Ok((0, SockAddr::Unspec, 0, RxMeta::default())));
                        }
                        Err(_) => return None,
                    }
                }
            })
        })
        .inspect(|r| {
            if flags & MSG_PEEK == 0 {
                self.timeouts.received(self.rx_stamp().unwrap_or(1));
                self.timeouts.opts.consumed(r.0);
            } else if report {
                self.timeouts.opts.peeked(r.0);
            }
        })
    }
}

impl SocketOps for InetSocket {
    fn steer(&self, new: Option<super::reuse::Steer>) -> KResult<()> {
        let st = self.st.lock();
        // sk_unhashed
        let idle = match self.stream {
            true => !st.listening && st.handle.is_none(),
            false => st.port == 0,
        };
        // Nobody joins or leaves meanwhile.
        let _ports = self.ns.ports.lock();
        self.member.steer(new, st.reuse & REUSEPORT != 0, idle)
    }

    fn is_tcp(&self) -> bool {
        self.stream
    }
    fn owned(&self, o: crate::fasync::Fown) {
        *self.errors.owner.lock() = o;
    }
    fn set_error(&self, e: Errno) {
        if !self.stream {
            self.errors.put(e);
        }
    }
    /// tcp_inq_hint: a FIN counts as one byte.
    fn inq(&self) -> Option<usize> {
        if !self.stream {
            return None;
        }
        let st = self.st.lock();
        let h = st.handle?;
        Some(self.ns.with(|s| {
            let t = s.sockets.get::<tcp::Socket>(h);
            t.recv_queue() + t.fin_received() as usize
        }))
    }
    /// tcp_ioctl and udp_ioctl.
    fn queue_ioctl(&self, cmd: u32) -> KResult<usize> {
        let st = self.st.lock();
        let (h, listening) = (st.handle, st.listening);
        if !self.stream {
            drop(st);
            return match (cmd, h) {
                (SIOCINQ | SIOCOUTQ, None) => Ok(0),
                (SIOCINQ, _) => Ok(self
                    .udp_recv(&mut [], MSG_PEEK | MSG_TRUNC, true, false)
                    .map_or(0, |r| r.0)),
                (SIOCOUTQ, Some(h)) => Ok(self
                    .ns
                    .with(|s| s.sockets.get::<udp::Socket>(h).send_queue())
                    + (self.cork.lock().pending.as_ref()).map_or(0, |p| 768 + p.data.len())),
                _ => Err(ENOTTY),
            };
        }
        if cmd == SIOCATMARK {
            let at = |h| {
                self.ns
                    .with(|s| s.sockets.get::<tcp::Socket>(h).at_mark() as usize)
            };
            return Ok(h.map_or(0, at));
        }
        if listening {
            return Err(EINVAL);
        }
        let Some(h) = h else { return Ok(0) };
        Ok(self.ns.with(|s| {
            let t = s.sockets.get::<tcp::Socket>(h);
            match cmd {
                SIOCINQ => t.recv_before_mark(),
                SIOCOUTQ => t.send_queue(),
                _ => t.unsent_queue(),
            }
        }))
    }
    fn timeouts(&self) -> &super::timeout::Timeouts {
        &self.timeouts
    }
    fn meminfo(&self) -> Option<(u32, u32)> {
        let h = self.st.lock().handle.filter(|_| !self.stream)?;
        Some(self.ns.with(|s| {
            let u = s.sockets.get::<udp::Socket>(h);
            (u.rmem_alloc() as u32, u.drops())
        }))
    }
    fn options_changed(&self) {
        let st = self.st.lock();
        // SO_MARK, SO_BINDTODEVICE.
        self.retune(&st);
        if let Some(s) = &st.snap {
            *s.lock() = self.snap_of(&st);
        }
    }
    fn recvmsg(
        &self,
        buf: &mut [u8],
        flags: u32,
        nonblock: bool,
    ) -> KResult<(usize, SockAddr, u32, Ancillary)> {
        if flags & super::icmperr::MSG_ERRQUEUE != 0 {
            return self.recv_error(buf);
        }
        if self.stream {
            let (n, a, f) = self.recvfrom(buf, flags, nonblock)?;
            let mut anc = Ancillary::default();
            let on = self.st.lock().opts.get(&(IPPROTO_TCP, TCP_INQ)) == Some(&1);
            if let Some(left) = self.inq().filter(|_| on) {
                let left = (left as i32).to_le_bytes().to_vec();
                anc.extra.push((IPPROTO_TCP, TCP_INQ, left));
            }
            return Ok((n, a, f, anc));
        }
        let (n, a, f, m) = self.udp_recv(buf, flags, nonblock, true)?;
        let mut anc = Ancillary::default();
        self.pktinfo(&mut anc, &m);
        Ok((n, a, f, anc))
    }
    fn rx_stamp(&self) -> Option<u64> {
        Some(self.rx_stamp.load(core::sync::atomic::Ordering::Relaxed)).filter(|&t| t != 0)
    }
    fn netns(&self) -> Arc<NetNs> {
        self.ns.clone()
    }

    fn bind(&self, addr: SockAddr) -> KResult<()> {
        let given = addr.clone();
        let (ip, port) = self.ip_of(addr)?;
        if self.stream {
            crate::landlock::check_port(port, crate::landlock::NET_BIND_TCP)?;
        }
        if let IpAddress::Ipv6(a) = ip
            && !a.is_unspecified()
        {
            if self.stream && a.is_multicast() {
                return Err(EINVAL);
            }
            let st = self.st.lock();
            if st.port != 0 && !st.stale {
                return Err(EINVAL);
            }
            drop(st);
            self.timeouts.opts.take_scope(&given, false, 0)?;
            self.ns.check_own6(a, self.dev())?;
        }
        let mapped = self.v6 && matches!(ip, IpAddress::Ipv4(_));
        if mapped && self.st.lock().v6only {
            return Err(EINVAL);
        }
        let local = self.ns.is_local(ip)
            || (ip.is_multicast() && !(self.stream && matches!(ip, IpAddress::Ipv6(_))))
            || self.ns.is_broadcast(ip);
        if !ip.is_unspecified() && !local {
            return Err(EADDRNOTAVAIL);
        }
        self.ns.check_bind_port(port)?;
        let saddr = (!ip.is_unspecified() && !self.is_group(ip)).then_some(ip);
        let mut st = self.st.lock();
        if st.port != 0 && !st.stale || self.stream && st.handle.is_some() {
            return Err(EINVAL);
        }
        self.lo.take(&self.ns, ip)?;
        let bound = (!ip.is_unspecified()).then_some(ip);
        st.mapped = mapped;
        let at = (bound, self.only_at(&st, bound));
        st.port = reserve(&self.ns, self.stream, at, port, st.reuse, &self.member)
            // The old address is gone all the same, as on Linux.
            .inspect_err(|_| (st.bound, st.saddr, st.mapped) = (None, None, false))?;
        st.v6only |= self.v6 && !mapped && bound.is_some();
        st.fixed = port != 0;
        (st.bound, st.saddr) = (bound, saddr);
        st.stale = false;
        if !self.stream {
            // Receive from now on, as Linux does once bound.
            self.ns.with(|s| self.udp_handle(s, &mut st))?;
        }
        Ok(())
    }

    fn connect(&self, addr: SockAddr, nonblock: bool) -> KResult<()> {
        if self.stream {
            if let SockAddr::Unspec = addr {
                let mut st = self.st.lock();
                self.disconnect(&mut st);
                st.asked = true;
                return Ok(());
            }
            if let Ok((_, port)) = self.ip_of(addr.clone()) {
                crate::landlock::check_port(port, crate::landlock::NET_CONNECT_TCP)?;
            }
            // Refused before anything changes.
            let begun = self.begun(&self.st.lock())?;
            if let Some(c) = begun {
                return self.finish_connect(c, nonblock, EALREADY);
            }
        }
        if !matches!(addr, SockAddr::Unspec) {
            self.ip_of(addr.clone())?; // of its family
        }
        if let SockAddr::Inet6(a, ..) = addr {
            if self.stream && a.is_multicast() {
                return Err(ENETUNREACH);
            }
            let group = self.mc.st.lock().oif6;
            self.timeouts.opts.take_scope(&addr, true, group)?;
        }
        if !self.stream {
            let remote = match addr {
                SockAddr::Unspec => {
                    // __udp_disconnect.
                    self.timeouts.opts.set_dev(0);
                    None
                }
                a => {
                    let (ip, port) = self.ip_of(a)?;
                    let ep = dest_ep(self.st.lock().mapped, ip, port);
                    let src = {
                        let st = self.st.lock();
                        st.saddr.or(st.local)
                    };
                    match ep.addr {
                        IpAddress::Ipv4(g) if g.is_multicast() && !self.v6 => {
                            self.mc_out(g, src, self.dev())?;
                        }
                        _ if self.broadcast(ep.addr, 0, src)?.is_some() => {}
                        IpAddress::Ipv6(_) => {}
                        _ => {
                            let f = self.flow(&self.st.lock(), ep, self.dev());
                            self.reachable(ep.addr, &f)?;
                            if self.martian(src, ep.addr, &f) {
                                return Err(EINVAL);
                            }
                        }
                    }
                    if let Some(e) = family_mismatch(self.only(&self.st.lock()), ep.addr) {
                        return Err(e);
                    }
                    self.lo.take(&self.ns, ep.addr)?;
                    // What is held back goes there too.
                    if let Some(p) = self.cork.lock().pending.as_mut() {
                        p.lost |= p.dest.addr.version() != ep.addr.version();
                        p.dest = ep;
                    }
                    Some(ep)
                }
            };
            let bound = self.st.lock().saddr;
            let many = match remote.map(|r| r.addr) {
                Some(IpAddress::Ipv4(g)) if g.is_multicast() && !self.v6 => {
                    Some(self.mc_out(g, bound, self.dev())?.1)
                }
                Some(IpAddress::Ipv4(_)) => {
                    let f = self.flow(&self.st.lock(), remote.unwrap(), self.dev());
                    self.ns.route_of(&f)?.src
                }
                _ => None,
            };
            let mut picked = false;
            let from = match remote.map(|r| r.addr) {
                Some(IpAddress::Ipv6(a)) => {
                    let oif = match (self.dev(), a.is_multicast()) {
                        (0, true) => self.mc.st.lock().oif6,
                        (i, _) => i,
                    };
                    let f = {
                        let mut st = self.st.lock();
                        st.picked = false;
                        self.flow(&st, remote.unwrap(), oif)
                    };
                    let src = self.ns.source6(&f);
                    // Kept until a disconnect.
                    let was = self
                        .st
                        .lock()
                        .local
                        .filter(|l| matches!(l, IpAddress::Ipv6(_)));
                    picked = was.or(bound).is_none();
                    match (src, was.or(bound)) {
                        (Ok(_) | Err(EADDRNOTAVAIL), Some(s)) => Some(s),
                        (r, _) => Some(r?),
                    }
                }
                _ => many.map(IpAddress::Ipv4),
            };
            let mut st = self.st.lock();
            st.picked = picked;
            st.local = self.ns.with(|s| -> KResult<_> {
                if remote.is_none() {
                    let Some(h) = st.handle else {
                        return Ok(None);
                    };
                    self.keep_local(&mut st);
                    let u = s.sockets.get_mut::<udp::Socket>(h);
                    u.set_peer(None);
                    if st.fixed {
                        u.rebind(IpListenEndpoint {
                            addr: st.bound,
                            port: st.port,
                        });
                    } else {
                        // One it was given goes.
                        u.unbind();
                        release(&self.ns, self.ino);
                        st.port = 0;
                    }
                    return Ok(None);
                }
                // connect autobinds a local port, as Linux.
                let h = self.udp_handle(s, &mut st)?;
                // It receives at the address it would send from.
                let local = remote
                    .and_then(|r| (bound.or(from)).or_else(|| s.iface.get_source_address(&r.addr)));
                let u = s.sockets.get_mut::<udp::Socket>(h);
                u.set_peer(remote.map(|r| (r, st.bound.or(local))));
                Ok(local)
            })?;
            st.remote = remote;
            self.mc_sync(&st);
            return Ok(());
        }
        let (ip, port) = self.ip_of(addr)?;
        let c = {
            let mut st = self.st.lock();
            if let Some(c) = self.begun(&st)? {
                // Another thread was first.
                drop(st);
                return self.finish_connect(c, nonblock, EALREADY);
            }
            let remote = dest_ep(st.mapped, ip, port);
            self.lo.take(&self.ns, remote.addr)?;
            let picked = st.port == 0 || st.stale;
            self.take_port(&mut st, Some(remote))?;
            let (mut tune, local) = (
                Tune::of(&self.ns, &st, matches!(remote.addr, IpAddress::Ipv6(_)))
                    .with(&self.timeouts.opts)
                    .stamped(&self.ns)
                    .scaled(&self.ns, &st, &self.timeouts.opts),
                IpListenEndpoint {
                    // A group isn't a source.
                    addr: st.saddr,
                    port: st.port,
                },
            );
            let flow = self.flow(&st, remote, self.dev());
            if !matches!(remote.addr, IpAddress::Ipv6(_)) {
                self.reachable(remote.addr, &flow)?;
            }
            if self.is_group(remote.addr) {
                return Err(ENETUNREACH);
            }
            if self.martian(st.bound, remote.addr, &flow) {
                return Err(EINVAL);
            }
            if let Some(e) = family_mismatch(self.only(&st), remote.addr) {
                return Err(e);
            }
            let mut local = local;
            // The route's source, also if the stack has no way there now.
            if let (IpAddress::Ipv4(_), None) = (remote.addr, local.addr) {
                let any = Flow { oif: 0, ..flow };
                let r = (self.ns.route_of(&flow)).or_else(|_| self.ns.route_of(&any));
                local.addr = r.ok().and_then(|r| r.src).map(IpAddress::Ipv4);
            }
            if let IpAddress::Ipv6(_) = remote.addr {
                match st.bound {
                    None => {
                        local.addr = Some(self.ns.source6(&flow)?);
                        tune.flow.no_source = true;
                    }
                    Some(_) => _ = self.ns.way6(&flow)?,
                }
            }
            let port = st.port;
            let made = self.ns.with(|s| -> KResult<_> {
                s.forget_end(remote, port);
                self.errors.take(); // tcp_connect_init
                let mut t = Self::new_tcp(tune);
                t.set_filter(self.filter.for_tcp());
                t.set_device(self.member.device.clone());
                t.connect(s.iface.context(), remote, local)
                    .map_err(|e| match e {
                        tcp::ConnectError::Unaddressable => ENETUNREACH,
                        _ => EINVAL,
                    })?;
                let from = t.local_endpoint();
                let after = from.map(|l| s.take_over(l, remote));
                if let Some(isn) = after.transpose().map_err(|_| EADDRNOTAVAIL)?.flatten() {
                    t.set_isn(isn);
                }
                let h = s.sockets.add(t);
                tune.note_user_timeout(&mut s.user_to, h);
                s.tcp_errors.insert(h, Arc::downgrade(&self.errors));
                Ok((h, from))
            });
            if made.is_err() && picked {
                // Another is picked next time.
                release(&self.ns, self.ino);
                st.port = 0;
            }
            let (h, from) = made?;
            st.handle = Some(h);
            st.remote = Some(remote);
            st.local = from.map(|e| e.addr);
            st.picked = tune.flow.no_source;
            (st.err, st.over, st.connecting) = (0, false, true);
            st.phase = Phase::Connecting;
            super::bump(&self.ns.stats.tcp_active);
            self.conn(&st).ok_or(EINVAL)?
        };
        if nonblock {
            return Err(EINPROGRESS);
        }
        self.finish_connect(c, false, EINPROGRESS)
    }

    fn listen(&self, backlog: usize) -> KResult<()> {
        if !self.stream {
            return Err(EOPNOTSUPP);
        }
        let mut st = self.st.lock();
        if st.handle.is_some() {
            return Err(EINVAL);
        }
        self.take_port(&mut st, None)?;
        if !st.listening {
            claim_listen(&self.ns, self.ino)?;
        }
        // Linux clamps the backlog to net.core.somaxconn.
        let max = backlog.min(self.ns.somaxconn());
        let ep = IpListenEndpoint {
            addr: st.bound,
            port: st.port,
        };
        let only = self.only(&st);
        let tune = Tune::for_tcp(&self.ns, &st, self.v6, &self.timeouts.opts);
        let ino = self.ino;
        let cur = self.snap_of(&st);
        let snap = st
            .snap
            .get_or_insert_with(|| Arc::new(SpinLock::new(cur.clone())))
            .clone();
        *snap.lock() = cur;
        self.ns.with(|s| -> KResult<()> {
            if let Some(q) = s.listen_q.get_mut(&ino) {
                q.max = max; // listen() again just changes the backlog
            } else {
                let mut t = Self::new_tcp(tune);
                t.set_filter(self.filter.for_tcp());
                t.listen(ep).map_err(|_| EADDRINUSE)?;
                t.set_only(only);
                t.set_listener(ino);
                t.set_device(self.member.device.clone());
                let h = s.sockets.add(t);
                tune.note_user_timeout(&mut s.user_to, h);
                s.listen_q.insert(
                    ino,
                    super::ListenQ {
                        ep,
                        only,
                        tune,
                        member: self.member.clone(),
                        errors: Arc::downgrade(&self.errors),
                        place: self.member.place(),
                        max,
                        handles: alloc::vec![h],
                        snap: snap.clone(),
                        snaps: Default::default(),
                    },
                );
            }
            s.refill();
            Ok(())
        })?;
        st.listening = true;
        Ok(())
    }

    fn accept(&self, nonblock: bool) -> KResult<(Arc<dyn Node>, SockAddr)> {
        if !self.st.lock().listening {
            return Err(EINVAL);
        }
        let ino = self.ino;
        let h = wait(self.timeouts.recv.deadline(), || {
            let mut stopped = false;
            let found = self.ns.with(|s| {
                let q = s.listen_q.get_mut(&ino);
                stopped = q.is_none(); // disconnected meanwhile
                let q = q?;
                let i = q
                    .handles
                    .iter()
                    .position(|&h| super::ListenQ::ready(&s.sockets, h))?;
                let h = q.handles.remove(i);
                let snap = q.snaps.remove(&h);
                s.refill();
                Some((h, snap))
            });
            match found {
                Some(h) => Some(Ok(h)),
                None if stopped => Some(Err(EINVAL)),
                None if nonblock => Some(Err(EAGAIN)),
                None => None,
            }
        })?;
        let (h, snap) = h;
        let (local, remote) = self.ns.with(|s| {
            let t = s.sockets.get::<tcp::Socket>(h);
            // Even if it was reset meanwhile.
            t.last_endpoints().unzip()
        });
        // The listener's options as the connection was established (now,
        // if it wasn't copied then); TCP_DEFER_ACCEPT and TCP_FASTOPEN
        // belong to its accept queue and aren't inherited.
        let port = local.map_or(0, |e| e.port);
        let snap = snap.unwrap_or_else(|| self.snap_of(&self.st.lock()).own());
        let Snap {
            nodelay,
            mut opts,
            linger,
            timeouts,
            filter,
        } = snap;
        opts.remove(&(IPPROTO_TCP, TCP_DEFER_ACCEPT));
        opts.remove(&(IPPROTO_TCP, 23));
        super::bump(&self.ns.stats.tcp_passive);
        let c = InetSocket::new_in(self.ns.clone(), true, self.v6, filter);
        c.timeouts.inherit(timeouts);
        // Its own hold on a 127/8 address it was reached at.
        if let Some(l) = local {
            let _ = c.lo.take(&self.ns, l.addr);
        }
        let addr = remote.map(|e| self.ep_addr(e)).unwrap_or(SockAddr::Unspec);
        let addr = self.ns.sender(addr);
        // Bound to the interface of a peer of link scope (ir_iif).
        match super::scope::scope_of(&addr) {
            0 => {}
            dev => c.timeouts.opts.set_dev(dev),
        }
        {
            let mut st = c.st.lock();
            // The port is its too (__inet_inherit_port).
            let (reuse, addr_lock) = {
                let l = self.st.lock();
                (l.reuse, l.bound.is_some())
            };
            let mut ports = self.ns.ports.lock();
            let of = ports.iter().find(|e| e.who.ino == self.ino).cloned();
            if let Some(mut e) = of {
                (e.addr, e.listening) = (local.map(|l| l.addr), false);
                (e.reuse, e.who) = (reuse, c.member.clone());
                ports.push(e);
            }
            drop(ports);
            st.reuse = reuse;
            st.addr_lock = addr_lock;
            st.handle = Some(h);
            st.port = port;
            st.remote = remote;
            st.local = local.map(|e| e.addr);
            st.phase = Phase::Connected;
            st.nodelay = nodelay;
            // Options carry over from the listener, as Linux's clone.
            st.opts = opts;
            st.linger = linger;
            // Its connection was tuned as a spare: match it to these.
            let mut tune = Tune::for_tcp(&self.ns, &st, self.v6, &c.timeouts.opts);
            tune.flow.uid = Some(self.timeouts.opts.owner().0);
            // IP_RECVERR and IPV6_RECVERR
            for (l, n) in [(0, 11), (41, 25)] {
                if let Some(&v) = st.opts.get(&(l, n)) {
                    c.errors.option(l, n, v);
                }
            }
            self.ns.with(|s| {
                s.tcp_errors.insert(h, Arc::downgrade(&c.errors));
                let t = s.sockets.get_mut::<tcp::Socket>(h);
                tune.tcp(t);
                t.set_filter(c.filter.for_tcp());
                t.set_device(c.member.device.clone());
                tune.note_user_timeout(&mut s.user_to, h);
            });
        }
        Ok((c, addr))
    }

    fn sendto(
        &self,
        buf: &[u8],
        flags: u32,
        to: Option<SockAddr>,
        nonblock: bool,
    ) -> KResult<usize> {
        self.send_with(buf, flags, to, nonblock, &[])
    }

    fn sendmsg(
        &self,
        buf: &[u8],
        flags: u32,
        to: Option<SockAddr>,
        nonblock: bool,
        anc: Ancillary,
    ) -> KResult<usize> {
        if !anc.fds.is_empty() {
            return Err(EINVAL);
        }
        if self.stream {
            // tcp_sendmsg's sock_cmsg_send: SOL_SOCKET only, any error
            // EINVAL; the other levels are ignored.
            for (level, ty, d) in &anc.extra {
                if *level == SOL_SOCKET
                    && super::cmsg::sock_cmsg(&self.ns, *ty, d, &mut Default::default()).is_err()
                {
                    return Err(EINVAL);
                }
            }
            return self.send_with(buf, flags, to, nonblock, &[]);
        }
        self.send_with(buf, flags, to, nonblock, &anc.extra)
    }

    fn recvfrom(
        &self,
        buf: &mut [u8],
        flags: u32,
        nonblock: bool,
    ) -> KResult<(usize, SockAddr, u32)> {
        let nonblock = nonblock || flags & MSG_DONTWAIT != 0;
        if self.stream {
            let (n, told) = match flags & MSG_OOB {
                0 => (self.tcp_recv(buf, flags, nonblock)?, 0),
                _ => self.recv_urgent(buf, flags)?,
            };
            let peer = self
                .st
                .lock()
                .remote
                .map(|e| self.timeouts.opts.scoped(self.ep_addr(e)))
                .unwrap_or(SockAddr::Unspec);
            return Ok((n, peer, told));
        }
        if flags & super::icmperr::MSG_ERRQUEUE != 0 {
            return self.recv_error(buf).map(|(n, a, f, _)| (n, a, f));
        }
        self.udp_recv(buf, flags, nonblock, true)
            .map(|(n, a, f, _)| (n, a, f))
    }

    fn shutdown(&self, how: u32) -> KResult<()> {
        let mut st = self.st.lock();
        if !self.stream {
            if how != 0 {
                self.shut_wr
                    .store(true, core::sync::atomic::Ordering::Relaxed);
            }
            if how != 1 {
                st.shut_rd = true;
                self.shut_rd
                    .store(true, core::sync::atomic::Ordering::Relaxed);
            }
            self.errors.head.tell(0);
            super::wake(); // a blocked reader
            // Shut down even so (inet_shutdown).
            return st.remote.map(|_| ()).ok_or(ENOTCONN);
        }
        self.settle(&mut st);
        if st.connecting || st.listening && how != 1 {
            self.disconnect(&mut st);
            return Ok(());
        }
        if st.listening {
            return Ok(());
        }
        let h = st.handle.filter(|_| !st.over);
        if st.phase == Phase::Connecting {
            st.phase = match h {
                Some(_) => Phase::Connected,
                None => Phase::Stuck,
            };
        }
        // Even if there is no connection.
        if how != 1 {
            st.shut_rd = true;
            self.shut_rd
                .store(true, core::sync::atomic::Ordering::Relaxed);
        }
        st.shut_wr |= how != 0;
        let h = h.ok_or(ENOTCONN);
        if let Ok(h) = h {
            self.ns.with(|s| {
                let t = s.sockets.get_mut::<tcp::Socket>(h);
                t.rx_shut |= how != 1;
                if how != 0 {
                    t.close();
                }
            });
        }
        self.errors.head.tell(0);
        super::wake(); // blocked readers and pollers
        h.map(|_| ())
    }

    fn sockname(&self) -> KResult<SockAddr> {
        let st = self.st.lock();
        let unspec = st.bound.unwrap_or_else(|| self.any_of(&st));
        let ip = match (st.handle, st.remote) {
            (Some(_), _) if self.stream => st.local.unwrap_or(unspec),
            (_, Some(_)) if !self.stream && st.bound.is_none() => st.local.unwrap_or(unspec),
            _ => unspec,
        };
        Ok(self.timeouts.opts.scoped(self.sa(ip, st.port)))
    }

    fn peername(&self) -> KResult<SockAddr> {
        let st = self.st.lock();
        if self.stream {
            let open = |h| {
                use tcp::State::*;
                let state = |s: &mut Stack| s.sockets.get::<tcp::Socket>(h).state();
                !matches!(self.ns.with(state), SynSent | Closed | TimeWait)
            };
            if !st.handle.is_some_and(open) {
                return Err(ENOTCONN);
            }
        }
        let peer = st
            .remote
            .map(|e| self.timeouts.opts.scoped(self.ep_addr(e)));
        peer.ok_or(ENOTCONN)
    }

    fn filter(&self) -> Option<&super::filter::SockFilter> {
        Some(&self.filter)
    }

    fn bad_buffer(&self) {
        self.cork.lock().pending = None;
    }

    fn setsockopt(&self, level: i32, name: i32, val: &[u8]) -> KResult<()> {
        let iv = val
            .get(..4)
            .map(|b| i32::from_le_bytes(b.try_into().unwrap()))
            .unwrap_or(0);
        let mut st = self.st.lock();
        if level == IPPROTO_TCP && self.stream {
            let over = |h| {
                self.ns.with(|s| {
                    let t = s.sockets.get::<tcp::Socket>(h).state();
                    matches!(t, tcp::State::Closed | tcp::State::TimeWait)
                })
            };
            let over = st.remote.is_some() && st.handle.is_none_or(over);
            check_tcp(&st, over, name, iv, val.len())?;
        }
        match (level, name) {
            (IPPROTO_TCP, _) if !self.stream => return Err(EOPNOTSUPP),
            // For the next connection only.
            (IPPROTO_TCP, TCP_MAXSEG) if st.remote.is_some() && !st.listening => {
                set_stored(&mut St::default(), true, level, name, val)?;
            }
            // Taken, but always 0.
            (IPPROTO_TCP, TCP_THIN_DUPACK) => {}
            (IPPROTO_TCP, TCP_FASTOPEN_KEY) => st.fastopen_key = val.to_vec(),
            (IPPROTO_TCP, TCP_FASTOPEN) => {
                let most = self.ns.sysctl_ints("core/somaxconn", [4096])[0];
                st.opts.insert((level, name), (iv as i64).min(most) as i32);
            }
            // ip_setsockopt: not its level.
            (IPPROTO_IPV6, _) if !self.v6 => return Err(ENOPROTOOPT),
            (17, 1) if !self.stream => {
                let mut c = self.cork.lock();
                c.on = iv != 0;
                drop((c, st));
                if iv == 0 {
                    // An error isn't told.
                    let _ = self.uncork(false);
                }
            }
            // UDP_GRO
            (17, 104) if !self.stream => {
                self.mc.st.lock().gro = iv != 0;
                if let Some(h) = st.handle {
                    self.ns
                        .with(|s| s.sockets.get_mut::<udp::Socket>(h).set_gro(iv != 0));
                }
            }
            // UDP_ENCAP: none, UDP_ENCAP_ESPINUDP or _L2TPINUDP (ignored).
            (17, 100) if !matches!(iv, 0 | 2 | 3) => return Err(ENOPROTOOPT),
            (IPPROTO_TCP, TCP_NODELAY) => {
                st.nodelay = iv != 0;
                self.retune(&st);
                if st.nodelay {
                    self.let_go(&st);
                }
            }
            (IPPROTO_TCP, TCP_QUICKACK) => {
                set_stored(&mut st, self.stream, level, name, val)?;
                if let Some(h) = st.handle.filter(|_| !st.listening) {
                    let set = |s: &mut Stack| {
                        s.sockets.get_mut::<tcp::Socket>(h).set_quick_acks(iv);
                    };
                    self.ns.with(set);
                    drop(st);
                }
            }
            (SOL_SOCKET, 2 | 15) => {
                // SO_REUSEADDR / SO_REUSEPORT
                let bit = if name == 2 { REUSEADDR } else { REUSEPORT };
                if iv != 0 {
                    st.reuse |= bit;
                } else {
                    st.reuse &= !bit;
                }
                let mut ports = self.ns.ports.lock();
                for e in ports.iter_mut().filter(|e| e.who.ino == self.ino) {
                    e.reuse = st.reuse;
                }
            }
            (IPPROTO_IPV6, IPV6_V6ONLY) if self.v6 => {
                if st.port != 0 && !st.stale {
                    return Err(EINVAL);
                }
                st.v6only = iv != 0;
                self.errors.option(level, name, iv);
            }
            (0, _) if super::mcast::is_opt4(name) => {
                drop(st);
                return self.mc.set4(&self.ns, self.stream, name, val);
            }
            (IPPROTO_IPV6, _) if self.v6 && super::mcast::is_opt6(name) => {
                drop(st);
                return self.mc.set6(&self.ns, self.stream, name, val);
            }
            _ if stored_opt(self.stream, level, name) => {
                let was = st.opts.get(&(level, name)).copied().unwrap_or(0);
                set_stored(&mut st, self.stream, level, name, val)?;
                if matches!(
                    (level, name),
                    (0, IP_TTL | IP_TOS)
                        | (IPPROTO_IPV6, IPV6_UNICAST_HOPS | IPV6_TCLASS)
                        | (SOL_SOCKET, SO_KEEPALIVE)
                        | (
                            IPPROTO_TCP,
                            TCP_CORK
                                | TCP_KEEPIDLE
                                | TCP_KEEPINTVL
                                | TCP_KEEPCNT
                                | TCP_USER_TIMEOUT
                                | TCP_RTO_MAX_MS
                                | TCP_RTO_MIN_US
                                | TCP_DELACK_MAX_US
                        )
                ) {
                    self.retune(&st);
                }
                let v = st.opts.get(&(level, name)).copied().unwrap_or(0);
                if (level, name, v) == (IPPROTO_TCP, TCP_CORK, 0) {
                    self.let_go(&st);
                }
                self.errors.option(level, name, v);
                if (level, name) == (0, IP_TOS) && v != was {
                    self.timeouts.opts.tos_priority(v as u8);
                }
                return Ok(());
            }
            // Levels neither the socket, IP nor the transport handle.
            (l, _) if !matches!(l, 0 | 1 | 6 | 17 | 41) => return Err(ENOPROTOOPT),
            _ => {} // accepted and ignored (SO_KEEPALIVE, buffer sizes, ...)
        }
        Ok(())
    }

    fn getsockopt(&self, level: i32, name: i32) -> KResult<Vec<u8>> {
        let mut st = self.st.lock();
        Ok(match (level, name) {
            (IPPROTO_TCP, _) if !self.stream => return Err(EOPNOTSUPP),
            // ip_getsockopt: not its level.
            (IPPROTO_IPV6, _) if !self.v6 => return Err(EOPNOTSUPP),
            (0, 32..=36 | MCAST_JOIN_GROUP | MCAST_LEAVE_GROUP | IP_MULTICAST_ALL) => {
                drop(st);
                return self.mc.get4(name);
            }
            (IPPROTO_IPV6, _) if self.v6 && super::mcast::is_opt6(name) => {
                drop(st);
                return self.mc.get6(name);
            }
            (SOL_SOCKET, SO_TYPE) => int_opt(if self.stream { 1 } else { 2 }),
            (SOL_SOCKET, SO_DOMAIN) => int_opt(if self.v6 { AF_INET6 } else { AF_INET } as i32),
            (IPPROTO_IPV6, IPV6_V6ONLY) => int_opt(st.v6only as i32),
            (SOL_SOCKET, SO_ACCEPTCONN) => int_opt(st.listening as i32),
            (SOL_SOCKET, SO_ERROR) => {
                let mut e = self.take_err(&mut st).or_else(|| self.errors.take());
                if let (None, true, Some(h)) = (e, self.stream, st.handle) {
                    let soft = |s: &mut Stack| {
                        let t = s.sockets.get_mut::<tcp::Socket>(h);
                        t.set_soft_error(0)
                    };
                    e = Some(Errno(self.ns.with(soft)));
                }
                int_opt(e.map_or(0, |e| e.0))
            }
            (SOL_SOCKET, SO_SNDBUF) => int_opt(TCP_TX as i32),
            (SOL_SOCKET, SO_RCVBUF) => int_opt(TCP_RX as i32),
            (IPPROTO_TCP, TCP_NODELAY) => int_opt(st.nodelay as i32),
            // IP_OPTIONS: none (sshd refuses connections carrying any).
            (0, 4) => Vec::new(),
            (SOL_SOCKET, SO_PROTOCOL) => int_opt(if self.stream { 6 } else { 17 }),
            (SOL_SOCKET, SO_PASSCRED) => return Err(EOPNOTSUPP),
            (SOL_SOCKET, SO_INCOMING_CPU) => int_opt(if st.remote.is_some() { 0 } else { -1 }),
            (SOL_SOCKET, SO_LINGER) => {
                let mut v = int_opt(st.linger.0);
                v.extend_from_slice(&st.linger.1.to_le_bytes());
                v
            }
            (IPPROTO_TCP, TCP_INFO) => {
                let ino = self.ino;
                if st.listening {
                    return Ok(self.ns.with(|s| {
                        s.listen_q
                            .get(&ino)
                            .map_or_else(super::tcpinfo::unused, |q| {
                                let ready = q
                                    .handles
                                    .iter()
                                    .filter(|&&h| super::ListenQ::ready(&s.sockets, h));
                                super::tcpinfo::listener(ready.count(), q.max)
                            })
                    }));
                }
                let Some(h) = st.handle else {
                    return Ok(super::tcpinfo::unused());
                };
                let (pmtu, hdr) = match st.remote {
                    Some(r) if r.addr.version() == smoltcp::wire::IpVersion::Ipv6 => {
                        (self.tcp_mtu(r.addr), 60)
                    }
                    Some(r) => (self.tcp_mtu(r.addr), 40),
                    None => (1500, 40),
                };
                self.ns.with(|s| {
                    let t = s.sockets.get::<tcp::Socket>(h);
                    super::tcpinfo::connection(t.state(), &t.info(), pmtu, hdr, super::now())
                })
            }
            (IPPROTO_TCP, TCP_AO_GET_KEYS) => return Err(ENOENT),
            (
                IPPROTO_TCP,
                TCP_REPAIR_QUEUE | TCP_QUEUE_SEQ | TCP_REPAIR_WINDOW | TCP_ZEROCOPY_RECEIVE,
            ) => return Err(EINVAL),
            (IPPROTO_TCP, TCP_TIMESTAMP) => {
                int_opt((crate::arch::time::monotonic_ns() / 1_000_000) as i32)
            }
            // No SYN is kept, cubic has nothing to say.
            (IPPROTO_TCP, TCP_CC_INFO | TCP_SAVED_SYN | TCP_ULP) => Vec::new(),
            (IPPROTO_TCP, TCP_FASTOPEN_KEY) => st.fastopen_key.clone(),
            (IPPROTO_TCP, TCP_CONGESTION) => {
                // TCP_CA_NAME_MAX bytes, NUL-padded.
                let c = if st.cong.is_empty() { "cubic" } else { st.cong };
                let mut v = c.as_bytes().to_vec();
                v.resize(16, 0);
                v
            }
            (17, 1) if !self.stream => int_opt(self.cork.lock().on as i32),
            (IPPROTO_TCP, TCP_QUICKACK) if st.handle.is_some() && !st.listening => {
                let h = st.handle.ok_or(EINVAL)?;
                let quick = |s: &mut Stack| s.sockets.get::<tcp::Socket>(h).quick_acks();
                int_opt(self.ns.with(quick) as i32)
            }
            (IPPROTO_TCP, TCP_MAXSEG) => {
                let user = st.opts.get(&(IPPROTO_TCP, TCP_MAXSEG)).copied();
                let conn = st.remote.filter(|_| !st.listening);
                int_opt(match (conn, user) {
                    // The connection's segment size: the path MTU's, as
                    // the peer's MSS allows.
                    (Some(r), u) => {
                        let hdr = if r.addr.version() == smoltcp::wire::IpVersion::Ipv6 {
                            60
                        } else {
                            40
                        };
                        let mtu = self.tcp_mtu(r.addr) as i32 - hdr - 12;
                        u.filter(|&u| u > 0).map_or(mtu, |u| u.min(mtu))
                    }
                    (None, Some(u)) if u > 0 => u,
                    // TCP_MSS_DEFAULT.
                    _ => 536,
                })
            }
            (IPPROTO_TCP, TCP_WINDOW_CLAMP) if st.remote.is_some() && !st.listening => int_opt(
                st.opts
                    .get(&(IPPROTO_TCP, TCP_WINDOW_CLAMP))
                    .copied()
                    .unwrap_or(65536),
            ),
            (0, IP_MTU) | (IPPROTO_IPV6, IPV6_MTU) => match st.remote {
                Some(r) if !st.listening => {
                    let flow = self.flow(&st, r, self.dev());
                    int_opt(self.ns.path_mtu(r.addr, &flow) as i32)
                }
                _ => return Err(ENOTCONN),
            },
            _ if stored_opt(self.stream, level, name) => int_opt(
                st.opts
                    .get(&(level, name))
                    .copied()
                    .unwrap_or_else(|| opt_default(&self.ns, level, name)),
            ),
            _ => int_opt(0),
        })
    }
}

impl Node for InetSocket {
    fn fasync_keys(&self) -> Vec<usize> {
        alloc::vec![self as *const _ as usize]
    }
    /// The last close of a TCP socket with SO_LINGER on and a timeout:
    /// send the FIN after the queued data and wait, up to the timeout or a
    /// signal, until it is acknowledged (inet_release, tcp_close,
    /// sk_stream_wait_close). An exiting task doesn't wait; nor does a
    /// close with unread data or a zero timeout, which resets instead (see
    /// drop). Not under a spinlock (interrupts off): Linux defers the last
    /// fput to a point where the task may sleep.
    fn release(&self) {
        let (h, secs) = {
            let st = self.st.lock();
            match st.handle {
                Some(h) if self.stream && st.linger.0 == 1 && st.linger.1 > 0 => (h, st.linger.1),
                _ => return,
            }
        };
        let irq_on = {
            let flags: u64;
            // SAFETY: reads RFLAGS only.
            unsafe { core::arch::asm!("pushfq; pop {}", out(reg) flags) };
            flags & (1 << 9) != 0
        };
        if !irq_on
            || !crate::task::has_current()
            || crate::task::current()
                .exiting
                .load(core::sync::atomic::Ordering::Relaxed)
        {
            return;
        }
        let closing = |t: &tcp::Socket| {
            matches!(
                t.state(),
                tcp::State::FinWait1 | tcp::State::Closing | tcp::State::LastAck
            )
        };
        let waits = self.ns.with(|s| {
            let t = s.sockets.get_mut::<tcp::Socket>(h);
            if t.recv_queue() > 0 || !t.is_open() {
                return false;
            }
            t.close();
            closing(t)
        });
        if !waits {
            return;
        }
        let deadline =
            crate::arch::time::monotonic_ns().saturating_add(secs as u64 * 1_000_000_000);
        // Its result is close's no more than Linux's: close returns 0.
        let _ = wait(Some(deadline), || {
            self.ns
                .with(|s| !closing(s.sockets.get::<tcp::Socket>(h)))
                .then_some(Ok(()))
        });
    }
    /// Bytes to read (and EOF), or connections to accept. None while the
    /// socket or stack is busy (the caller may hold either).
    fn async_level(&self) -> crate::fasync::Level {
        use crate::fasync::Level;
        let Some(st) = self.st.try_lock() else {
            return Level::Busy;
        };
        let listening = st.listening;
        let h = st.handle;
        let ino = self.ino;
        let Some(mut s) = self.ns.stack.try_lock() else {
            return Level::Busy;
        };
        let s = &mut *s;
        Level::At((|| {
            if listening {
                return s.listen_q.get(&ino).map_or(0, |q| {
                    q.handles
                        .iter()
                        .filter(|&&h| super::ListenQ::ready(&s.sockets, h))
                        .count()
                });
            }
            let Some(h) = h else { return 0 };
            if self.stream {
                // FIN received (may_recv stays true while data is queued).
                let t = s.sockets.get::<tcp::Socket>(h);
                let fin = matches!(
                    t.state(),
                    tcp::State::CloseWait
                        | tcp::State::LastAck
                        | tcp::State::Closing
                        | tcp::State::TimeWait
                        | tcp::State::Closed
                );
                t.recv_queue() + if fin { crate::fasync::EOF_MARK } else { 0 }
            } else {
                s.sockets.get::<udp::Socket>(h).recv_queue() + self.mc.st.lock().queued()
            }
        })())
    }
    fn wchan(&self, w: crate::fs::Wait) -> Option<&'static str> {
        match w {
            crate::fs::Wait::Accept => Some("inet_csk_accept"),
            crate::fs::Wait::Read if self.stream => Some("wait_woken"),
            crate::fs::Wait::Read => Some("__skb_wait_for_more_packets"),
            crate::fs::Wait::Write => None,
        }
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> KResult<()> {
        self.timeouts.opts.set_owner(uid, gid);
        self.retune(&self.st.lock());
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
        self.sendto(buf, MSG_NOSIGNAL, None, nb)
    }
    fn poll_heads(&self, f: &mut dyn FnMut(&crate::epoll::PollHead)) {
        f(&self.errors.head);
    }
    fn poll(&self) -> u16 {
        let mut st = self.st.lock();
        if st.listening {
            let ino = self.ino;
            let ready = self.ns.with(|s| {
                s.listen_q.get(&ino).is_some_and(|q| {
                    q.handles
                        .iter()
                        .any(|&h| super::ListenQ::ready(&s.sockets, h))
                })
            });
            return if ready { POLL_READ } else { 0 };
        }
        let mut err = if self.errors.any() { POLLERR } else { 0 };
        if !self.stream && st.shut_rd {
            err |= POLL_READ | POLLRDHUP;
            if self.shut_wr.load(core::sync::atomic::Ordering::Relaxed) {
                err |= POLLHUP;
            }
        }
        self.settle(&mut st);
        if self.stream {
            if st.err != 0 {
                err |= POLLERR;
            }
            if st.shut_rd {
                err |= POLL_READ | POLLRDHUP;
            }
        }
        let Some(h) = st.handle else {
            return match self.stream {
                true => POLL_WRITE | POLLHUP | err,
                false => POLL_SEND | err,
            };
        };
        if !self.stream {
            return self.ns.with(|s| {
                let u = s.sockets.get::<udp::Socket>(h);
                let mc = self.mc.st.lock().queued() > 0;
                (if u.can_recv() || mc { POLL_READ } else { 0 })
                    | if u.can_send() { POLL_SEND } else { 0 }
                    | err
            });
        }
        let shut_rd = st.shut_rd;
        let fin = |s| shut_rd || fin_seen(s);
        let (state, can_recv, may_recv, can_send) = self.ns.with(|s| {
            let t = s.sockets.get_mut::<tcp::Socket>(h);
            if t.urgent_byte().is_some() {
                err |= POLLPRI;
            }
            // It tells once there is.
            t.full |= !t.has_room();
            let room = t.can_send() && t.has_room();
            (t.state(), t.is_readable(), t.may_recv(), room)
        });
        // It may have ended since: a hangup comes with its error.
        if state == tcp::State::Closed && !st.over {
            self.settle(&mut st);
            if st.err != 0 {
                err |= POLLERR;
            }
        }
        if st.connecting {
            return err;
        }
        let mut m = err;
        // Its end can be read, also past an urgent byte that is left.
        if can_recv || !may_recv || fin(state) {
            m |= POLL_READ;
        }
        if !may_recv || fin(state) {
            m |= POLLRDHUP;
        }
        if can_send || st.shut_wr {
            m |= POLL_WRITE;
        }
        if state == tcp::State::Closed || st.shut_wr && fin(state) {
            m |= POLLHUP | POLL_WRITE;
        }
        m
    }
    fn as_socket(&self) -> Option<&dyn SocketOps> {
        Some(self)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// The most one datagram to `to` holds.
fn longest(to: IpEndpoint) -> usize {
    match to.addr {
        IpAddress::Ipv4(_) => 65535 - 28,
        IpAddress::Ipv6(_) => 65535 - 8,
    }
}

impl Drop for InetSocket {
    fn drop(&mut self) {
        let mut held = self.lo.drain();
        let heard = self.heard();
        // What its destroy notice says (SKNLGRP_INET*_DESTROY), and what
        // its connections not yet accepted say.
        let (note, of, unspec, kept, last) = {
            let st = self.st.lock();
            let local = st
                .local
                .map_or(self.bound_end(&st), |a| IpEndpoint::new(a, st.port));
            let remote = st.remote.unwrap_or(self.unspec());
            let of = self.listener_note(&st, heard);
            let kept = st.bound.is_some() || st.addr_lock;
            let last = (st.last.clone()).filter(|_| st.remote.is_none() && st.handle.is_none());
            (
                self.gone_note(&st, local, remote, heard),
                of,
                self.unspec(),
                kept,
                last,
            )
        };
        // As tcp_disconnect leaves it: the source only if bound to it, and
        // no peer port.
        let cut = |n: &super::sockdiag::GoneNote| super::sockdiag::GoneNote {
            local: IpEndpoint::new(if kept { n.local.addr } else { unspec.addr }, n.local.port),
            remote: IpEndpoint::new(n.remote.addr, 0),
            ..n.clone()
        };
        let st = self.st.get_mut();
        let listening = st.listening;
        // SO_LINGER on with a zero timeout: reset, not FIN (tcp_close).
        let reset = st.linger == (1, 0);
        let h = st.handle.take();
        let stream = self.stream;
        if h.is_none() && !listening {
            release(&self.ns, self.ino);
            let m = note.heard.then(|| match last {
                // tcp_abort: freed as the connection was.
                Some(l) if l.aborted => {
                    let n = super::sockdiag::GoneNote {
                        local: l.local,
                        remote: l.remote,
                        ..note.clone()
                    };
                    n.message(7, 0, l.unacked, Some(l.info))
                }
                // Disconnected before.
                Some(l) => {
                    let n = super::sockdiag::GoneNote {
                        local: l.local,
                        remote: l.remote,
                        ..note.clone()
                    };
                    cut(&n).message(
                        7,
                        0,
                        l.unacked + l.window + 2,
                        Some(super::tcpinfo::disconnected(l.info)),
                    )
                }
                None if stream => note.message(7, 0, 0, None),
                None => note.message(7, 0, u32::MAX, None),
            });
            self.ns.with(|s| {
                s.gone.extend(m);
                held.into_iter().for_each(|a| s.release_lo(a))
            });
            return;
        }
        let ino = self.ino;
        let who = (self.timeouts.opts.owner().0, self.v6);
        let linger2 = (st.opts.get(&(IPPROTO_TCP, TCP_LINGER2)).copied())
            .unwrap_or_else(|| opt_default(&self.ns, IPPROTO_TCP, TCP_LINGER2));
        // Negative: no wait at all. Not the setting's, though.
        let own = st.opts.contains_key(&(IPPROTO_TCP, TCP_LINGER2));
        let fin_wait = (linger2 >= 0 || !own)
            .then(|| smoltcp::time::Duration::from_secs(linger2.max(0) as u64));
        let [orphan_waits] = self.ns.sysctl_ints("ipv4/tcp_orphan_retries", [0]);
        let orphan_waits = orphan_waits.clamp(0, 255) as u8;
        // 0: 8 (tcp_orphan_retries).
        let orphan_retries = if orphan_waits == 0 { 8 } else { orphan_waits };
        let now = super::now();
        let ends = st.local.zip(st.remote);
        let ends = ends.map(|(l, r)| (IpEndpoint::new(l, st.port), r));
        let mut tie = None;
        let udp_remote = st.remote.is_some();
        let udp_bound = st.bound.or(st.local);
        self.ns.with(|s| {
            s.drop_listener(ino, &of);
            if listening {
                if of.heard {
                    s.gone.push(of.message(7, 0, 0, None));
                }
            }
            if let Some(h) = h {
                if stream {
                    s.tcp_errors.remove(&h);
                    let t = s.sockets.get_mut::<tcp::Socket>(h);
                    let (rq, wq) = (t.recv_queue() as u32, t.send_queue() as u32);
                    let info = || {
                        let i = t.info();
                        super::tcpinfo::connection(tcp::State::Closed, &i, note.pmtu, note.hdr, now)
                    };
                    use tcp::State::*;
                    // rcv_nxt counts the peer's FIN.
                    let fin = matches!(t.state(), CloseWait | Closing | LastAck | TimeWait);
                    if t.state() == Closed {
                        if note.heard {
                            let m = note.message(7, rq, wq, Some(info()));
                            s.gone.push(m);
                        }
                        s.sockets.remove(h);
                        // In TIME-WAIT, maybe.
                        tie = ends
                            .and_then(|k| s.iface.time_waits().get(&k))
                            .map(|w| w.tie.clone());
                    } else {
                        // Unread data or a zero linger reset the connection
                        // (tcp_close); else the FIN exchange.
                        let mut later = None;
                        if rq > 0 {
                            // Freed at once, closed with what was unread.
                            let m = note
                                .heard
                                .then(|| note.message(7, rq + fin as u32, wq, Some(info())));
                            t.abort();
                            s.gone.extend(m);
                        } else if reset {
                            // Disconnected first: its sequence moves past
                            // the peer's largest window.
                            let w = t.info().remote_window as u32;
                            let m = note.heard.then(|| {
                                let i = super::tcpinfo::disconnected(info());
                                cut(&note).message(7, 0, wq + w + 2, Some(i))
                            });
                            t.abort();
                            s.gone.extend(m);
                        } else {
                            t.limits.orphan = Some(orphan_retries);
                            t.limits.orphan_waits = orphan_waits;
                            t.close_orphan(now, fin_wait);
                            let n = super::sockdiag::GoneNote { fin, ..note };
                            later = n.heard.then_some(n);
                        }
                        // Its addresses stay until the FIN exchange ends (or
                        // the RST goes out).
                        tie = Some(s.orphan(h, core::mem::take(&mut held), who, later));
                    }
                } else {
                    // Unread datagrams go, and their header notes with them.
                    let u = s.sockets.get_mut::<udp::Socket>(h);
                    let ep = u.endpoint();
                    let local =
                        IpEndpoint::new(ep.addr.or(udp_bound).unwrap_or(unspec.addr), ep.port);
                    let n = super::sockdiag::GoneNote { local, ..note };
                    let state = if udp_remote { 1 } else { 7 };
                    if n.heard {
                        s.gone
                            .push(n.message(state, u.rqueue() as u32, u32::MAX, None));
                    }
                    while u.can_recv() {
                        discard(u);
                    }
                    s.errors.remove(&h);
                    s.sockets.remove(h);
                }
            }
            held.into_iter().for_each(|a| s.release_lo(a));
        });
        match &tie {
            Some(t) => leave(&self.ns, ino, t),
            None => release(&self.ns, ino),
        }
    }
}

/// No more data will come: the peer's FIN was taken, or the connection is
/// over. (`may_recv` waits for what is queued to be read.)
fn fin_seen(s: tcp::State) -> bool {
    use tcp::State::*;
    matches!(s, CloseWait | Closing | LastAck | TimeWait | Closed)
}

/// Drop the next datagram queued on `u`, with its header note.
/// UDP_SEGMENT
const UDP_SEGMENT: i32 = 103;
const UDP_GRO: i32 = 104;
/// UDP_MAX_SEGMENTS
const MAX_SEGMENTS: usize = 128;

/// `buf` in parts of `gso` bytes (0: whole); one if it is empty.
fn parts(buf: &[u8], gso: u16) -> impl ExactSizeIterator<Item = &[u8]> {
    let size = if gso == 0 { usize::MAX } else { gso as usize };
    let n = buf.len().div_ceil(size).max(1);
    (0..n).map(move |i| &buf[i * size.min(buf.len())..buf.len().min((i + 1).saturating_mul(size))])
}

/// Send `buf` in such parts with `send`. Those after the first may be lost.
fn each(buf: &[u8], gso: u16, mut send: impl FnMut(&[u8]) -> KResult<usize>) -> KResult<usize> {
    let mut parts = parts(buf, gso);
    parts.next().map_or(Ok(0), &mut send)?;
    parts.try_for_each(|p| send(p).map(|_| ())).ok();
    Ok(buf.len())
}

fn discard(u: &mut udp::Socket) {
    if let Ok((_, m)) = u.recv() {
        super::rxmeta::take(m.meta.id, false);
    }
}

/// The UDP header (checksum left 0) and IP header Linux's filter would see
/// for a datagram of `len` bytes from `from` to port `port` (at `to`, or
/// the sender's loopback/any address), and the ETH_P_* protocol.
fn udp_headers(
    from: smoltcp::wire::IpEndpoint,
    port: u16,
    to: Option<IpAddress>,
    len: usize,
) -> ([u8; 8], Vec<u8>, u16) {
    use smoltcp::wire::{Ipv4Address, Ipv6Address};
    let mut h = [0u8; 8];
    h[0..2].copy_from_slice(&from.port.to_be_bytes());
    h[2..4].copy_from_slice(&port.to_be_bytes());
    h[4..6].copy_from_slice(&((len + 8) as u16).to_be_bytes());
    let dst = match (from.addr, to) {
        (IpAddress::Ipv4(_), Some(a @ IpAddress::Ipv4(_)))
        | (IpAddress::Ipv6(_), Some(a @ IpAddress::Ipv6(_))) => a,
        (IpAddress::Ipv4(s), _) if !s.is_loopback() => Ipv4Address::UNSPECIFIED.into(),
        (IpAddress::Ipv6(s), _) if !s.is_loopback() => Ipv6Address::UNSPECIFIED.into(),
        (s, _) => s,
    };
    let (ip, proto) = ip_header(from.addr, dst, 17, len + 8);
    (h, ip, proto)
}

/// An IP header for `len` bytes of protocol `proto`, and its ETH_P_*.
pub(super) fn ip_header(src: IpAddress, dst: IpAddress, proto: u8, len: usize) -> (Vec<u8>, u16) {
    let mut ip = Vec::new();
    match (src, dst) {
        (IpAddress::Ipv4(src), IpAddress::Ipv4(dst)) => {
            ip.extend_from_slice(&[0x45, 0]);
            ip.extend_from_slice(&((len + 20) as u16).to_be_bytes());
            ip.extend_from_slice(&[0, 0, 0x40, 0, 64, proto, 0, 0]);
            ip.extend_from_slice(&src.octets());
            ip.extend_from_slice(&dst.octets());
            let sum = super::icmp::checksum(&[&ip]);
            ip[10..12].copy_from_slice(&sum.to_be_bytes());
            (ip, 0x0800)
        }
        (IpAddress::Ipv6(src), IpAddress::Ipv6(dst)) => {
            ip.extend_from_slice(&[0x60, 0, 0, 0]);
            ip.extend_from_slice(&(len as u16).to_be_bytes());
            ip.extend_from_slice(&[proto, 64]);
            ip.extend_from_slice(&src.octets());
            ip.extend_from_slice(&dst.octets());
            (ip, 0x86dd)
        }
        _ => (ip, 0),
    }
}
