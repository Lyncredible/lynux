//! ICMP datagram ("ping") sockets: socket(AF_INET[6], SOCK_DGRAM,
//! IPPROTO_ICMP[V6]), as Linux net/ipv4/ping.c. Only echo requests may be
//! sent; the kernel sets their identifier to the socket's. Only echo replies
//! to that identifier are received, ICMP header included. IP_RECVTTL /
//! IPV6_RECVHOPLIMIT give the hop limit as a control message.
use super::socket::{
    Ancillary, MSG_DONTWAIT, MSG_PEEK, MSG_TRUNC, SockAddr, SocketOps, deadline, int_opt,
    timeval_ns,
};
use super::{NET_WQ, NetNs};
use crate::errno::*;
use crate::fs::*;
use crate::sync::SpinLock;
use crate::task::wait::{WaitError, wait_event};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};
use smoltcp::iface::SocketHandle;
use smoltcp::socket::icmp;
use smoltcp::wire::IpAddress;

const ECHO_REQUEST: u8 = 8;
const ECHO_REPLY: u8 = 0;
const ECHO_REQUEST6: u8 = 128;
const ECHO_REPLY6: u8 = 129;
/// The hop limit reported for received packets (smoltcp does not keep it).
const TTL: i32 = 64;

/// Identifiers in use, with their socket counts: (namespace, IPv6,
/// identifier). Autobind avoids them; an explicit bind may share one, as
/// Linux allows.
static IDENTS: SpinLock<BTreeMap<(u64, bool, u16), u32>> = SpinLock::new(BTreeMap::new());

#[derive(Default)]
struct St {
    handle: Option<SocketHandle>,
    ident: u16,
    bound: Option<IpAddress>,
    remote: Option<IpAddress>,
    recvttl: bool,
    rcvtimeo: u64,
    sndtimeo: u64,
}

pub struct IcmpSocket {
    v6: bool,
    ns: Arc<NetNs>,
    ino: u64,
    st: SpinLock<St>,
    /// Echo replies taken from the stack, not yet read.
    pending: SpinLock<VecDeque<(Vec<u8>, IpAddress)>>,
}

impl IcmpSocket {
    pub fn new(v6: bool) -> Arc<IcmpSocket> {
        Arc::new(IcmpSocket {
            v6,
            ns: super::current(),
            ino: crate::fs::procfs_ino(),
            st: SpinLock::new(St::default()),
            pending: SpinLock::new(VecDeque::new()),
        })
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
        let ident = st.ident;
        let h = self.ns.with(|s| {
            let mut u = icmp::Socket::new(
                icmp::PacketBuffer::new(
                    vec![icmp::PacketMetadata::EMPTY; 32],
                    vec![0u8; 64 * 1024],
                ),
                icmp::PacketBuffer::new(
                    vec![icmp::PacketMetadata::EMPTY; 32],
                    vec![0u8; 64 * 1024],
                ),
            );
            let _ = u.bind(icmp::Endpoint::Ident(ident));
            s.sockets.add(u)
        });
        st.handle = Some(h);
        Ok(h)
    }

    fn reply_type(&self) -> u8 {
        if self.v6 { ECHO_REPLY6 } else { ECHO_REPLY }
    }

    /// Take (or with `peek`, look at) the next echo reply. Anything else the
    /// identifier matched (our own requests, looped back) is dropped.
    fn next(&self, h: SocketHandle, peek: bool) -> Option<(Vec<u8>, IpAddress)> {
        let want = self.reply_type();
        let mut q = self.pending.lock();
        if q.is_empty() {
            self.ns.with(|s| {
                let u = s.sockets.get_mut::<icmp::Socket>(h);
                while let Ok((b, from)) = u.recv() {
                    if b.len() >= 8 && b[0] == want {
                        q.push_back((b.to_vec(), from));
                    }
                }
            });
        }
        if peek {
            q.front().cloned()
        } else {
            q.pop_front()
        }
    }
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
        if let Some(h) = st.handle.take() {
            self.ns.with(|s| {
                s.sockets.remove(h);
            });
        }
    }
}

impl SocketOps for IcmpSocket {
    fn netns(&self) -> Arc<NetNs> {
        self.ns.clone()
    }
    fn bind(&self, addr: SockAddr) -> KResult<()> {
        let (ip, ident) = self.ip_of(addr)?;
        if !ip.is_unspecified() && !self.ns.is_local(ip) {
            return Err(EADDRNOTAVAIL);
        }
        let mut st = self.st.lock();
        if st.handle.is_some() || st.ident != 0 {
            return Err(EINVAL);
        }
        st.ident = ident;
        self.handle(&mut st)?;
        st.bound = (!ip.is_unspecified()).then_some(ip);
        Ok(())
    }
    fn connect(&self, addr: SockAddr, _nb: bool) -> KResult<()> {
        if let SockAddr::Unspec = addr {
            self.st.lock().remote = None;
            return Ok(());
        }
        let (ip, _) = self.ip_of(addr)?;
        if !self.ns.routable(ip) {
            return Err(ENETUNREACH);
        }
        let mut st = self.st.lock();
        self.handle(&mut st)?;
        st.remote = Some(ip);
        Ok(())
    }
    fn listen(&self, _b: usize) -> KResult<()> {
        Err(EOPNOTSUPP)
    }
    fn accept(&self, _nb: bool) -> KResult<(Arc<dyn Node>, SockAddr)> {
        Err(EOPNOTSUPP)
    }
    fn sendto(&self, buf: &[u8], flags: u32, to: Option<SockAddr>, nb: bool) -> KResult<usize> {
        let nb = nb || flags & MSG_DONTWAIT != 0;
        let dest = match to {
            Some(a) => self.ip_of(a)?.0,
            None => self.st.lock().remote.ok_or(EDESTADDRREQ)?,
        };
        let dest = if dest.is_unspecified() {
            match dest {
                IpAddress::Ipv4(_) => IpAddress::Ipv4(Ipv4Addr::LOCALHOST),
                IpAddress::Ipv6(_) => IpAddress::Ipv6(Ipv6Addr::LOCALHOST),
            }
        } else {
            dest
        };
        let req = if self.v6 { ECHO_REQUEST6 } else { ECHO_REQUEST };
        if buf.len() < 8 || buf[0] != req || buf[1] != 0 {
            return Err(EINVAL);
        }
        if buf.len() > 65507 {
            return Err(EMSGSIZE);
        }
        if !self.ns.routable(dest) {
            return Err(ENETUNREACH);
        }
        let (h, timeo) = {
            let mut st = self.st.lock();
            (self.handle(&mut st)?, st.sndtimeo)
        };
        let ident = self.st.lock().ident;
        let mut pkt = buf.to_vec();
        pkt[4..6].copy_from_slice(&ident.to_be_bytes());
        let r = wait_event(&[&NET_WQ], deadline(timeo), true, || {
            self.ns.with(|s| {
                let u = s.sockets.get_mut::<icmp::Socket>(h);
                match u.send_slice(&pkt, dest) {
                    Ok(()) => Some(Ok(buf.len())),
                    Err(icmp::SendError::BufferFull) if nb => Some(Err(EAGAIN)),
                    Err(icmp::SendError::BufferFull) => None,
                    Err(_) => Some(Err(ENETUNREACH)),
                }
            })
        });
        match r {
            Ok(r) => r,
            Err(WaitError::Interrupted) => Err(ERESTARTSYS),
            Err(WaitError::TimedOut) => Err(EAGAIN),
        }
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
        let nb = nb || flags & MSG_DONTWAIT != 0;
        let (h, timeo, recvttl) = {
            let mut st = self.st.lock();
            (self.handle(&mut st)?, st.rcvtimeo, st.recvttl)
        };
        let peek = flags & MSG_PEEK != 0;
        let r = wait_event(&[&NET_WQ], deadline(timeo), true, || {
            match self.next(h, peek) {
                Some(p) => Some(Ok(p)),
                None if nb => Some(Err(EAGAIN)),
                None => None,
            }
        });
        let (pkt, from) = match r {
            Ok(r) => r?,
            Err(WaitError::Interrupted) => return Err(ERESTARTSYS),
            Err(WaitError::TimedOut) => return Err(EAGAIN),
        };
        let n = pkt.len().min(buf.len());
        buf[..n].copy_from_slice(&pkt[..n]);
        let mf = if pkt.len() > buf.len() { MSG_TRUNC } else { 0 };
        let ret = if flags & MSG_TRUNC != 0 { pkt.len() } else { n };
        let addr = match from {
            IpAddress::Ipv4(a) => SockAddr::Inet(a, 0),
            IpAddress::Ipv6(a) => SockAddr::Inet6(a, 0, 0),
        };
        let mut anc = Ancillary::default();
        if recvttl {
            // IP_TTL (SOL_IP) or IPV6_HOPLIMIT (SOL_IPV6).
            let (level, ty) = if self.v6 { (41, 52) } else { (0, 2) };
            anc.extra.push((level, ty, TTL.to_le_bytes().to_vec()));
        }
        Ok((ret, addr, mf, anc))
    }
    fn shutdown(&self, _how: u32) -> KResult<()> {
        Ok(())
    }
    fn sockname(&self) -> KResult<SockAddr> {
        let st = self.st.lock();
        let ip = st.bound.unwrap_or_else(|| self.any());
        Ok(match ip {
            IpAddress::Ipv4(a) => SockAddr::Inet(a, st.ident),
            IpAddress::Ipv6(a) => SockAddr::Inet6(a, st.ident, 0),
        })
    }
    fn peername(&self) -> KResult<SockAddr> {
        match self.st.lock().remote.ok_or(ENOTCONN)? {
            IpAddress::Ipv4(a) => Ok(SockAddr::Inet(a, 0)),
            IpAddress::Ipv6(a) => Ok(SockAddr::Inet6(a, 0, 0)),
        }
    }
    fn setsockopt(&self, level: i32, name: i32, v: &[u8]) -> KResult<()> {
        let iv = v
            .get(..4)
            .map_or(0, |b| i32::from_le_bytes(b.try_into().unwrap()));
        let mut st = self.st.lock();
        match (level, name) {
            (1, 20) => st.rcvtimeo = timeval_ns(v),     // SO_RCVTIMEO
            (1, 21) => st.sndtimeo = timeval_ns(v),     // SO_SNDTIMEO
            (0, 12) | (41, 51) => st.recvttl = iv != 0, // IP_RECVTTL, IPV6_RECVHOPLIMIT
            (1, _) | (0, _) | (41, _) => {}             // accepted, no effect
            _ => return Err(ENOPROTOOPT),
        }
        Ok(())
    }
    fn getsockopt(&self, level: i32, name: i32) -> KResult<Vec<u8>> {
        let st = self.st.lock();
        Ok(match (level, name) {
            (1, 3) => int_opt(2), // SO_TYPE: SOCK_DGRAM
            (1, 4) => int_opt(0), // SO_ERROR
            (1, 7) | (1, 8) => int_opt(64 * 1024),
            (1, 38) => int_opt(if self.v6 { 58 } else { 1 }), // SO_PROTOCOL
            (1, 39) => int_opt(if self.v6 { 10 } else { 2 }), // SO_DOMAIN
            (0, 12) | (41, 51) => int_opt(st.recvttl as i32),
            (0, 2) | (41, 16) => int_opt(TTL), // IP_TTL, IPV6_UNICAST_HOPS
            _ => int_opt(0),
        })
    }
}

impl Node for IcmpSocket {
    fn stat(&self) -> Stat {
        Stat {
            dev: 8,
            ino: self.ino,
            mode: S_IFSOCK | 0o777,
            nlink: 1,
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
    fn poll(&self) -> u16 {
        let h = self.st.lock().handle;
        let readable = h.is_some_and(|h| self.next(h, true).is_some());
        POLLOUT | if readable { POLLIN } else { 0 }
    }
    fn as_socket(&self) -> Option<&dyn SocketOps> {
        Some(self)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
