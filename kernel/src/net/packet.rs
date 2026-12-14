//! AF_PACKET sockets (packet(7)): frames as the link sees them. Every frame
//! a namespace's device sends or receives is offered to its packet sockets
//! (`tap`): ETH_P_ALL sockets see both directions, others the frames
//! received with their protocol. Loopback traffic appears on lo (ifindex
//! 1, zero MAC addresses) twice, leaving and arriving, as on Linux.
use super::filter::{Packet, SockFilter};
use super::socket::{Ancillary, MSG_DONTWAIT, MSG_PEEK, MSG_TRUNC, SockAddr, SocketOps};
use super::socket::{deadline, int_opt, timeval_ns};
use super::{NET_WQ, NetNs};
use crate::errno::*;
use crate::fs::*;
use crate::sync::SpinLock;
use crate::task::wait::{WaitError, wait_event};
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU32, Ordering};

pub const AF_PACKET: u16 = 17;
const SOL_PACKET: i32 = 263;
const ETH_P_ALL: u16 = 3;
const SOCK_DGRAM: u32 = 2;
const SOCK_RAW: u32 = 3;
const ETH_HLEN: usize = 14;
/// sizeof(struct sockaddr_ll).
const SLL_LEN: usize = 20;
const RCVBUF: usize = 212992;

const PACKET_ADD_MEMBERSHIP: i32 = 1;
const PACKET_DROP_MEMBERSHIP: i32 = 2;
const PACKET_RX_RING: i32 = 5;
const PACKET_STATISTICS: i32 = 6;
const PACKET_AUXDATA: i32 = 8;
const PACKET_ORIGDEV: i32 = 9;
const PACKET_VERSION: i32 = 10;
const PACKET_HDRLEN: i32 = 11;
const PACKET_RESERVE: i32 = 12;
const PACKET_LOSS: i32 = 14;
const PACKET_TIMESTAMP: i32 = 17;
const PACKET_IGNORE_OUTGOING: i32 = 23;

pub const PACKET_HOST: u8 = 0;
pub const PACKET_BROADCAST: u8 = 1;
pub const PACKET_MULTICAST: u8 = 2;
pub const PACKET_OTHERHOST: u8 = 3;
pub const PACKET_OUTGOING: u8 = 4;

const TP_STATUS_USER: u32 = 1;
const TP_STATUS_CSUMNOTREADY: u32 = 8;

const ARPHRD_ETHER: u16 = 1;
const ARPHRD_LOOPBACK: u16 = 772;

/// A frame queued on a socket.
struct Frame {
    data: Vec<u8>,
    /// Length before the filter trimmed it.
    orig: usize,
    ifindex: u32,
    hatype: u16,
    pkttype: u8,
    proto: u16,
    src: [u8; 6],
    /// Checksum left to the device (loopback TCP/UDP: CHECKSUM_PARTIAL).
    partial: bool,
}

struct Inner {
    proto: u16,
    ifindex: u32,
    rx: VecDeque<Frame>,
    queued: usize,
    rcvtimeo: u64,
    auxdata: bool,
    origdev: bool,
    ignore_outgoing: bool,
    version: i32,
    reserve: i32,
    loss: i32,
    timestamp: i32,
    packets: u32,
    drops: u32,
    /// PACKET_RX_RING: frames go here instead of `rx`.
    ring: Option<super::tpacket::Ring>,
}

pub struct PacketSocket {
    ty: u32,
    ns: Arc<NetNs>,
    ino: u64,
    /// The creator's fsuid (kernel id), shown in /proc/net/packet.
    uid: u32,
    inner: SpinLock<Inner>,
    filter: SockFilter,
    /// Set while this socket transmits: its own frame isn't tapped back
    /// to it as outgoing (Linux skips the sending socket).
    sending: AtomicU32,
}

/// Every packet socket, for the tap.
static ALL: SpinLock<Vec<Weak<PacketSocket>>> = SpinLock::new(Vec::new());

/// /proc/net/packet for namespace `net_id`. Linux's refcount is 3 for a
/// socket hooked to a protocol (running), else 2; Rmem counts queued
/// bytes rather than skb truesize; the address is hidden.
pub fn proc_net(net_id: u64) -> String {
    let socks: Vec<Arc<PacketSocket>> = ALL
        .lock()
        .iter()
        .filter_map(|w| w.upgrade())
        .filter(|s| s.ns.id == net_id)
        .collect();
    let mut out = String::from("sk               RefCnt Type Proto  Iface R Rmem   User   Inode\n");
    for s in &socks {
        let (proto, ifindex, rmem) = {
            let i = s.inner.lock();
            (i.proto, i.ifindex, i.queued)
        };
        let run = (proto != 0) as u32;
        let _ = writeln!(
            out,
            "{:016x} {:<6} {:<4} {:04x}   {:<5} {:1} {:<6} {:<6} {:<6}",
            0,
            2 + run,
            s.ty,
            proto,
            ifindex,
            run,
            rmem,
            crate::userns::munge(s.uid, false),
            s.ino
        );
    }
    drop(socks);
    out
}

impl PacketSocket {
    pub fn new(ty: u32, proto: u32) -> KResult<Arc<PacketSocket>> {
        if ty != SOCK_DGRAM && ty != SOCK_RAW {
            return Err(ESOCKTNOSUPPORT);
        }
        let ns = super::current();
        if !crate::task::cred::ns_capable(&ns.owner, crate::task::cred::CAP_NET_RAW) {
            return Err(EPERM);
        }
        let s = Arc::new(PacketSocket {
            ty,
            ns,
            ino: crate::fs::procfs_ino(),
            uid: crate::task::cred::current_cred().0.fsuid,
            inner: SpinLock::new(Inner {
                proto: u16::from_be(proto as u16),
                ifindex: 0,
                rx: VecDeque::new(),
                queued: 0,
                rcvtimeo: 0,
                auxdata: false,
                origdev: false,
                ignore_outgoing: false,
                version: 0,
                reserve: 0,
                loss: 0,
                timestamp: 0,
                packets: 0,
                drops: 0,
                ring: None,
            }),
            filter: SockFilter::default(),
            sending: AtomicU32::new(0),
        });
        let mut all = ALL.lock();
        all.retain(|w| w.strong_count() > 0);
        all.push(Arc::downgrade(&s));
        Ok(s)
    }

    /// (hatype, MAC, mtu, up) of link `ifindex`.
    fn link(&self, ifindex: u32) -> Option<(u16, [u8; 6], u32, bool)> {
        self.ns
            .links
            .lock()
            .iter()
            .find(|l| l.index == ifindex)
            .map(|l| {
                let lo = l.flags & super::IFF_LOOPBACK != 0;
                let hatype = if lo { ARPHRD_LOOPBACK } else { ARPHRD_ETHER };
                (hatype, if lo { [0; 6] } else { l.mac }, l.mtu, l.up)
            })
    }

    /// Offer a frame to this socket.
    fn offer(&self, f: &[u8], ifindex: u32, pkttype: u8, partial: bool) {
        let ethertype = u16::from_be_bytes([f[12], f[13]]);
        {
            let i = self.inner.lock();
            if i.proto == 0 || i.ifindex != 0 && i.ifindex != ifindex {
                return;
            }
            if pkttype == PACKET_OUTGOING
                && (i.proto != ETH_P_ALL
                    || i.ignore_outgoing
                    || self.sending.load(Ordering::Relaxed) != 0)
            {
                return;
            }
            if i.proto != ETH_P_ALL && i.proto != ethertype {
                return;
            }
        }
        let hatype = if ifindex == 1 {
            ARPHRD_LOOPBACK
        } else {
            ARPHRD_ETHER
        };
        // The filter sees the frame from the link header (SOCK_RAW) or the
        // network header (SOCK_DGRAM).
        let off = if self.ty == SOCK_RAW { 0 } else { ETH_HLEN };
        let p = Packet {
            data: &f[off..],
            net: &f[ETH_HLEN..],
            protocol: ethertype,
            dev: Some((ifindex, hatype)),
        };
        let Some(keep) = self.filter.accept(&p, 0) else {
            return;
        };
        let mut i = self.inner.lock();
        if i.ring.is_some() {
            let src: [u8; 6] = f[6..12].try_into().unwrap();
            let sll = self.sll(ifindex, ethertype, hatype, pkttype, Some(src));
            let c = super::tpacket::Capture {
                data: &f[off..off + keep],
                orig: (f.len() - off) as u32,
                raw: self.ty == SOCK_RAW,
                partial,
                sll: sll[..].try_into().unwrap(),
            };
            let losing = i.drops != 0;
            if i.ring.as_mut().unwrap().store(&c, losing) {
                i.packets = i.packets.wrapping_add(1);
            } else {
                i.drops = i.drops.wrapping_add(1);
            }
            return;
        }
        if i.queued + keep > RCVBUF {
            i.drops = i.drops.wrapping_add(1);
            return;
        }
        i.queued += keep;
        i.packets = i.packets.wrapping_add(1);
        i.rx.push_back(Frame {
            data: f[off..off + keep].to_vec(),
            orig: f.len() - off,
            ifindex,
            hatype,
            pkttype,
            proto: ethertype,
            src: f[6..12].try_into().unwrap(),
            partial,
        });
    }

    fn sll(
        &self,
        ifindex: u32,
        proto: u16,
        hatype: u16,
        pkttype: u8,
        addr: Option<[u8; 6]>,
    ) -> Vec<u8> {
        let mut v = alloc::vec![0u8; SLL_LEN];
        v[0..2].copy_from_slice(&AF_PACKET.to_le_bytes());
        v[2..4].copy_from_slice(&proto.to_be_bytes());
        v[4..8].copy_from_slice(&ifindex.to_le_bytes());
        v[8..10].copy_from_slice(&hatype.to_le_bytes());
        v[10] = pkttype;
        if let Some(a) = addr {
            v[11] = 6;
            v[12..18].copy_from_slice(&a);
        }
        v
    }
}

/// Whether a loopback frame is real traffic Linux would show on lo (not
/// ARP or neighbor discovery the stack exchanges with itself here).
fn lo_visible(f: &[u8]) -> bool {
    match u16::from_be_bytes([f[12], f[13]]) {
        0x0800 => true,
        0x86dd => {
            !(f.len() > ETH_HLEN + 40
                && f[ETH_HLEN + 6] == 58
                && (133..=137).contains(&f[ETH_HLEN + 40]))
        }
        _ => false,
    }
}

/// TCP or UDP over loopback: checksum offloaded (CHECKSUM_PARTIAL).
fn lo_partial(f: &[u8]) -> bool {
    match u16::from_be_bytes([f[12], f[13]]) {
        0x0800 => f.len() > ETH_HLEN + 9 && matches!(f[ETH_HLEN + 9], 6 | 17),
        0x86dd => f.len() > ETH_HLEN + 6 && matches!(f[ETH_HLEN + 6], 6 | 17),
        _ => false,
    }
}

/// A frame on namespace `ns`'s link: `lo` (loopback traffic), else the NIC;
/// `out` when being sent.
pub fn tap(ns: u64, frame: &[u8], lo: bool, out: bool, own_mac: [u8; 6]) {
    if frame.len() < ETH_HLEN || lo && !lo_visible(frame) {
        return;
    }
    let socks: Vec<Arc<PacketSocket>> = {
        let all = ALL.lock();
        if all.is_empty() {
            return;
        }
        all.iter()
            .filter_map(|w| w.upgrade())
            .filter(|s| s.ns.id == ns)
            .collect()
    };
    if socks.is_empty() {
        return;
    }
    let mut f = frame.to_vec();
    let (ifindex, pkttype, partial) = if lo {
        f[..12].fill(0);
        let t = if out { PACKET_OUTGOING } else { PACKET_HOST };
        (1, t, lo_partial(&f))
    } else {
        let t = if out {
            PACKET_OUTGOING
        } else if f[..6] == own_mac {
            PACKET_HOST
        } else if f[..6] == [0xff; 6] {
            PACKET_BROADCAST
        } else if f[0] & 1 != 0 {
            PACKET_MULTICAST
        } else {
            PACKET_OTHERHOST
        };
        (2, t, false)
    };
    for s in socks {
        s.offer(&f, ifindex, pkttype, partial);
    }
    super::wake();
}

/// Whether an IPv4 frame injected on lo has a 127/8 source or destination:
/// Linux's input route drops it as martian (route_localnet is 0); only
/// the stack's own loopback traffic skips that check.
fn martian(f: &[u8]) -> bool {
    f.len() >= ETH_HLEN + 20
        && f[12..14] == [0x08, 0x00]
        && (f[ETH_HLEN + 12] == 127 || f[ETH_HLEN + 16] == 127)
}

impl SocketOps for PacketSocket {
    fn netns(&self) -> Arc<NetNs> {
        self.ns.clone()
    }
    fn bind(&self, addr: SockAddr) -> KResult<()> {
        let SockAddr::Raw(b) = addr else {
            return Err(EINVAL);
        };
        if b.len() < SLL_LEN || u16::from_le_bytes([b[0], b[1]]) != AF_PACKET {
            return Err(EINVAL);
        }
        let proto = u16::from_be_bytes([b[2], b[3]]);
        let ifindex = i32::from_le_bytes(b[4..8].try_into().unwrap());
        if ifindex != 0 && self.link(ifindex as u32).is_none() {
            return Err(ENODEV);
        }
        let mut i = self.inner.lock();
        i.ifindex = ifindex as u32;
        if proto != 0 {
            i.proto = proto;
        }
        Ok(())
    }
    fn connect(&self, _addr: SockAddr, _nb: bool) -> KResult<()> {
        Err(EOPNOTSUPP)
    }
    fn listen(&self, _b: usize) -> KResult<()> {
        Err(EOPNOTSUPP)
    }
    fn accept(&self, _nb: bool) -> KResult<(Arc<dyn Node>, SockAddr)> {
        Err(EOPNOTSUPP)
    }
    fn sendto(&self, buf: &[u8], _f: u32, to: Option<SockAddr>, _nb: bool) -> KResult<usize> {
        let (ifindex, proto, dst) = match to {
            None => {
                let i = self.inner.lock();
                (i.ifindex, i.proto, [0u8; 6])
            }
            Some(SockAddr::Raw(b)) => {
                if b.len() < SLL_LEN || b.len() < 12 + b[11] as usize {
                    return Err(EINVAL);
                }
                let ifindex = u32::from_le_bytes(b[4..8].try_into().unwrap());
                (
                    ifindex,
                    u16::from_be_bytes([b[2], b[3]]),
                    b[12..18].try_into().unwrap(),
                )
            }
            Some(_) => return Err(EINVAL),
        };
        let (_, mac, mtu, up) = self.link(ifindex).ok_or(ENXIO)?;
        if !up {
            return Err(ENETDOWN);
        }
        let frame = if self.ty == SOCK_RAW {
            if buf.len() < ETH_HLEN {
                return Err(EINVAL);
            }
            if buf.len() > mtu as usize + ETH_HLEN {
                return Err(EMSGSIZE);
            }
            buf.to_vec()
        } else {
            if buf.len() > mtu as usize {
                return Err(EMSGSIZE);
            }
            let mut f = Vec::with_capacity(ETH_HLEN + buf.len());
            f.extend_from_slice(&dst);
            f.extend_from_slice(&mac);
            f.extend_from_slice(&proto.to_be_bytes());
            f.extend_from_slice(buf);
            f
        };
        let lo = ifindex == 1;
        self.sending.fetch_add(1, Ordering::SeqCst);
        self.ns.with(|s| s.dev.send_frame(frame, lo, martian));
        self.sending.fetch_sub(1, Ordering::SeqCst);
        Ok(buf.len())
    }
    fn recvfrom(&self, buf: &mut [u8], flags: u32, nb: bool) -> KResult<(usize, SockAddr, u32)> {
        self.recvmsg(buf, flags, nb).map(|(n, a, f, _)| (n, a, f))
    }
    fn recvmsg(
        &self,
        buf: &mut [u8],
        flags: u32,
        nb: bool,
    ) -> KResult<(usize, SockAddr, u32, Ancillary)> {
        let timeo = self.inner.lock().rcvtimeo;
        let nb = nb || flags & MSG_DONTWAIT != 0;
        let mut take = || {
            let mut i = self.inner.lock();
            let aux = i.auxdata;
            let f = if flags & MSG_PEEK != 0 {
                i.rx.front().map(|f| Frame {
                    data: f.data.clone(),
                    src: f.src,
                    ..*f
                })
            } else {
                let f = i.rx.pop_front();
                if let Some(f) = &f {
                    i.queued -= f.data.len();
                }
                f
            };
            match f {
                Some(f) => Some(Ok((f, aux))),
                None if nb => Some(Err(EAGAIN)),
                None => None,
            }
        };
        let (f, aux) = match take() {
            Some(r) => r?,
            None => match wait_event(&[&NET_WQ], deadline(timeo), true, &mut take) {
                Ok(r) => r?,
                Err(WaitError::Interrupted) => return Err(ERESTARTSYS),
                Err(WaitError::TimedOut) => return Err(EAGAIN),
            },
        };
        let n = f.data.len().min(buf.len());
        buf[..n].copy_from_slice(&f.data[..n]);
        let mf = if f.data.len() > buf.len() {
            MSG_TRUNC
        } else {
            0
        };
        let r = if flags & MSG_TRUNC != 0 {
            f.data.len()
        } else {
            n
        };
        let addr = self.sll(f.ifindex, f.proto, f.hatype, f.pkttype, Some(f.src));
        let mut anc = Ancillary::default();
        if aux {
            // struct tpacket_auxdata.
            let mut a = Vec::with_capacity(20);
            let status = TP_STATUS_USER | if f.partial { TP_STATUS_CSUMNOTREADY } else { 0 };
            a.extend_from_slice(&status.to_le_bytes());
            a.extend_from_slice(&(f.orig as u32).to_le_bytes());
            a.extend_from_slice(&(f.data.len() as u32).to_le_bytes());
            a.extend_from_slice(&0u16.to_le_bytes());
            let net = if self.ty == SOCK_RAW {
                ETH_HLEN as u16
            } else {
                0
            };
            a.extend_from_slice(&net.to_le_bytes());
            a.extend_from_slice(&[0; 4]);
            anc.extra.push((SOL_PACKET, PACKET_AUXDATA, a));
        }
        Ok((r, SockAddr::Raw(addr), mf, anc))
    }
    fn shutdown(&self, _how: u32) -> KResult<()> {
        Err(EOPNOTSUPP)
    }
    fn sockname(&self) -> KResult<SockAddr> {
        let (ifindex, proto) = {
            let i = self.inner.lock();
            (i.ifindex, i.proto)
        };
        let mut v = match self.link(ifindex) {
            Some((hatype, mac, _, _)) => self.sll(ifindex, proto, hatype, 0, Some(mac)),
            None => self.sll(ifindex, proto, 0, 0, None),
        };
        // offsetof(sll_addr) + halen.
        v.truncate(12 + v[11] as usize);
        Ok(SockAddr::Raw(v))
    }
    fn peername(&self) -> KResult<SockAddr> {
        Err(EOPNOTSUPP)
    }
    fn setsockopt(&self, level: i32, name: i32, v: &[u8]) -> KResult<()> {
        let iv = v
            .get(..4)
            .map(|b| i32::from_le_bytes(b.try_into().unwrap()));
        let mut i = self.inner.lock();
        match (level, name) {
            (1, 20) => i.rcvtimeo = timeval_ns(v),
            (1, _) => {}
            (SOL_PACKET, PACKET_ADD_MEMBERSHIP | PACKET_DROP_MEMBERSHIP) => {
                // struct packet_mreq: the interface must exist.
                if v.len() < 8 {
                    return Err(EINVAL);
                }
                let ifindex = i32::from_le_bytes(v[..4].try_into().unwrap());
                drop(i);
                self.link(ifindex as u32).ok_or(ENODEV)?;
            }
            (SOL_PACKET, PACKET_AUXDATA) => i.auxdata = iv.ok_or(EINVAL)? != 0,
            (SOL_PACKET, PACKET_ORIGDEV) => i.origdev = iv.ok_or(EINVAL)? != 0,
            (SOL_PACKET, PACKET_IGNORE_OUTGOING) => {
                let x = iv.ok_or(EINVAL)?;
                if !(0..=1).contains(&x) {
                    return Err(EINVAL);
                }
                i.ignore_outgoing = x != 0;
            }
            (SOL_PACKET, PACKET_VERSION) => {
                let x = iv.ok_or(EINVAL)?;
                if i.ring.is_some() {
                    return Err(EBUSY);
                }
                if !(0..=2).contains(&x) {
                    return Err(EINVAL);
                }
                i.version = x;
            }
            (SOL_PACKET, PACKET_RESERVE) => {
                let x = iv.ok_or(EINVAL)?;
                if i.ring.is_some() {
                    return Err(EBUSY);
                }
                if !(0..=i32::MAX / 2).contains(&x) {
                    return Err(EINVAL);
                }
                i.reserve = x;
            }
            (SOL_PACKET, PACKET_RX_RING) => {
                let nonzero = v.get(4..8).is_some_and(|b| b != [0; 4]);
                if let Some(r) = &i.ring
                    && (nonzero || r.mapped())
                {
                    return Err(EBUSY);
                }
                let r = super::tpacket::Ring::new(i.version, i.reserve as u32, v)?;
                i.ring = r;
            }
            (SOL_PACKET, PACKET_LOSS) => i.loss = iv.ok_or(EINVAL)?,
            (SOL_PACKET, PACKET_TIMESTAMP) => i.timestamp = iv.ok_or(EINVAL)?,
            _ => return Err(ENOPROTOOPT),
        }
        Ok(())
    }
    fn getsockopt(&self, level: i32, name: i32) -> KResult<Vec<u8>> {
        let mut i = self.inner.lock();
        Ok(match (level, name) {
            (1, 3) => int_opt(self.ty as i32), // SO_TYPE
            (1, 4) => int_opt(0),              // SO_ERROR
            (1, 7) | (1, 8) => int_opt(RCVBUF as i32),
            (1, 38) => int_opt(0),                // SO_PROTOCOL
            (1, 39) => int_opt(AF_PACKET as i32), // SO_DOMAIN
            (SOL_PACKET, PACKET_STATISTICS) => {
                // Counts since the last read: received (dropped included);
                // V3 adds the times the ring froze.
                let (p, d) = (i.packets, i.drops);
                i.packets = 0;
                i.drops = 0;
                let mut v = p.wrapping_add(d).to_le_bytes().to_vec();
                v.extend_from_slice(&d.to_le_bytes());
                if i.version == super::tpacket::TPACKET_V3 {
                    let f = i
                        .ring
                        .as_mut()
                        .map_or(0, |r| core::mem::take(&mut r.freeze_cnt));
                    v.extend_from_slice(&f.to_le_bytes());
                }
                v
            }
            (SOL_PACKET, PACKET_AUXDATA) => int_opt(i.auxdata as i32),
            (SOL_PACKET, PACKET_ORIGDEV) => int_opt(i.origdev as i32),
            (SOL_PACKET, PACKET_VERSION) => int_opt(i.version),
            (SOL_PACKET, PACKET_RESERVE) => int_opt(i.reserve),
            (SOL_PACKET, PACKET_LOSS) => int_opt(i.loss),
            (SOL_PACKET, PACKET_TIMESTAMP) => int_opt(i.timestamp),
            (SOL_PACKET, PACKET_IGNORE_OUTGOING) => int_opt(i.ignore_outgoing as i32),
            (SOL_PACKET, PACKET_HDRLEN) => return Err(EINVAL),
            _ => return Err(ENOPROTOOPT),
        })
    }
    fn filter(&self) -> Option<&SockFilter> {
        Some(&self.filter)
    }
}

impl Node for PacketSocket {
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
        let mut ev = POLLOUT;
        let i = self.inner.lock();
        let ready = match &i.ring {
            Some(r) => r.readable(),
            None => !i.rx.is_empty(),
        };
        if ready {
            ev |= POLLIN;
        }
        ev
    }
    fn mmap_check(&self, off: u64, len: u64) -> KResult<()> {
        let mut i = self.inner.lock();
        let r = i.ring.as_mut().ok_or(EINVAL)?;
        if off != 0 || len != r.size() {
            return Err(EINVAL);
        }
        Ok(())
    }
    fn mmap_node(&self, _off: u64, _len: u64, _p: u32, _s: bool) -> KResult<Option<Arc<dyn Node>>> {
        let mut i = self.inner.lock();
        let r = i.ring.as_mut().ok_or(EINVAL)?;
        // One node for all mappings: the ring is mapped while it lives
        // (Linux po->mapped, dropped in packet_mm_close).
        let m = match r.map.upgrade() {
            Some(m) => m,
            None => {
                let m = crate::fs::MappedPages::new(r.pages(), self.stat());
                r.map = Arc::downgrade(&m);
                m
            }
        };
        Ok(Some(m))
    }
    fn get_page(&self, idx: u64) -> KResult<u64> {
        let i = self.inner.lock();
        i.ring.as_ref().and_then(|r| r.page(idx)).ok_or(EINVAL)
    }
    fn as_socket(&self) -> Option<&dyn SocketOps> {
        Some(self)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

impl PacketSocket {
    /// getsockopt(PACKET_HDRLEN): the frame header size of the version
    /// the caller passes in.
    pub fn hdrlen(&self, ver: i32) -> KResult<u32> {
        super::tpacket::hdr_size(ver).ok_or(EINVAL)
    }
}

/// Timer tick: retire V3 blocks whose timeout has passed.
pub fn tick() {
    let Some(all) = ALL.try_lock() else { return };
    let now = crate::arch::time::monotonic_ns();
    let mut woke = false;
    for s in all.iter().filter_map(|w| w.upgrade()) {
        if let Some(mut i) = s.inner.try_lock()
            && let Some(r) = i.ring.as_mut()
        {
            woke |= r.retire(now);
        }
    }
    drop(all);
    if woke {
        super::wake();
    }
}
