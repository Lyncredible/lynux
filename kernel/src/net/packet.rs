//! AF_PACKET sockets (packet(7)): frames as the link sees them. Every frame
//! a namespace's device sends or receives is offered to its packet sockets
//! (`tap`): ETH_P_ALL sockets see both directions, others the frames
//! received with their protocol. Loopback traffic appears on lo (ifindex
//! 1, zero MAC addresses) twice, leaving and arriving, as on Linux.
use super::DATA_READY;
use super::NetNs;
use super::filter::{Packet, SockFilter};
use super::rxmeta::Csum;
use super::socket::{Ancillary, MSG_DONTWAIT, MSG_PEEK, MSG_TRUNC, SockAddr, SocketOps};
use super::socket::{SIOCINQ, SIOCOUTQ, int_opt, next_len, wait};
use crate::epoll::PollHead;
use crate::errno::*;
use crate::fs::*;
use crate::sync::SpinLock;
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
const PACKET_COPY_THRESH: i32 = 7;
const PACKET_AUXDATA: i32 = 8;
const PACKET_ORIGDEV: i32 = 9;
const PACKET_VERSION: i32 = 10;
const PACKET_HDRLEN: i32 = 11;
const PACKET_RESERVE: i32 = 12;
const PACKET_TX_RING: i32 = 13;
const PACKET_LOSS: i32 = 14;
const PACKET_VNET_HDR: i32 = 15;
const PACKET_TIMESTAMP: i32 = 17;
const PACKET_FANOUT: i32 = 18;
const PACKET_TX_HAS_OFF: i32 = 19;
const PACKET_QDISC_BYPASS: i32 = 20;
const PACKET_ROLLOVER_STATS: i32 = 21;
const PACKET_FANOUT_DATA: i32 = 22;
const PACKET_IGNORE_OUTGOING: i32 = 23;
const PACKET_VNET_HDR_SZ: i32 = 24;
/// struct virtio_net_hdr; virtio_net_hdr_mrg_rxbuf adds num_buffers.
const VNET_HDR: usize = 10;
const VNET_HDR_MRG: usize = 12;
const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;

// Fanout types, and flags (the high byte of type_flags).
const FANOUT_HASH: u8 = 0;
const FANOUT_LB: u8 = 1;
const FANOUT_CPU: u8 = 2;
const FANOUT_ROLLOVER: u8 = 3;
const FANOUT_RND: u8 = 4;
const FANOUT_CBPF: u8 = 6;
const FANOUT_EBPF: u8 = 7;
const FANOUT_FLAG_ROLLOVER: u8 = 0x10;
const FANOUT_FLAG_UNIQUEID: u8 = 0x20;
const FANOUT_FLAG_IGNORE_OUTGOING: u8 = 0x40;
const FANOUT_DEF_MAX: u32 = 256;
const FANOUT_MAX: u32 = 65536;
/// The memory charged for a frame of `len` bytes (skb truesize): its data
/// with headroom and skb_shared_info, rounded to the kmalloc size, plus
/// the sk_buff.
fn truesize(len: usize) -> usize {
    (len + 64 + 320).next_power_of_two() + 256
}
/// Smallest SO_RCVBUF (SOCK_MIN_RCVBUF).
const MIN_RCVBUF: usize = 2304;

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
    /// Checksum left to the device (CHECKSUM_PARTIAL): its (start, offset)
    /// from the link header.
    csum: Option<(u16, u16)>,
    /// Charged to the receive buffer (truesize).
    charge: usize,
}

struct Inner {
    proto: u16,
    ifindex: u32,
    rx: VecDeque<Frame>,
    /// Receive memory in use (sk_rmem_alloc).
    queued: usize,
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
    rcvbuf: usize,
    /// The fanout group joined (left only by closing).
    fanout: Option<Arc<SpinLock<Group>>>,
    rollover: Option<Rollover>,
    copy_thresh: i32,
    /// PACKET_VNET_HDR(_SZ): a virtio_net_hdr before each frame, both ways.
    vnet_hdr_sz: usize,
    /// Kept for getsockopt: there are no offloads or queueing disciplines.
    tx_has_off: bool,
    qdisc_bypass: bool,
}

/// A PACKET_FANOUT group: one protocol hook whose frames go to one
/// member each.
struct Group {
    id: u16,
    ns: u64,
    ty: u8,
    flags: u8,
    max: u32,
    proto: u16,
    ifindex: u32,
    /// In join order; a leaving member's slot takes the last one.
    members: Vec<Weak<PacketSocket>>,
    rr: u32,
    /// FANOUT_CBPF: picks the member.
    prog: Option<Arc<Vec<super::filter::Insn>>>,
}

/// A member's rollover state (PACKET_ROLLOVER_STATS).
#[derive(Default)]
struct Rollover {
    /// Where the last rollover went.
    sock: usize,
    num: u64,
    huge: u64,
    failed: u64,
}

static GROUPS: SpinLock<Vec<Arc<SpinLock<Group>>>> = SpinLock::new(Vec::new());
static NEXT_ID: SpinLock<u16> = SpinLock::new(0);

#[derive(PartialEq, Clone, Copy)]
enum Room {
    None,
    Low,
    Normal,
}

pub struct PacketSocket {
    /// Counted in /proc/slabinfo's sock_inode_cache.
    _live: super::SockLive,
    timeouts: super::timeout::Timeouts,
    ty: u32,
    ns: Arc<NetNs>,
    ino: u64,
    /// The creator's fsuid (kernel id), shown in /proc/net/packet.
    uid: u32,
    inner: SpinLock<Inner>,
    head: PollHead,
    members: SpinLock<Vec<Member>>,
    filter: SockFilter,
    /// Set while this socket transmits: its own frame isn't tapped back
    /// to it as outgoing (Linux skips the sending socket).
    sending: AtomicU32,
}

/// Every packet socket, for the tap.
static ALL: SpinLock<Vec<Weak<PacketSocket>>> = SpinLock::new(Vec::new());

/// The packet sockets of namespace `net_id`, for sock_diag.
pub fn diag_socks(net_id: u64) -> Vec<Arc<PacketSocket>> {
    // Dropped once the list is free: the last reference may be among them.
    let all: Vec<Arc<PacketSocket>> = ALL.lock().iter().filter_map(|w| w.upgrade()).collect();
    all.into_iter().filter(|s| s.ns.id == net_id).collect()
}

/// /proc/net/packet for namespace `net_id`. Linux's refcount is 3 for a
/// socket hooked to a protocol (running), else 2; the address is hidden.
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
        let run = s.running(proto, ifindex) as u32;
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
            _live: super::SockLive::new(),
            timeouts: Default::default(),
            ty,
            ns,
            ino: crate::fs::procfs_ino(),
            uid: crate::task::cred::current_cred().0.fsuid,
            inner: SpinLock::new(Inner {
                proto: u16::from_be(proto as u16),
                ifindex: 0,
                rx: VecDeque::new(),
                queued: 0,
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
                rcvbuf: super::sockopt::RMEM_DEFAULT.load(Ordering::Relaxed) as usize,
                fanout: None,
                rollover: None,
                copy_thresh: 0,
                vnet_hdr_sz: 0,
                tx_has_off: false,
                qdisc_bypass: false,
            }),
            head: PollHead::new(),
            members: SpinLock::new(Vec::new()),
            filter: SockFilter::default(),
            sending: AtomicU32::new(0),
        });
        let mut all = ALL.lock();
        all.retain(|w| w.strong_count() > 0);
        all.push(Arc::downgrade(&s));
        Ok(s)
    }

    /// (hatype, MAC, mtu, up) of link `ifindex`.
    /// Hooked to the stack (po->running): a protocol, and the device bound
    /// to, if any, up; Linux unhooks a socket whose device goes down. Takes
    /// the links lock, so never under `inner`.
    fn running(&self, proto: u16, ifindex: u32) -> bool {
        proto != 0 && (ifindex == 0 || self.link(ifindex).is_some_and(|l| l.3))
    }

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
    fn offer(&self, f: &[u8], ifindex: u32, pkttype: u8, csum: Option<(u16, u16)>) {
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
            let hdr = vnet_rx(csum);
            let c = super::tpacket::Capture {
                vnet: &hdr[..i.vnet_hdr_sz],
                data: &f[off..off + keep],
                orig: (f.len() - off) as u32,
                raw: self.ty == SOCK_RAW,
                partial: csum.is_some(),
                sll: sll[..].try_into().unwrap(),
            };
            let losing = i.drops != 0;
            if i.ring.as_mut().unwrap().store(&c, losing) {
                i.packets = i.packets.wrapping_add(1);
            } else {
                i.drops = i.drops.wrapping_add(1);
            }
            // Maybe a block that this one didn't fit in.
            if core::mem::take(&mut i.ring.as_mut().unwrap().fresh) {
                self.head.tell(DATA_READY);
            }
            return;
        }
        // packet_rcv: dropped once what is queued reaches the buffer (the
        // first frame always gets in).
        if i.queued >= i.rcvbuf {
            i.drops = i.drops.wrapping_add(1);
            return;
        }
        let charge = truesize(f.len());
        i.queued += charge;
        i.packets = i.packets.wrapping_add(1);
        i.rx.push_back(Frame {
            data: f[off..off + keep].to_vec(),
            orig: f.len() - off,
            ifindex,
            hatype,
            pkttype,
            proto: ethertype,
            src: f[6..12].try_into().unwrap(),
            csum,
            charge,
        });
        self.head.tell(DATA_READY);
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

impl PacketSocket {
    /// Room for a frame of `len` (packet_rcv_has_room): normal while more
    /// than a quarter of the buffer is free.
    fn room(&self, len: usize) -> Room {
        let i = self.inner.lock();
        if i.ring.is_some() {
            return Room::Normal;
        }
        let used = i.queued + truesize(len);
        match i.rcvbuf.checked_sub(used) {
            Some(a) if a > i.rcvbuf / 4 => Room::Normal,
            Some(a) if a > 0 => Room::Low,
            _ => Room::None,
        }
    }

    /// PACKET_FANOUT: join (or create) group `id` of this namespace.
    fn join(&self, v: &[u8]) -> KResult<()> {
        // An int, or struct fanout_args.
        if v.len() != 4 && v.len() != 8 {
            return Err(EINVAL);
        }
        let mut a = [0u8; 8];
        let n = v.len().min(8);
        a[..n].copy_from_slice(&v[..n]);
        let mut id = u16::from_le_bytes([a[0], a[1]]);
        let ty = a[2];
        let mut flags = a[3];
        let max = u32::from_le_bytes(a[4..8].try_into().unwrap());
        let rollover = ty == FANOUT_ROLLOVER || flags & FANOUT_FLAG_ROLLOVER != 0;
        if ty > FANOUT_EBPF || ty == FANOUT_ROLLOVER && flags & FANOUT_FLAG_ROLLOVER != 0 {
            return Err(EINVAL);
        }
        if max > FANOUT_MAX {
            return Err(EINVAL);
        }
        let me = ALL
            .lock()
            .iter()
            .find(|w| core::ptr::eq(w.as_ptr(), self))
            .cloned()
            .ok_or(EINVAL)?;
        let mut groups = GROUPS.lock();
        let (proto, ifindex) = {
            let i = self.inner.lock();
            if i.fanout.is_some() {
                return Err(EALREADY);
            }
            (i.proto, i.ifindex)
        };
        let ns = self.ns.id;
        if flags & FANOUT_FLAG_UNIQUEID != 0 {
            if id != 0 {
                return Err(EINVAL);
            }
            let mut next = NEXT_ID.lock();
            let start = *next;
            loop {
                let c = *next;
                *next = next.wrapping_add(1);
                if !groups.iter().any(|g| {
                    let g = g.lock();
                    g.ns == ns && g.id == c
                }) {
                    id = c;
                    break;
                }
                if *next == start {
                    return Err(ENOMEM);
                }
            }
            flags &= !FANOUT_FLAG_UNIQUEID;
        }
        let found = groups
            .iter()
            .find(|g| {
                let g = g.lock();
                g.ns == ns && g.id == id
            })
            .cloned();
        if let Some(g) = &found {
            let g = g.lock();
            if g.flags != flags || max != 0 && max != g.max {
                return Err(EINVAL);
            }
        }
        let g = found.clone().unwrap_or_else(|| {
            Arc::new(SpinLock::new(Group {
                id,
                ns,
                ty,
                flags,
                max: if max == 0 { FANOUT_DEF_MAX } else { max },
                proto,
                ifindex,
                members: Vec::new(),
                rr: 0,
                prog: None,
            }))
        });
        {
            let mut gl = g.lock();
            let running = proto != 0;
            if !running || gl.ty != ty || gl.proto != proto || gl.ifindex != ifindex {
                return Err(EINVAL);
            }
            if gl.members.len() as u32 >= gl.max {
                return Err(ENOSPC);
            }
            gl.members.push(me);
        }
        if found.is_none() {
            groups.push(g.clone());
        }
        let mut i = self.inner.lock();
        i.fanout = Some(g);
        if rollover {
            i.rollover = Some(Rollover::default());
        }
        Ok(())
    }

    /// PACKET_FANOUT_DATA: the group's program (CBPF, EBPF groups only).
    fn fanout_data(&self, v: &[u8]) -> KResult<()> {
        let g = self.inner.lock().fanout.clone().ok_or(EINVAL)?;
        let ty = g.lock().ty;
        match ty {
            FANOUT_CBPF => {
                if self.filter.locked() {
                    return Err(EPERM);
                }
                let p = super::filter::load_fprog(v)?;
                g.lock().prog = Some(p);
                Ok(())
            }
            FANOUT_EBPF => {
                if self.filter.locked() {
                    return Err(EPERM);
                }
                if v.len() != 4 {
                    return Err(EINVAL);
                }
                let fd = i32::from_le_bytes(v[..4].try_into().unwrap());
                crate::syscall::fs::file(fd)?;
                Err(EINVAL)
            }
            _ => Err(EINVAL),
        }
    }
}

/// A struct packet_mreq and how often it was added.
struct Member {
    ifindex: u32,
    ty: u16,
    addr: Vec<u8>,
    count: u32,
}

impl Member {
    fn tell(&self, ns: &NetNs, on: bool) {
        match self.ty {
            1 => ns.want_all(self.ifindex, super::IFF_PROMISC, on),
            2 => ns.want_all(self.ifindex, super::IFF_ALLMULTI, on),
            // Every frame is received anyway.
            _ => {}
        }
    }
}

impl PacketSocket {
    /// PACKET_ADD_MEMBERSHIP and PACKET_DROP_MEMBERSHIP (packet_mc_add,
    /// packet_mc_drop).
    fn member(&self, v: &[u8], add: bool) -> KResult<()> {
        let b = v.get(..16).ok_or(EINVAL)?;
        let ifindex = u32::from_le_bytes(b[..4].try_into().unwrap());
        let word = |i| u16::from_le_bytes([b[i], b[i + 1]]);
        let (ty, len) = (word(4), word(6) as usize);
        // At most a packet_mreq_max.
        let addr = v[..v.len().min(40)].get(8..8 + len).ok_or(EINVAL)?;
        if add {
            self.link(ifindex).ok_or(ENODEV)?;
            if len > 6 {
                return Err(EINVAL);
            }
        }
        // Held throughout, so that the counts agree.
        let mut ms = self.members.lock();
        let same = |m: &Member| m.ifindex == ifindex && m.ty == ty && m.addr == addr;
        let at = ms.iter().position(same);
        match (at, add) {
            (Some(k), true) => ms[k].count += 1,
            (None, true) => {
                // PACKET_MR_MULTICAST and PACKET_MR_UNICAST.
                if matches!(ty, 0 | 3) && len != 6 {
                    return Err(EINVAL);
                }
                let m = Member {
                    ifindex,
                    ty,
                    addr: addr.to_vec(),
                    count: 1,
                };
                m.tell(&self.ns, true);
                ms.push(m);
            }
            (Some(k), false) if ms[k].count > 1 => ms[k].count -= 1,
            (Some(k), false) => ms.remove(k).tell(&self.ns, false),
            (None, false) => {}
        }
        Ok(())
    }
}

impl PacketSocket {
    /// A classic filter's instructions (sock_diag_put_filterinfo): none for
    /// an eBPF one.
    pub fn diag_filter(&self) -> Option<Vec<u8>> {
        match self.filter.getsockopt(26, u32::MAX)? {
            Ok((v, _)) if !v.is_empty() => Some(v),
            _ => None,
        }
    }

    /// (type, protocol, inode) for packet_diag_msg.
    pub fn diag_head(&self) -> (u8, u16, u64) {
        (self.ty as u8, self.inner.lock().proto, self.ino)
    }

    /// sk_diag_fill's attributes asked for by `show` (PACKET_SHOW_*), but
    /// MEMINFO and FILTER, which sock_diag adds.
    pub fn diag_attrs(&self, show: u32, b: &mut Vec<u8>) {
        use super::netlink::attr;
        let i = self.inner.lock();
        let (proto, ifindex) = (i.proto, i.ifindex);
        drop(i);
        let running = show & 1 != 0 && self.running(proto, ifindex);
        let i = self.inner.lock();
        if show & 1 != 0 {
            // PDI_RUNNING, _AUXDATA, _ORIGDEV, _VNETHDR, _LOSS.
            let flags = running as u32
                | (i.auxdata as u32) << 1
                | (i.origdev as u32) << 2
                | ((i.vnet_hdr_sz != 0) as u32) << 3
                | ((i.loss != 0) as u32) << 4;
            let info = [
                i.ifindex,
                i.version as u32,
                i.reserve as u32,
                i.copy_thresh as u32,
                i.timestamp as u32,
                flags,
            ];
            let v: Vec<u8> = info.iter().flat_map(|x| x.to_le_bytes()).collect();
            attr(b, 0, &v); // PACKET_DIAG_INFO
            attr(b, 5, &crate::userns::munge(self.uid, false).to_le_bytes()); // PACKET_DIAG_UID
        }
        let fanout = i.fanout.as_ref().map(|g| {
            let g = g.lock();
            g.id as u32 | (g.ty as u32) << 16 | (g.flags as u32) << 24
        });
        let ring = i.ring.as_ref().map(|r| r.diag());
        drop(i);
        if show & 2 != 0 {
            // The newest first, as Linux's list.
            let mut v = Vec::new();
            for m in self.members.lock().iter().rev() {
                v.extend_from_slice(&m.ifindex.to_le_bytes());
                v.extend_from_slice(&m.count.to_le_bytes());
                v.extend_from_slice(&m.ty.to_le_bytes());
                v.extend_from_slice(&(m.addr.len() as u16).to_le_bytes());
                let mut a = [0u8; 32];
                a[..m.addr.len().min(32)].copy_from_slice(&m.addr[..m.addr.len().min(32)]);
                v.extend_from_slice(&a);
            }
            attr(b, 1, &v); // PACKET_DIAG_MCLIST
        }
        if show & 4 != 0
            && let Some(r) = ring
        {
            let v: Vec<u8> = r.iter().flat_map(|x| x.to_le_bytes()).collect();
            attr(b, 2, &v); // PACKET_DIAG_RX_RING; no TX ring here
        }
        if show & 8 != 0
            && let Some(f) = fanout
        {
            attr(b, 4, &f.to_le_bytes()); // PACKET_DIAG_FANOUT
        }
    }
}

impl Drop for PacketSocket {
    fn drop(&mut self) {
        let Some(g) = self.inner.get_mut().fanout.take() else {
            return;
        };
        let mut groups = GROUPS.lock();
        let empty = {
            let mut gl = g.lock();
            let me = self as *const PacketSocket;
            if let Some(k) = gl
                .members
                .iter()
                .position(|w| core::ptr::eq(w.as_ptr(), me))
            {
                gl.members.swap_remove(k);
            }
            gl.members.is_empty()
        };
        if empty {
            groups.retain(|x| !Arc::ptr_eq(x, &g));
        }
    }
}

/// A flow hash of the frame's addresses, protocol and ports.
fn flow_hash(f: &[u8]) -> u32 {
    let n = &f[ETH_HLEN..];
    let key: &[u8] = match u16::from_be_bytes([f[12], f[13]]) {
        0x0800 if n.len() >= 20 => {
            let ihl = (n[0] & 15) as usize * 4;
            let mut k = n[12..20].to_vec();
            k.push(n[9]);
            if matches!(n[9], 6 | 17) && n.len() >= ihl + 4 {
                k.extend_from_slice(&n[ihl..ihl + 4]);
            }
            return fnv(&k);
        }
        0x86dd if n.len() >= 40 => {
            let mut k = n[8..40].to_vec();
            k.push(n[6]);
            if matches!(n[6], 6 | 17) && n.len() >= 44 {
                k.extend_from_slice(&n[40..44]);
            }
            return fnv(&k);
        }
        _ => n,
    };
    fnv(key)
}

fn fnv(b: &[u8]) -> u32 {
    b.iter().fold(0x811c_9dc5u32, |h, &x| {
        (h ^ x as u32).wrapping_mul(0x0100_0193)
    })
}

/// Pick a member for a frame (fanout_demux_rollover): from the last
/// rollover target on, the first with normal room other than the one
/// tried (`try_self`); `idx` itself when none.
fn rollover(m: &[Arc<PacketSocket>], idx: usize, try_self: bool, len: usize) -> usize {
    let num = m.len();
    let po = &m[idx];
    let mut room = Room::None;
    if try_self {
        room = po.room(len);
        if room != Room::None {
            return idx;
        }
    }
    let j = po
        .inner
        .lock()
        .rollover
        .as_ref()
        .map_or(0, |r| r.sock)
        .min(num - 1);
    let mut i = j;
    loop {
        if !(try_self && i == idx) && m[i].room(len) == Room::Normal {
            if let Some(r) = po.inner.lock().rollover.as_mut() {
                if i != j {
                    r.sock = i;
                }
                r.num += 1;
                if room == Room::Low {
                    r.huge += 1;
                }
            }
            return i;
        }
        i += 1;
        if i == num {
            i = 0;
        }
        if i == j {
            break;
        }
    }
    if let Some(r) = po.inner.lock().rollover.as_mut() {
        r.failed += 1;
    }
    idx
}

/// Deliver a frame to one member of group `g`.
fn fanout_rcv(
    g: &Arc<SpinLock<Group>>,
    f: &[u8],
    ifindex: u32,
    pkttype: u8,
    csum: Option<(u16, u16)>,
) {
    let ethertype = u16::from_be_bytes([f[12], f[13]]);
    let (members, idx, flags) = {
        let mut gl = g.lock();
        if gl.ifindex != 0 && gl.ifindex != ifindex
            || gl.proto != ETH_P_ALL && gl.proto != ethertype
            || pkttype == PACKET_OUTGOING
                && (gl.proto != ETH_P_ALL || gl.flags & FANOUT_FLAG_IGNORE_OUTGOING != 0)
        {
            return;
        }
        let m: Vec<Arc<PacketSocket>> = gl.members.iter().filter_map(Weak::upgrade).collect();
        if m.is_empty() {
            return;
        }
        let num = m.len() as u32;
        let idx = match gl.ty {
            FANOUT_HASH => flow_hash(f) % num,
            FANOUT_LB => {
                gl.rr = gl.rr.wrapping_add(1);
                gl.rr % num
            }
            FANOUT_CPU => crate::smp::cpu_id() % num,
            FANOUT_RND => crate::dev::random_u64() as u32 % num,
            FANOUT_CBPF => gl.prog.as_ref().map_or(0, |p| {
                // packet_rcv_fanout: skb->data is the network header for
                // received frames, the MAC header for outgoing taps.
                let pk = Packet {
                    data: if pkttype == PACKET_OUTGOING {
                        f
                    } else {
                        &f[ETH_HLEN..]
                    },
                    net: &f[ETH_HLEN..],
                    protocol: ethertype,
                    dev: Some((
                        ifindex,
                        if ifindex == 1 {
                            ARPHRD_LOOPBACK
                        } else {
                            ARPHRD_ETHER
                        },
                    )),
                };
                super::filter::run_prog(p, &pk) % num
            }),
            // QM (queue 0), ROLLOVER (from the first), EBPF (no program).
            _ => 0,
        } as usize;
        (m, idx, (gl.ty, gl.flags))
    };
    let len = f.len();
    let idx = if flags.0 == FANOUT_ROLLOVER {
        rollover(&members, idx, false, len)
    } else if flags.1 & FANOUT_FLAG_ROLLOVER != 0 {
        rollover(&members, idx, true, len)
    } else {
        idx
    };
    members[idx].offer(f, ifindex, pkttype, csum);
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
        proto => proto != 0x0806,
    }
}

/// The virtio_net_hdr for a received frame (virtio_net_hdr_from_skb): a
/// checksum left to do is marked with where it goes; GSO is never used.
/// Zero-padded to the mergeable size.
fn vnet_rx(csum: Option<(u16, u16)>) -> [u8; VNET_HDR_MRG] {
    let mut h = [0u8; VNET_HDR_MRG];
    if let Some((start, off)) = csum {
        h[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM;
        h[6..8].copy_from_slice(&start.to_le_bytes());
        h[8..10].copy_from_slice(&off.to_le_bytes());
    }
    h
}

/// A frame sent with a virtio_net_hdr of `sz` bytes before it
/// (packet_snd_vnet_parse, virtio_net_hdr_to_skb): the header goes, and a
/// checksum it asks for is done here, as skb_checksum_help would; the
/// frame stays marked with where it was. GSO isn't supported.
fn vnet_tx(buf: &[u8], sz: usize) -> KResult<(Vec<u8>, Option<(u16, u16)>)> {
    if buf.len() < sz {
        return Err(EINVAL);
    }
    let (h, data) = buf.split_at(sz);
    let le = |o: usize| u16::from_le_bytes([h[o], h[o + 1]]) as usize;
    let (needs, gso, mut hdr_len) = (h[0] & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0, h[1], le(2));
    let (start, off) = (le(6), le(8));
    if needs {
        hdr_len = hdr_len.max(start + off + 2);
    }
    if hdr_len > data.len() || gso != 0 {
        return Err(EINVAL);
    }
    let mut f = data.to_vec();
    if !needs {
        return Ok((f, None));
    }
    // The transport header comes after an IPv4 header at least.
    if start < 20 || start + off + 2 > f.len() {
        return Err(EINVAL);
    }
    // The field holds the pseudo-header's sum.
    let mut sum: u32 = 0;
    let (words, rest) = f[start..].as_chunks::<2>();
    for w in words {
        sum += u16::from_be_bytes(*w) as u32;
    }
    if let [b] = rest {
        sum += (*b as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    // CSUM_MANGLED_0: a sum of zero is sent as all ones.
    let x = match !(sum as u16) {
        0 => 0xffff,
        x => x,
    };
    f[start + off..start + off + 2].copy_from_slice(&x.to_be_bytes());
    Ok((f, Some((start as u16, off as u16))))
}

/// TCP or UDP over loopback: checksum offloaded (CHECKSUM_PARTIAL), with
/// where it goes.
fn lo_csum(f: &[u8]) -> Option<(u16, u16)> {
    let (start, proto) = match u16::from_be_bytes([f[12], f[13]]) {
        0x0800 if f.len() > ETH_HLEN + 9 && f[ETH_HLEN] & 15 >= 5 => {
            (ETH_HLEN + (f[ETH_HLEN] & 15) as usize * 4, f[ETH_HLEN + 9])
        }
        0x86dd if f.len() > ETH_HLEN + 6 => (ETH_HLEN + 40, f[ETH_HLEN + 6]),
        _ => return None,
    };
    match proto {
        6 => Some((start as u16, 16)),
        17 => Some((start as u16, 6)),
        _ => None,
    }
}

/// A frame on namespace `ns`'s link: `lo` (loopback traffic), else the NIC;
/// `out` when being sent.
pub fn tap(ns: u64, frame: &[u8], lo: bool, out: bool, own_mac: [u8; 6]) {
    tap_csum(ns, frame, lo, out, own_mac, Csum::Proto)
}

/// `tap` of a frame whose checksum state is known (`Sent::csum`).
pub fn tap_csum(ns: u64, frame: &[u8], lo: bool, out: bool, own_mac: [u8; 6], csum: Csum) {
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
    let given = match csum {
        Csum::At(a, b) => Some((a, b)),
        _ => None,
    };
    let (ifindex, pkttype, partial) = if lo {
        f[..12].fill(0);
        let t = if out { PACKET_OUTGOING } else { PACKET_HOST };
        (
            1,
            t,
            if csum == Csum::Proto {
                lo_csum(&f)
            } else {
                given
            },
        )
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
        (2, t, given)
    };
    let mut groups: Vec<Arc<SpinLock<Group>>> = Vec::new();
    for s in socks {
        let g = s.inner.lock().fanout.clone();
        match g {
            Some(g) => {
                if !groups.iter().any(|x| Arc::ptr_eq(x, &g)) {
                    groups.push(g);
                }
            }
            None => s.offer(&f, ifindex, pkttype, partial),
        }
    }
    for g in &groups {
        fanout_rcv(g, &f, ifindex, pkttype, partial);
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
    /// packet_ioctl. Frames are sent at once, so none are queued.
    fn queue_ioctl(&self, cmd: u32) -> KResult<usize> {
        match cmd {
            SIOCINQ => Ok(next_len(self)),
            SIOCOUTQ => Ok(0),
            _ => Err(ENOTTY),
        }
    }
    fn timeouts(&self) -> &super::timeout::Timeouts {
        &self.timeouts
    }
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
        if i.fanout.is_some() {
            return Err(EINVAL);
        }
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
        let whole = buf.len();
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
        let vnet = self.inner.lock().vnet_hdr_sz;
        let fixed;
        let (buf, given) = if vnet == 0 {
            (buf, None)
        } else {
            fixed = vnet_tx(buf, vnet)?;
            (&fixed.0[..], fixed.1)
        };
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
        // lo gives back the room first (skb_orphan).
        self.head.tell(POLL_SEND);
        // packet_snd: CHECKSUM_NONE, but for a checksum the header left to do.
        let csum = given.map_or(Csum::Done, |(a, b)| Csum::At(a, b));
        self.ns.with(|s| s.dev.send_frame(frame, lo, martian, csum));
        self.sending.fetch_sub(1, Ordering::SeqCst);
        Ok(whole)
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
        let nb = nb || flags & MSG_DONTWAIT != 0;
        let take = || {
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
                    i.queued -= f.charge;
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
            None => wait(self.timeouts.recv.deadline(), take)?,
        };
        if flags & MSG_PEEK == 0 {
            self.timeouts.received(crate::arch::time::realtime_ns());
        }
        // packet_rcv_vnet: the frame is taken all the same.
        let vnet = self.inner.lock().vnet_hdr_sz;
        if buf.len() < vnet {
            return Err(EINVAL);
        }
        let (head, buf) = buf.split_at_mut(vnet);
        if vnet != 0 {
            head.copy_from_slice(&vnet_rx(f.csum)[..vnet]);
        }
        let n = f.data.len().min(buf.len());
        buf[..n].copy_from_slice(&f.data[..n]);
        let mf = if f.data.len() > buf.len() {
            MSG_TRUNC
        } else {
            0
        };
        let r = vnet
            + if flags & MSG_TRUNC != 0 {
                f.data.len()
            } else {
                n
            };
        let addr = self.sll(f.ifindex, f.proto, f.hatype, f.pkttype, Some(f.src));
        let mut anc = Ancillary::default();
        if aux {
            // struct tpacket_auxdata.
            let mut a = Vec::with_capacity(20);
            let status = TP_STATUS_USER
                | if f.csum.is_some() {
                    TP_STATUS_CSUMNOTREADY
                } else {
                    0
                };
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
            // SO_RCVBUF: doubled for overhead; capped by `sockopt::set`.
            (1, 8) => {
                // An unsigned value: negative ones are huge (rmem_max).
                let x = iv.ok_or(EINVAL)? as u32 as usize;
                i.rcvbuf = (x * 2).max(MIN_RCVBUF);
            }
            (SOL_PACKET, PACKET_FANOUT) => {
                drop(i);
                return self.join(v);
            }
            (SOL_PACKET, PACKET_FANOUT_DATA) => {
                drop(i);
                return self.fanout_data(v);
            }
            (1, _) => {}
            (SOL_PACKET, PACKET_ADD_MEMBERSHIP | PACKET_DROP_MEMBERSHIP) => {
                drop(i);
                return self.member(v, name == PACKET_ADD_MEMBERSHIP);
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
            (SOL_PACKET, PACKET_RX_RING)
                if i.vnet_hdr_sz != 0 && i.version == super::tpacket::TPACKET_V3 =>
            {
                return Err(EINVAL);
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
            // A tpacket_req (V1, V2) or tpacket_req3 must fit; there is no
            // transmit ring yet.
            (SOL_PACKET, PACKET_TX_RING) => {
                let need = if i.version == super::tpacket::TPACKET_V3 {
                    28
                } else {
                    16
                };
                return Err(if v.len() < need { EINVAL } else { ENOPROTOOPT });
            }
            (SOL_PACKET, PACKET_COPY_THRESH | PACKET_TX_HAS_OFF | PACKET_QDISC_BYPASS) => {
                if v.len() != 4 {
                    return Err(EINVAL);
                }
                let x = iv.unwrap();
                match name {
                    PACKET_COPY_THRESH => i.copy_thresh = x,
                    // Not changed once a ring is set.
                    PACKET_TX_HAS_OFF if i.ring.is_none() => i.tx_has_off = x != 0,
                    PACKET_TX_HAS_OFF => {}
                    _ => i.qdisc_bypass = x != 0,
                }
            }
            (SOL_PACKET, PACKET_VNET_HDR | PACKET_VNET_HDR_SZ) => {
                if self.ty != SOCK_RAW {
                    return Err(EINVAL);
                }
                let x = iv.ok_or(EINVAL)?;
                let sz = if name == PACKET_VNET_HDR_SZ {
                    match x as usize {
                        0 | VNET_HDR | VNET_HDR_MRG => x as usize,
                        _ => return Err(EINVAL),
                    }
                } else if x != 0 {
                    VNET_HDR
                } else {
                    0
                };
                if i.ring.is_some() {
                    return Err(EBUSY);
                }
                i.vnet_hdr_sz = sz;
            }
            _ => return Err(ENOPROTOOPT),
        }
        Ok(())
    }
    fn getsockopt(&self, level: i32, name: i32) -> KResult<Vec<u8>> {
        let mut i = self.inner.lock();
        Ok(match (level, name) {
            (1, 3) => int_opt(self.ty as i32), // SO_TYPE
            (1, 4) => int_opt(0),              // SO_ERROR
            (1, 7) => int_opt(RCVBUF as i32),
            (1, 8) => int_opt(i.rcvbuf as i32),
            (SOL_PACKET, PACKET_FANOUT) => int_opt(i.fanout.as_ref().map_or(0, |g| {
                let g = g.lock();
                g.id as i32 | (g.ty as i32) << 16 | (g.flags as i32) << 24
            })),
            (SOL_PACKET, PACKET_ROLLOVER_STATS) => {
                let r = i.rollover.as_ref().ok_or(EINVAL)?;
                let mut v = r.num.to_le_bytes().to_vec();
                v.extend_from_slice(&r.huge.to_le_bytes());
                v.extend_from_slice(&r.failed.to_le_bytes());
                v
            }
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
            (SOL_PACKET, PACKET_COPY_THRESH) => int_opt(i.copy_thresh),
            (SOL_PACKET, PACKET_VNET_HDR) => int_opt((i.vnet_hdr_sz != 0) as i32),
            (SOL_PACKET, PACKET_VNET_HDR_SZ) => int_opt(i.vnet_hdr_sz as i32),
            (SOL_PACKET, PACKET_TX_HAS_OFF) => int_opt(i.tx_has_off as i32),
            (SOL_PACKET, PACKET_QDISC_BYPASS) => int_opt(i.qdisc_bypass as i32),
            (SOL_PACKET, PACKET_HDRLEN) => return Err(EINVAL),
            _ => return Err(ENOPROTOOPT),
        })
    }
    fn filter(&self) -> Option<&SockFilter> {
        Some(&self.filter)
    }
}

impl Node for PacketSocket {
    /// Its memberships end with the last close, not in `drop`, which may run
    /// in `tap` with the stack locked. The newest first (packet_flush_mclist).
    fn release(&self) {
        let ms = core::mem::take(&mut *self.members.lock());
        for m in ms.iter().rev() {
            m.tell(&self.ns, false);
        }
    }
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
    fn poll_heads(&self, f: &mut dyn FnMut(&PollHead)) {
        f(&self.head);
    }
    fn poll(&self) -> u16 {
        let mut ev = POLL_SEND;
        let i = self.inner.lock();
        let ready = match &i.ring {
            Some(r) => r.readable(),
            None => !i.rx.is_empty(),
        };
        if ready {
            ev |= POLL_READ;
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
    fn get_page(&self, idx: u64) -> KResult<crate::mm::frame::Page> {
        let i = self.inner.lock();
        let p = i.ring.as_ref().and_then(|r| r.page(idx)).ok_or(EINVAL)?;
        Ok(crate::mm::frame::Page::of(p))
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
            if r.retire(now) {
                r.fresh = false;
                s.head.tell(DATA_READY);
                woke = true;
            }
        }
    }
    drop(all);
    if woke {
        super::wake();
    }
}
