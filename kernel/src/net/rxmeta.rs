//! IP header fields of received UDP datagrams that smoltcp does not keep:
//! TTL (hop limit) and TOS (traffic class), for IP_RECVTTL, IP_RECVTOS,
//! IPV6_RECVHOPLIMIT and IPV6_RECVTCLASS. Noted by packet id as frames
//! arrive; smoltcp hands the id back with a datagram it queued, so a note
//! goes only with its own datagram.
use crate::sync::SpinLock;
use alloc::collections::VecDeque;
use core::sync::atomic::{AtomicU32, Ordering};

/// The sending socket's SO_MARK and SO_PRIORITY, which a datagram keeps
/// through loopback (0 from the wire).
#[derive(Clone, Copy, Default)]
pub struct Sent {
    pub mark: u32,
    pub prio: u32,
    /// `PacketMeta::train`.
    pub train: (u32, u16),
    /// A packet socket's frame: its checksum state (`packet::tap`).
    pub csum: Csum,
}

/// Where a frame's checksum stands, as a packet socket sees it.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Csum {
    /// Of the stack: loopback TCP and UDP are partial (`packet::tap`).
    #[default]
    Proto,
    /// Done (CHECKSUM_NONE).
    Done,
    /// Left to do at (start, offset) from the link header, as a
    /// virtio_net_hdr asked (CHECKSUM_PARTIAL).
    At(u16, u16),
}

/// What is known of a received datagram.
#[derive(Clone, Copy)]
pub struct Note {
    pub ttl: u8,
    pub tos: u8,
    /// IPv6: the header's traffic class and flow label, as it is in the
    /// packet (IPV6_FLOWINFO).
    pub flow: [u8; 4],
    /// It arrived through lo for an address lo doesn't own.
    pub via_lo: bool,
    pub sent: Sent,
    /// Peeked at (kept for empty ones, which SO_PEEK_OFF can't tell).
    pub peeked: bool,
}

/// Recent notes, oldest first, by packet id. Notes of datagrams
/// no socket took, or that wait unread past MAX newer ones, age out.
static RECENT: SpinLock<VecDeque<(u32, Note)>> = SpinLock::new(VecDeque::new());
const MAX: usize = 4096;
/// Packet ids; 0 is "none" (frames that carry no UDP datagram). 31 bits:
/// on the way out, bit 31 marks TOS values to set (`tos_meta`).
static NEXT: AtomicU32 = AtomicU32::new(1);

/// The packet id for a received Ethernet frame: noted if it carries a
/// whole UDP datagram, else 0.
/// `via_lo`: it was sent out through lo for a destination lo doesn't own
/// (IP_PKTINFO's interface), so it arrives on lo.
pub fn record(f: &[u8], via_lo: bool, sent: Sent) -> u32 {
    let be16 = |b: &[u8]| u16::from_be_bytes([b[0], b[1]]);
    if f.len() < 14 {
        return 0;
    }
    let ip = &f[14..];
    let mut flow = [0u8; 4];
    let (ttl, tos) = match be16(&f[12..14]) {
        // Fragments are reassembled by smoltcp: not noted.
        0x0800
            if ip.len() >= 20
                && ip[0] >> 4 == 4
                && ip[9] == 17
                && be16(&ip[6..8]) & 0x3fff == 0 =>
        {
            (ip[8], ip[1])
        }
        0x86dd if ip.len() >= 48 && ip[0] >> 4 == 6 && ip[6] == 17 => {
            flow = [ip[0] & 0x0f, ip[1], ip[2], ip[3]];
            (ip[7], (ip[0] << 4) | (ip[1] >> 4))
        }
        _ => return 0,
    };
    let id = match NEXT.fetch_add(1, Ordering::Relaxed) & !TOS_MARK {
        0 => NEXT.fetch_add(1, Ordering::Relaxed) & !TOS_MARK,
        i => i,
    };
    let mut q = RECENT.lock();
    if q.len() >= MAX {
        q.pop_front();
    }
    let n = Note {
        ttl,
        tos,
        flow,
        via_lo,
        sent,
        peeked: false,
    };
    q.push_back((id, n));
    id
}

/// Packet `id` was peeked at.
pub fn peeked(id: u32) {
    if let Some(e) = RECENT.lock().iter_mut().find(|e| id != 0 && e.0 == id) {
        e.1.peeked = true;
    }
}

/// The note for packet `id`, removed unless `peek`.
pub fn take(id: u32, peek: bool) -> Option<Note> {
    if id == 0 {
        return None;
    }
    let mut q = RECENT.lock();
    let i = q.iter().position(|e| e.0 == id)?;
    let r = q[i].1;
    if !peek {
        q.remove(i);
    }
    Some(r)
}

const TOS_MARK: u32 = 1 << 31;
const TTL_SET: u32 = 1 << 24;
const VIA_LO: u32 = 1 << 25;

/// Packet metadata for packets sent with TOS `tos4` if IPv4, traffic
/// class `tos6` if IPv6 (a dual-stack listener's SYN-ACK can be either):
/// smoltcp emits 0, and hands the id with the packet to the driver
/// (`TxToken::set_meta`; for IPv6, and TCP, through third_party/smoltcp's
/// changes), which sets the one for the packet's family.
pub fn tos_meta(tos4: u8, tos6: u8) -> smoltcp::phy::PacketMeta {
    send_meta(tos4, tos6, None)
}

/// For a raw or ping socket's `packet`, whose own TOS goes out.
pub fn raw_meta(packet: &[u8], f: &super::rules::Flow, sent: Sent) -> smoltcp::phy::PacketMeta {
    let tos = match packet {
        [a, tos, ..] if a >> 4 == 4 => *tos,
        [a, b, ..] => a << 4 | b >> 4,
        _ => 0,
    };
    let mut m = tos_meta(tos, tos);
    (m.mark, m.priority, m.flow) = (sent.mark, sent.prio, f.meta());
    m
}

/// As `tos_meta`, and the TTL (hop limit) `ttl` if given: a datagram's
/// own (IP_TTL / IPV6_HOPLIMIT control messages, or the socket's when
/// it was sent), which smoltcp would take from the socket when it goes
/// out (and can't be 0).
pub fn send_meta(tos4: u8, tos6: u8, ttl: Option<u8>) -> smoltcp::phy::PacketMeta {
    send_meta_via(tos4, tos6, ttl, false)
}

/// As `send_meta`; `via_lo`: the datagram goes out through lo to an
/// address another interface owns (IP_PKTINFO), so it arrives on lo.
pub fn send_meta_via(
    tos4: u8,
    tos6: u8,
    ttl: Option<u8>,
    via_lo: bool,
) -> smoltcp::phy::PacketMeta {
    let mut m = smoltcp::phy::PacketMeta::default();
    if tos4 != 0 || tos6 != 0 || ttl.is_some() || via_lo {
        m.id = TOS_MARK | (tos6 as u32) << 8 | tos4 as u32;
        if let Some(t) = ttl {
            m.id |= TTL_SET | (t as u32) << 16;
        }
        if via_lo {
            m.id |= VIA_LO;
        }
    }
    m
}

/// What `send_meta_via` put in a packet's id: the IPv4 TOS, IPv6 class,
/// TTL and whether it goes through lo.
pub fn meta_fields(id: u32) -> Option<(u8, u8, Option<u8>, bool)> {
    (id & TOS_MARK != 0).then_some((
        id as u8,
        (id >> 8) as u8,
        (id & TTL_SET != 0).then_some((id >> 16) as u8),
        id & VIA_LO != 0,
    ))
}

/// Set the TOS (IPv4, with the header checksum) or traffic class (IPv6)
/// of Ethernet frame `f`, and its TTL / hop limit if `ttl` is given.
pub fn set_fields(f: &mut [u8], tos: u8, ttl: Option<u8>) {
    const ETH: usize = 14;
    if f.len() < ETH + 20 {
        return;
    }
    match [f[12], f[13]] {
        [0x08, 0x00] if f[ETH] >> 4 == 4 => {
            let hl = ((f[ETH] & 0xf) as usize) * 4;
            if hl < 20 || f.len() < ETH + hl {
                return;
            }
            f[ETH + 1] = tos;
            if let Some(t) = ttl {
                f[ETH + 8] = t;
            }
            f[ETH + 10..ETH + 12].fill(0);
            let mut sum = 0u32;
            for w in f[ETH..ETH + hl].chunks(2) {
                sum += u16::from_be_bytes([w[0], w[1]]) as u32;
            }
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            f[ETH + 10..ETH + 12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        }
        [0x86, 0xdd] if f.len() >= ETH + 40 && f[ETH] >> 4 == 6 => {
            f[ETH] = 0x60 | tos >> 4;
            f[ETH + 1] = (tos << 4) | (f[ETH + 1] & 0x0f);
            if let Some(t) = ttl {
                f[ETH + 7] = t;
            }
        }
        _ => {}
    }
}
