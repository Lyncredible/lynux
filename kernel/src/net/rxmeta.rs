//! IP header fields of received UDP datagrams that smoltcp does not keep:
//! TTL (hop limit) and TOS (traffic class), for IP_RECVTTL, IP_RECVTOS,
//! IPV6_RECVHOPLIMIT and IPV6_RECVTCLASS. Noted by packet id as frames
//! arrive; smoltcp hands the id back with a datagram it queued, so a note
//! goes only with its own datagram.
use crate::sync::SpinLock;
use alloc::collections::VecDeque;
use core::sync::atomic::{AtomicU32, Ordering};

/// Recent notes, oldest first: (packet id, TTL, TOS). Notes of datagrams
/// no socket took, or that wait unread past MAX newer ones, age out.
static RECENT: SpinLock<VecDeque<(u32, u8, u8)>> = SpinLock::new(VecDeque::new());
const MAX: usize = 4096;
/// Packet ids; 0 is "none" (frames that carry no UDP datagram).
static NEXT: AtomicU32 = AtomicU32::new(1);

/// The packet id for a received Ethernet frame: noted if it carries a
/// whole UDP datagram, else 0.
pub fn record(f: &[u8]) -> u32 {
    let be16 = |b: &[u8]| u16::from_be_bytes([b[0], b[1]]);
    if f.len() < 14 {
        return 0;
    }
    let ip = &f[14..];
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
            (ip[7], (ip[0] << 4) | (ip[1] >> 4))
        }
        _ => return 0,
    };
    let id = match NEXT.fetch_add(1, Ordering::Relaxed) {
        0 => NEXT.fetch_add(1, Ordering::Relaxed),
        i => i,
    };
    let mut q = RECENT.lock();
    if q.len() >= MAX {
        q.pop_front();
    }
    q.push_back((id, ttl, tos));
    id
}

/// The (TTL, TOS) noted for packet `id`, removed unless `peek`.
pub fn take(id: u32, peek: bool) -> Option<(u8, u8)> {
    if id == 0 {
        return None;
    }
    let mut q = RECENT.lock();
    let i = q.iter().position(|e| e.0 == id)?;
    let r = (q[i].1, q[i].2);
    if !peek {
        q.remove(i);
    }
    Some(r)
}
