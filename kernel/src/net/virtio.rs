//! Legacy (0.9.5) virtio-net driver over the PCI I/O BAR, polled.
use super::rxmeta::Sent;
use crate::arch::io::*;
use crate::mm::frame;
use crate::phys_to_virt;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{Ordering, fence};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::time::Instant;
use smoltcp::wire::IpAddress;

const REG_DEV_FEATURES: u16 = 0x00;
const REG_GUEST_FEATURES: u16 = 0x04;
const REG_QUEUE_PFN: u16 = 0x08;
const REG_QUEUE_SIZE: u16 = 0x0c;
const REG_QUEUE_SEL: u16 = 0x0e;
const REG_QUEUE_NOTIFY: u16 = 0x10;
const REG_STATUS: u16 = 0x12;
const REG_MAC: u16 = 0x14;

const F_MAC: u32 = 1 << 5;
const DESC_F_WRITE: u16 = 2;
const HDR: usize = 10; // virtio_net_hdr without MRG_RXBUF
const BUF: usize = 2048;

#[repr(C)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

struct Queue {
    io: u16,
    idx: u16,
    size: u16,
    base: *mut u8,
    used_off: usize,
    last_used: u16,
    bufs: u64, // physical base of size*BUF bytes
}

unsafe impl Send for Queue {}

impl Queue {
    fn new(io: u16, idx: u16) -> Option<Queue> {
        unsafe {
            outw(io + REG_QUEUE_SEL, idx);
            let size = inw(io + REG_QUEUE_SIZE);
            if size == 0 {
                return None;
            }
            let n = size as usize;
            let avail_end = 16 * n + 6 + 2 * n;
            let used_off = avail_end.next_multiple_of(4096);
            let total = used_off + (6 + 8 * n).next_multiple_of(4096);
            let pages = total / 4096;
            let pa = frame::alloc_contig(pages, 4096)?;
            core::ptr::write_bytes(phys_to_virt(pa), 0, total);
            let bufs = frame::alloc_contig(n * BUF / 4096, 4096)?;
            core::ptr::write_bytes(phys_to_virt(bufs), 0, n * BUF);
            outl(io + REG_QUEUE_PFN, (pa / 4096) as u32);
            Some(Queue {
                io,
                idx,
                size,
                base: phys_to_virt(pa),
                used_off,
                last_used: 0,
                bufs,
            })
        }
    }
    fn desc(&self, i: u16) -> *mut Desc {
        unsafe { (self.base as *mut Desc).add(i as usize) }
    }
    fn avail_idx(&self) -> *mut u16 {
        unsafe { self.base.add(16 * self.size as usize + 2) as *mut u16 }
    }
    fn avail_ring(&self, i: u16) -> *mut u16 {
        unsafe {
            self.base
                .add(16 * self.size as usize + 4 + 2 * (i % self.size) as usize)
                as *mut u16
        }
    }
    fn used_idx(&self) -> u16 {
        unsafe { read_volatile(self.base.add(self.used_off + 2) as *const u16) }
    }
    fn used_elem(&self, i: u16) -> (u32, u32) {
        unsafe {
            let p = self
                .base
                .add(self.used_off + 4 + 8 * (i % self.size) as usize)
                as *const u32;
            (read_volatile(p), read_volatile(p.add(1)))
        }
    }
    fn buf(&self, i: u16) -> *mut u8 {
        phys_to_virt(self.bufs + i as u64 * BUF as u64)
    }
    /// Make descriptor `i` (covering its buffer, `len` bytes) available.
    fn push(&mut self, i: u16, len: u32, flags: u16) {
        unsafe {
            write_volatile(
                self.desc(i),
                Desc {
                    addr: self.bufs + i as u64 * BUF as u64,
                    len,
                    flags,
                    next: 0,
                },
            );
            let a = read_volatile(self.avail_idx());
            write_volatile(self.avail_ring(a), i);
            fence(Ordering::SeqCst);
            write_volatile(self.avail_idx(), a.wrapping_add(1));
            fence(Ordering::SeqCst);
        }
    }
    fn notify(&self) {
        unsafe { outw(self.io + REG_QUEUE_NOTIFY, self.idx) };
    }
    /// Next completed descriptor (id, written length).
    fn pop_used(&mut self) -> Option<(u16, u32)> {
        if self.used_idx() == self.last_used {
            return None;
        }
        fence(Ordering::SeqCst);
        let (id, len) = self.used_elem(self.last_used);
        self.last_used = self.last_used.wrapping_add(1);
        Some((id as u16, len))
    }
}

/// The NIC, or (no queues) a loopback-only device for a network namespace.
pub struct VirtioNet {
    pub mac: [u8; 6],
    rx: Option<Queue>,
    pub(super) tx: TxQueue,
}

pub struct TxQueue {
    reasm: Reasm6,
    /// TCP resets received: (remote address, remote port, local port).
    rsts: Vec<(IpAddress, u16, u16)>,
    /// IPv6 addresses other hosts say they have, since last taken.
    pub claims: Vec<core::net::Ipv6Addr>,
    /// Router advertisements, since last taken.
    pub adverts: Vec<Vec<u8>>,
    /// The addresses being checked for duplicates, whose claims count.
    pub checking: Vec<(core::net::Ipv6Addr, super::addrconf::Nonce)>,
    q: Option<Queue>,
    free: Vec<u16>,
    mac: [u8; 6],
    /// Frames addressed to ourselves, delivered back to the stack (loopback).
    pub looped: VecDeque<Vec<u8>>,
    /// Frames to groups and broadcast addresses for this host, as if heard on
    /// the interface.
    groups: VecDeque<(Vec<u8>, u32, Sent, Option<bool>)>,
    /// The frame to come is `PacketMeta::whole`.
    whole: bool,
    /// IPv4 addresses on the stack, besides 127.0.0.0/8.
    local: Vec<[u8; 4]>,
    /// IPv6 addresses on the stack.
    pub(super) local6: Vec<[u8; 16]>,
    /// The subnets' broadcast addresses.
    broadcast: Vec<core::net::Ipv4Addr>,
    pub stats: Arc<super::Stats>,
    /// The namespace it belongs to (packet socket taps).
    pub ns_id: u64,
    /// The TOS values and TTL for the frame being sent (`rxmeta::send_meta`).
    tos: Option<(u8, u8, Option<u8>, bool)>,
    /// The mark and priority of the frame being sent.
    sent: Sent,
    /// Looped frames pushed and taken so far, and by push number what the
    /// receiver is to know of them: sent through lo for an address lo
    /// doesn't own, their mark and priority.
    pushed: u64,
    popped: u64,
    notes: VecDeque<(u64, bool, Sent)>,
    /// Frames for neighbours that haven't answered yet, by `waiting_id`.
    waiting: alloc::collections::BTreeMap<u32, VecDeque<Vec<u8>>>,
    /// The size of all of them.
    held: usize,
    /// How much may wait for an IPv4 and an IPv6 neighbour (unres_qlen_bytes).
    pub unres: [usize; 2],
}

/// What a frame that waits counts for (about its truesize).
fn held_size(f: &[u8]) -> usize {
    f.len() + 768
}

/// An IPv4 frame?
fn is_ip4(f: &[u8]) -> bool {
    f.len() >= 14 && f[12..14] == [0x08, 0x00]
}

/// Count a frame looped back to the stack (lo, as Linux: both directions,
/// the network-layer packet without our Ethernet header).
fn count_loop(s: &super::Stats, f: &[u8]) {
    if is_ip4(f) || (f.len() >= 14 && f[12..14] == [0x86, 0xdd]) {
        s.link[0].tx(f.len() - 14);
        s.link[0].rx(f.len() - 14);
    }
}

impl TxQueue {
    /// Keep what frame `f` from the wire claims, if it is an address of ours
    /// that is being checked.
    pub fn note_claim(&mut self, f: &[u8]) {
        if self.checking.is_empty() {
            return;
        }
        if let Some((ip, nonce)) = super::addrconf::claimed(f)
            && let Some((_, ours)) = self.checking.iter().find(|c| c.0 == ip)
            && (*ours == [0; 6] || nonce != Some(*ours))
            && !self.claims.contains(&ip)
        {
            self.claims.push(ip);
        }
    }
}

impl TxQueue {
    /// Keep a frame until its neighbour answers (__neigh_event_send): as many
    /// as fit unres_qlen_bytes, without the oldest. All together get no more
    /// than `ALL`; on Linux it is the sockets' send buffers that end it.
    fn hold(&mut self, id: u32, frame: Vec<u8>) {
        let room = self.unres[!is_ip4(&frame) as usize];
        const ALL: usize = 4 << 20;
        let size = held_size(&frame);
        let q = self.waiting.entry(id).or_default();
        while self.held + size > ALL {
            let Some(f) = q.pop_front() else { return };
            self.held -= held_size(&f);
        }
        q.push_back(frame);
        self.held += size;
        let mut all: usize = q.iter().map(|f| held_size(f)).sum();
        while all > room && q.len() > 1 {
            let size = q.pop_front().map_or(0, |f| held_size(&f));
            all -= size;
            self.held -= size;
        }
    }

    /// The neighbour of the frames held as `id` is `to`: send them; None:
    /// it didn't answer, take them.
    pub fn settle(&mut self, id: u32, to: Option<[u8; 6]>) -> VecDeque<Vec<u8>> {
        let q = self.waiting.remove(&id).unwrap_or_default();
        self.held -= q.iter().map(|f| held_size(f)).sum::<usize>();
        let Some(to) = to else {
            return q;
        };
        self.reclaim();
        for mut f in q {
            f[..6].copy_from_slice(&to);
            self.out(f);
        }
        VecDeque::new()
    }

    /// Put a frame on the wire, in fragments if need be.
    fn out(&mut self, frame: Vec<u8>) {
        let frames = if frame.len() > ETH + WIRE_MTU {
            fragment(&frame, WIRE_MTU)
        } else {
            alloc::vec![frame]
        };
        for f in frames {
            if self.q.is_some() {
                super::packet::tap(self.ns_id, &f, false, true, self.mac);
            }
            self.wire(&f);
        }
    }

    /// Whether an outgoing frame must be looped back instead of sent:
    /// unicast to our own MAC, or an ARP request for one of our addresses.
    fn is_loop(&self, f: &[u8]) -> bool {
        if f.len() < 14 {
            return false;
        }
        if f[..6] == self.mac {
            return true;
        }
        f.len() >= 42
            && f[12..14] == [0x08, 0x06]
            && f[20..22] == [0, 1]
            && (f[38] == 127 || self.local.iter().any(|a| *a == f[38..42]))
    }
}

/// Whether a frame from the wire claims to be from this host (addresses
/// `local`), or is to or from a loopback address (ip_route_input_slow,
/// fib_validate_source). IPv6 (ip6_rcv_core): nor from an IPv4 address.
fn martian(f: &[u8], local: &[[u8; 4]]) -> bool {
    const LO: [u8; 16] = core::net::Ipv6Addr::LOCALHOST.octets();
    const MAPPED: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
    if is_ip4(f) {
        return f.len() >= ETH + 20
            && (f[ETH + 12] == 127
                || f[ETH + 16] == 127
                || local.iter().any(|a| *a == f[ETH + 12..ETH + 16]));
    }
    if f.len() < ETH + 40 || f[12..14] != [0x86, 0xdd] {
        return false;
    }
    let (src, dst) = (&f[ETH + 8..ETH + 24], &f[ETH + 24..ETH + 40]);
    *src == LO || *dst == LO || src.starts_with(&MAPPED)
}

/// In-kernel test (`test=martian`): forged frames from the wire.
pub fn ktest_martian() {
    let own = [[10, 0, 2, 15], [127, 0, 0, 1]];
    let v4 = |src: [u8; 4], dst: [u8; 4]| {
        let mut f = alloc::vec![0u8; ETH + 28];
        f[12..14].copy_from_slice(&[8, 0]);
        f[ETH] = 0x45;
        f[ETH + 12..ETH + 16].copy_from_slice(&src);
        f[ETH + 16..ETH + 20].copy_from_slice(&dst);
        martian(&f, &own)
    };
    let me = [10, 0, 2, 15];
    assert!(!v4([10, 0, 2, 2], me));
    assert!(!v4([0; 4], [255; 4])); // DHCP
    assert!(!v4([10, 0, 2, 2], [224, 0, 0, 1]));
    assert!(v4([127, 0, 0, 1], me));
    assert!(v4([127, 9, 9, 9], [255; 4]));
    assert!(v4([10, 0, 2, 2], [127, 0, 0, 1]));
    assert!(v4(me, me));
    assert!(v4(me, [224, 0, 0, 1]));
    let v6 = |src: &str, dst: &str| {
        let ip = |s: &str| s.parse::<core::net::Ipv6Addr>().unwrap().octets();
        let mut f = alloc::vec![0u8; ETH + 40];
        f[12..14].copy_from_slice(&[0x86, 0xdd]);
        f[ETH] = 0x60;
        f[ETH + 8..ETH + 24].copy_from_slice(&ip(src));
        f[ETH + 24..ETH + 40].copy_from_slice(&ip(dst));
        martian(&f, &own)
    };
    assert!(!v6("fe80::2", "fe80::1"));
    assert!(!v6("::", "ff02::1")); // duplicate address detection
    assert!(!v6("::2", "fe80::1"));
    assert!(v6("::1", "fe80::1"));
    assert!(v6("fe80::2", "::1"));
    assert!(v6("::ffff:127.0.0.1", "fe80::1"));
    assert!(v6("::ffff:8.8.8.8", "fe80::1"));
    // Cut short.
    assert!(!martian(&[], &own));
    assert!(!martian(
        &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0x45],
        &own
    ));
}

impl TxQueue {
    /// Queue a frame for ourselves; `via_lo` as in `rxmeta::record`.
    fn push_looped(&mut self, f: Vec<u8>, via_lo: bool, sent: Sent) {
        if via_lo
            || sent.mark != 0
            || sent.prio != 0
            || sent.train.0 != 0
            || sent.csum != super::rxmeta::Csum::Proto
        {
            self.notes.push_back((self.pushed, via_lo, sent));
        }
        self.pushed += 1;
        self.looped.push_back(f);
    }

    fn pop_looped(&mut self) -> Option<(Vec<u8>, bool, Sent)> {
        let f = self.looped.pop_front()?;
        let n = self.popped;
        self.popped += 1;
        while self.notes.front().is_some_and(|k| k.0 < n) {
            self.notes.pop_front();
        }
        let (_, lo, sent) = (self.notes.pop_front_if(|k| k.0 == n)).unwrap_or_default();
        Some((f, lo, sent))
    }

    fn reclaim(&mut self) {
        let Some(q) = self.q.as_mut() else { return };
        while let Some((id, _)) = q.pop_used() {
            self.free.push(id);
        }
    }
}

impl VirtioNet {
    /// TCP resets received since the last call.
    pub fn take_rsts(&mut self) -> Vec<(IpAddress, u16, u16)> {
        core::mem::take(&mut self.tx.rsts)
    }

    pub fn add_local(&mut self, a: [u8; 4]) {
        if !self.tx.local.contains(&a) {
            self.tx.local.push(a);
        }
    }

    pub fn remove_local(&mut self, a: [u8; 4]) {
        self.tx.local.retain(|x| *x != a);
    }

    pub fn set_local(
        &mut self,
        v: Vec<[u8; 4]>,
        v6: Vec<[u8; 16]>,
        broadcast: Vec<core::net::Ipv4Addr>,
    ) {
        self.tx.broadcast = broadcast;
        self.tx.local = v;
        self.tx.local6 = v6;
    }

    /// smoltcp drops IPv6 packets over the stack MTU before the driver
    /// can fragment them. For a UDP datagram that large to this host or a
    /// group we know the destination MAC and can emit directly into the
    /// usual TX path.
    pub(super) fn send_udp6(
        &mut self,
        ip: smoltcp::wire::Ipv6Repr,
        udp: smoltcp::wire::UdpRepr,
        data: &[u8],
        tclass: u8,
        sent: Sent,
    ) {
        use smoltcp::wire::{Ipv6Packet, UdpPacket};
        let mac = self.mac;
        let mut to = mac;
        if ip.dst_addr.is_multicast() {
            to = [0x33; 6];
            to[2..].copy_from_slice(&ip.dst_addr.octets()[12..]);
        }
        let len = ETH + ip.buffer_len() + ip.payload_len;
        self.tx.sent = sent;
        phy::TxToken::consume(TxToken(&mut self.tx, None), len, |f| {
            f[..6].copy_from_slice(&to);
            f[6..12].copy_from_slice(&mac);
            f[12..ETH].copy_from_slice(&[0x86, 0xdd]);
            let mut packet = Ipv6Packet::new_unchecked(&mut f[ETH..]);
            ip.emit(&mut packet);
            udp.emit(
                &mut UdpPacket::new_unchecked(packet.payload_mut()),
                &ip.src_addr.into(),
                &ip.dst_addr.into(),
                data.len(),
                |p| p.copy_from_slice(data),
                &phy::ChecksumCapabilities::default(),
            );
            super::rxmeta::set_fields(f, tclass, None);
        });
    }

    /// Queue a copy of packet `p` to a group or broadcast address for
    /// ourselves (ip6_dev_loopback_xmit, ip_mc_output).
    pub fn loop_group(&mut self, p: &[u8], ifindex: u32, sent: Sent) {
        self.loop_as(p, p[0] >> 4 == 6, ifindex, sent, None);
    }

    /// Queue packet `p`, of family `v6` whatever it says, for ourselves; `own`
    /// if its header may be any (`PacketMeta::ours`).
    pub fn loop_as(&mut self, p: &[u8], v6: bool, ifindex: u32, sent: Sent, own: Option<bool>) {
        let mut f = Vec::with_capacity(ETH + p.len());
        f.extend_from_slice(&self.mac);
        f.extend_from_slice(&self.mac);
        f.extend_from_slice(if v6 { &[0x86, 0xdd] } else { &[0x08, 0x00] });
        f.extend_from_slice(p);
        if ifindex == 1 {
            if own.is_some() {
                count_loop(&self.tx.stats, &f);
                if !v6 {
                    super::bump(&self.tx.stats.ip_out);
                }
            }
            super::packet::tap(self.tx.ns_id, &f, true, true, self.mac);
        }
        self.tx.groups.push_back((f, ifindex, sent, own));
    }

    /// Test hook: deliver IP packet `p` to the stack as if it had arrived.
    pub fn inject_ip(&mut self, p: &[u8]) {
        let mut f = Vec::with_capacity(14 + p.len());
        f.extend_from_slice(&self.tx.mac);
        f.extend_from_slice(&self.tx.mac);
        f.extend_from_slice(if p[0] >> 4 == 6 {
            &[0x86, 0xdd]
        } else {
            &[0x08, 0x00]
        });
        f.extend_from_slice(p);
        self.tx.push_looped(f, false, Sent::default());
    }

    pub fn looped_pending(&self) -> bool {
        !self.tx.looped.is_empty() || !self.tx.groups.is_empty()
    }

    /// A device that only loops back frames to itself (a namespace's lo).
    pub fn loopback() -> VirtioNet {
        let mac = [0x02, 0, 0, 0, 0, 1];
        VirtioNet {
            mac,
            rx: None,
            tx: TxQueue {
                reasm: Reasm6::default(),
                rsts: Vec::new(),
                claims: Vec::new(),
                checking: Vec::new(),
                adverts: Vec::new(),
                q: None,
                free: Vec::new(),
                mac,
                looped: VecDeque::new(),
                groups: VecDeque::new(),
                whole: false,
                local: Vec::new(),
                local6: Vec::new(),
                broadcast: Vec::new(),
                stats: Arc::default(),
                ns_id: 0,
                tos: None,
                pushed: 0,
                popped: 0,
                notes: VecDeque::new(),
                waiting: Default::default(),
                held: 0,
                unres: [212992; 2],
                sent: Sent::default(),
            },
        }
    }
    pub fn probe() -> Option<VirtioNet> {
        let d = crate::pci::scan()
            .into_iter()
            .find(|d| d.vendor == 0x1af4 && d.device == 0x1000)?;
        crate::pci::enable(&d);
        let bar = crate::pci::bar(&d, 0);
        if bar & 1 == 0 {
            crate::kprintln!("virtio-net: BAR0 is not I/O");
            return None;
        }
        let io = (bar & !3) as u16;
        unsafe {
            outb(io + REG_STATUS, 0);
            outb(io + REG_STATUS, 1 | 2); // ACKNOWLEDGE | DRIVER
            let f = inl(io + REG_DEV_FEATURES);
            outl(io + REG_GUEST_FEATURES, f & F_MAC);
            let mut rx = Queue::new(io, 0)?;
            let tq = Queue::new(io, 1)?;
            let mut mac = [0u8; 6];
            for (i, m) in mac.iter_mut().enumerate() {
                *m = inb(io + REG_MAC + i as u16);
            }
            for i in 0..rx.size {
                rx.push(i, BUF as u32, DESC_F_WRITE);
            }
            outb(io + REG_STATUS, 1 | 2 | 4); // DRIVER_OK
            rx.notify();
            let free = (0..tq.size).collect();
            crate::kprintln!(
                "virtio-net: io={:#x} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                io,
                mac[0],
                mac[1],
                mac[2],
                mac[3],
                mac[4],
                mac[5]
            );
            Some(VirtioNet {
                mac,
                rx: Some(rx),
                tx: TxQueue {
                    reasm: Reasm6::default(),
                    rsts: Vec::new(),
                    claims: Vec::new(),
                    checking: Vec::new(),
                    adverts: Vec::new(),
                    q: Some(tq),
                    free,
                    mac,
                    looped: VecDeque::new(),
                    groups: VecDeque::new(),
                    whole: false,
                    local: Vec::new(),
                    local6: Vec::new(),
                    broadcast: Vec::new(),
                    stats: Arc::default(),
                    ns_id: 0,
                    tos: None,
                    pushed: 0,
                    popped: 0,
                    notes: VecDeque::new(),
                    waiting: Default::default(),
                    held: 0,
                    unres: [212992; 2],
                    sent: Sent::default(),
                },
            })
        }
    }
}

/// A received frame, its packet id (rxmeta's note) and what else the stack is
/// told.
pub struct RxToken(Vec<u8>, phy::PacketMeta);
/// Where to send a frame, and the TOS of the echo request it may answer.
pub struct TxToken<'a>(&'a mut TxQueue, Option<u8>);

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
    fn meta(&self) -> phy::PacketMeta {
        self.1
    }
}

impl phy::TxToken for TxToken<'_> {
    fn set_meta(&mut self, meta: phy::PacketMeta) {
        self.0.tos = super::rxmeta::meta_fields(meta.id);
        self.0.sent = Sent {
            mark: meta.mark,
            prio: meta.priority,
            train: meta.train,
            csum: super::rxmeta::Csum::Proto,
        };
        self.0.whole = meta.whole;
    }

    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let t = self.0;
        t.reclaim();
        let mut frame = alloc::vec![0u8; len];
        let r = f(&mut frame);
        let mut fields = t.tos.take();
        // icmp_reply, icmpv6_echo_reply.
        if let Some(tos) = self.1.filter(|_| echo(&frame).is_some_and(|e| !e.0)) {
            fields = Some((tos, tos, None, false));
        }
        let sent = core::mem::take(&mut t.sent);
        let via_lo = fields.is_some_and(|f| f.3);
        if let Some((tos4, tos6, ttl, _)) = fields {
            let tos = if is_ip4(&frame) { tos4 } else { tos6 };
            super::rxmeta::set_fields(&mut frame, tos, ttl);
        }
        let whole = core::mem::take(&mut t.whole);
        if whole {
            let around = if is_ip4(&frame) { 20 } else { 40 };
            frame.drain(ETH..ETH + around);
        }
        if is_ip4(&frame) {
            super::bump(&t.stats.ip_out);
        }
        if frame.starts_with(&[0; 6]) {
            return r; // By a route that leads nowhere (`fib::push_routes`).
        }
        if t.is_loop(&frame) {
            // Past lo's MTU only IPv6 (its payload length excludes the
            // header): fragmented as ip6_fragment does.
            let frames = if frame.len() > ETH + LO_MTU {
                fragment(&frame, LO_MTU)
            } else {
                alloc::vec![frame]
            };
            for frame in frames {
                count_loop(&t.stats, &frame);
                super::packet::tap(t.ns_id, &frame, true, true, t.mac);
                t.push_looped(frame, via_lo, sent);
            }
            return r;
        }
        if frame.starts_with(&OWN) {
            frame[..6].copy_from_slice(&t.mac);
        }
        if !whole {
            clamp_mss(&mut frame);
        }
        match smoltcp::iface::waiting_id(&frame) {
            Some(id) => t.hold(id, frame),
            None => t.out(frame),
        }
        r
    }
}

/// Whether frame `f` is an ICMP echo request, or a reply, and its TOS.
fn echo(f: &[u8]) -> Option<(bool, u8)> {
    let ip = f.get(ETH..)?;
    if is_ip4(f) {
        let (tos, ihl) = (*ip.get(1)?, (ip[0] & 15) as usize * 4);
        if ihl < 20 {
            return None;
        }
        let ty = *ip.get(ihl)?;
        let whole = u16::from_be_bytes([*ip.get(6)?, *ip.get(7)?]) & 0x1fff == 0;
        return (*ip.get(9)? == 1 && whole && matches!(ty, 0 | 8)).then_some((ty == 8, tos));
    }
    if f[12..ETH] != [0x86, 0xdd] || *ip.get(6)? != 58 {
        return None;
    }
    let ty = *ip.get(40)?;
    matches!(ty, 128 | 129).then_some((ty == 128, ip[0] << 4 | ip[1] >> 4))
}

/// Stands for the NIC's own address in frames for the wire (IFF_NOARP): those
/// with the real one go to lo. No neighbour has it, being a group's.
pub const OWN: [u8; 6] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xfe];

const ETH: usize = 14;
const LO_MTU: usize = 65536;
/// The wire's MTU (the stack's is lo's, 65536: loopback frames go whole).
const WIRE_MTU: usize = 1500;

/// Fragment identification (IPv4 and IPv6).
static FRAG_ID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);

/// The next one; its low half is never 0.
pub fn next_id() -> u32 {
    loop {
        let id = FRAG_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        if id as u16 != 0 {
            return id;
        }
    }
}

/// Split an IP packet in Ethernet frame `f` into fragments of at most `mtu`
/// bytes (ip_fragment, ip6_fragment): the sending host fragments
/// regardless of DF. Other frames that don't fit are dropped.
fn fragment(f: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    match u16::from_be_bytes([f[12], f[13]]) {
        0x0800 if f.len() >= ETH + 20 => {
            let ihl = ((f[ETH] & 0xf) as usize) * 4;
            let total = (u16::from_be_bytes([f[ETH + 2], f[ETH + 3]]) as usize).min(f.len() - ETH);
            if ihl < 20 || total < ihl {
                return out;
            }
            let data = &f[ETH + ihl..ETH + total];
            let fo = u16::from_be_bytes([f[ETH + 6], f[ETH + 7]]);
            // smoltcp sends ident 0: each datagram cut here gets its own,
            // so the receiver doesn't mix two datagrams' fragments.
            let ident = if fo & 0x3fff == 0 {
                (next_id() as u16).to_be_bytes()
            } else {
                [f[ETH + 4], f[ETH + 5]]
            };
            let (base, more) = ((fo & 0x1fff) as usize * 8, fo & 0x2000 != 0);
            let step = (mtu - ihl) & !7;
            let mut off = 0;
            while off < data.len() {
                let n = step.min(data.len() - off);
                let last = off + n == data.len();
                let mut v = Vec::with_capacity(ETH + ihl + n);
                v.extend_from_slice(&f[..ETH + ihl]);
                v.extend_from_slice(&data[off..off + n]);
                let h = &mut v[ETH..ETH + ihl];
                h[2..4].copy_from_slice(&((ihl + n) as u16).to_be_bytes());
                h[4..6].copy_from_slice(&ident);
                let mf = if !last || more { 0x2000 } else { 0 };
                h[6..8].copy_from_slice(&(mf | ((base + off) / 8) as u16).to_be_bytes());
                h[10..12].copy_from_slice(&[0, 0]);
                let c = ip_checksum(h);
                h[10..12].copy_from_slice(&c.to_be_bytes());
                out.push(v);
                off += n;
            }
        }
        0x86dd if f.len() >= ETH + 40 => {
            let data = &f[ETH + 40..];
            let id = next_id();
            let step = (mtu - 40 - 8) & !7;
            let mut off = 0;
            while off < data.len() {
                let n = step.min(data.len() - off);
                let last = off + n == data.len();
                let mut v = Vec::with_capacity(ETH + 48 + n);
                v.extend_from_slice(&f[..ETH + 40]);
                // Fragment header after the fixed header.
                v.push(f[ETH + 6]);
                v.push(0);
                v.extend_from_slice(&((off as u16) | !last as u16).to_be_bytes());
                v.extend_from_slice(&id.to_be_bytes());
                v.extend_from_slice(&data[off..off + n]);
                v[ETH + 4..ETH + 6].copy_from_slice(&((8 + n) as u16).to_be_bytes());
                v[ETH + 6] = 44;
                out.push(v);
                off += n;
            }
        }
        _ => {}
    }
    out
}

/// IPv6 reassembly (ip6_frag_rcv): fragments by (source, destination,
/// identification); a datagram not complete within 60 s is dropped, at
/// most 8 are pending, and their data stays under 4 MiB
/// (ip6frag_high_thresh). Overlapping fragments drop the datagram (RFC
/// 5722), exact duplicates are ignored, and so is anything past its end.
#[derive(Default)]
pub struct Reasm6 {
    pending: Vec<Pending6>,
    /// Bytes held across `pending`.
    mem: usize,
}

const REASM_MEM: usize = 4 << 20;

struct Pending6 {
    key: ([u8; 32], u32),
    /// Frame up to the fragment header, its next header.
    head: Vec<u8>,
    next: u8,
    /// Fragments by offset: sorted, never overlapping.
    parts: Vec<(usize, Vec<u8>)>,
    /// Bytes in `parts`.
    have: usize,
    /// Payload length, once the last fragment came.
    total: Option<usize>,
    since: u64,
}

impl Reasm6 {
    fn drop_at(&mut self, i: usize) {
        let p = self.pending.remove(i);
        self.mem -= p.have;
    }

    /// A received frame: passed on as is, held as a fragment (None), or
    /// the datagram it completes.
    fn offer(&mut self, f: Vec<u8>) -> Option<Vec<u8>> {
        // A fragment header right after the fixed header.
        if f.len() < ETH + 48 || f[12..14] != [0x86, 0xdd] || f[ETH + 6] != 44 {
            return Some(f);
        }
        let plen = u16::from_be_bytes([f[ETH + 4], f[ETH + 5]]) as usize;
        if plen < 8 || ETH + 40 + plen > f.len() {
            return None;
        }
        let end = ETH + 40 + plen;
        let fh = &f[ETH + 40..ETH + 48];
        let fo = u16::from_be_bytes([fh[2], fh[3]]);
        let (off, more) = ((fo & !7) as usize, fo & 1 != 0);
        let id = u32::from_be_bytes([fh[4], fh[5], fh[6], fh[7]]);
        let data = f[ETH + 48..end].to_vec();
        if off == 0 && !more {
            // An atomic fragment.
            let mut v = f[..ETH + 40].to_vec();
            v[ETH + 6] = fh[0];
            v[ETH + 4..ETH + 6].copy_from_slice(&(data.len() as u16).to_be_bytes());
            v.extend_from_slice(&data);
            return Some(v);
        }
        // Not the last: a multiple of 8 bytes, and not empty.
        if more && (data.is_empty() || data.len() & 7 != 0) || off + data.len() > 65535 {
            return None;
        }
        let now = crate::arch::time::monotonic_ns();
        let mut k = 0;
        while k < self.pending.len() {
            if now - self.pending[k].since >= 60_000_000_000 {
                self.drop_at(k);
            } else {
                k += 1;
            }
        }
        let key: ([u8; 32], u32) = (f[ETH + 8..ETH + 40].try_into().unwrap(), id);
        let i = match self.pending.iter().position(|p| p.key == key) {
            Some(i) => i,
            None => {
                if self.pending.len() >= 8 {
                    self.drop_at(0);
                }
                self.pending.push(Pending6 {
                    key,
                    head: f[..ETH + 40].to_vec(),
                    next: fh[0],
                    parts: Vec::new(),
                    have: 0,
                    total: None,
                    since: now,
                });
                self.pending.len() - 1
            }
        };
        let p = &self.pending[i];
        let (lo, hi) = (off, off + data.len());
        let last_end = p.parts.last().map_or(0, |(o, d)| o + d.len());
        let bad = match (more, p.total) {
            // A second, different end; or data already past this end.
            (false, Some(t)) => t != hi,
            (false, None) => last_end > hi,
            (true, Some(t)) => hi > t,
            (true, None) => false,
        };
        if bad {
            self.drop_at(i);
            return None;
        }
        // Where it goes, and whether it overlaps a neighbor.
        let at = p.parts.partition_point(|(o, _)| *o < lo);
        if let Some((o, d)) = p.parts.get(at)
            && *o == lo
            && d.len() == data.len()
        {
            return None; // a duplicate
        }
        let prev_end = at
            .checked_sub(1)
            .map_or(0, |j| p.parts[j].0 + p.parts[j].1.len());
        let next_start = p.parts.get(at).map_or(usize::MAX, |x| x.0);
        if prev_end > lo || next_start < hi {
            self.drop_at(i);
            return None;
        }
        // Room for it: the oldest other datagrams go first.
        while self.mem + data.len() > REASM_MEM {
            match self.pending.iter().position(|p| p.key != key) {
                Some(j) => self.drop_at(j),
                None => {
                    let j = self.pending.iter().position(|p| p.key == key).unwrap();
                    self.drop_at(j);
                    return None;
                }
            }
        }
        let i = self.pending.iter().position(|p| p.key == key).unwrap();
        let p = &mut self.pending[i];
        if off == 0 {
            p.head = f[..ETH + 40].to_vec();
            p.next = fh[0];
        }
        if !more {
            p.total = Some(hi);
        }
        p.have += data.len();
        self.mem += data.len();
        p.parts.insert(at, (off, data));
        // Complete: no overlaps, so the bytes held cover 0..total.
        if p.total != Some(p.have) {
            return None;
        }
        let total = p.have;
        self.mem -= total;
        let p = self.pending.remove(i);
        let mut v = p.head;
        v[ETH + 6] = p.next;
        v[ETH + 4..ETH + 6].copy_from_slice(&(total as u16).to_be_bytes());
        v.truncate(ETH + 40);
        for (_, d) in p.parts {
            v.extend_from_slice(&d);
        }
        Some(v)
    }
}

/// A TCP SYN leaving on the wire advertises the wire's MSS (the stack's
/// MTU is lo's), as Linux's route MTU would: 1460 over IPv4, 1440 over
/// IPv6.
fn clamp_mss(f: &mut [u8]) {
    let (l4, max) = match u16::from_be_bytes([f[12], f[13]]) {
        0x0800 if f.len() >= ETH + 20 && f[ETH + 9] == 6 => {
            let ihl = ((f[ETH] & 0xf) as usize) * 4;
            (ETH + ihl, WIRE_MTU - 40)
        }
        0x86dd if f.len() >= ETH + 40 && f[ETH + 6] == 6 => (ETH + 40, WIRE_MTU - 60),
        _ => return,
    };
    if f.len() < l4 + 20 || f[l4 + 13] & 2 == 0 {
        return;
    }
    let doff = ((f[l4 + 12] >> 4) as usize) * 4;
    let opts_end = (l4 + doff).min(f.len());
    let mut i = l4 + 20;
    while i < opts_end {
        match f[i] {
            0 => break,
            1 => i += 1,
            2 if i + 4 <= opts_end && f[i + 1] == 4 => {
                let old = u16::from_be_bytes([f[i + 2], f[i + 3]]);
                if old as usize > max {
                    let new = max as u16;
                    f[i + 2..i + 4].copy_from_slice(&new.to_be_bytes());
                    // RFC 1624 incremental checksum update.
                    let c = u16::from_be_bytes([f[l4 + 16], f[l4 + 17]]);
                    let mut s = (!c as u32) + (!old as u32) + new as u32;
                    s = (s & 0xffff) + (s >> 16);
                    s = (s & 0xffff) + (s >> 16);
                    f[l4 + 16..l4 + 18].copy_from_slice(&(!(s as u16)).to_be_bytes());
                }
                return;
            }
            _ if i + 1 < opts_end && f[i + 1] >= 2 => i += f[i + 1] as usize,
            _ => break,
        }
    }
}

/// A TCP segment with RST: its source address and port, and destination
/// port.
fn tcp_rst(f: &[u8]) -> Option<(IpAddress, u16, u16)> {
    let (src, l4) = match u16::from_be_bytes([*f.get(12)?, *f.get(13)?]) {
        0x0800 if f.len() >= ETH + 20 && f[ETH + 9] == 6 => {
            let ihl = ((f[ETH] & 0xf) as usize) * 4;
            let a: [u8; 4] = f[ETH + 12..ETH + 16].try_into().ok()?;
            (IpAddress::Ipv4(a.into()), ETH + ihl)
        }
        0x86dd if f.len() >= ETH + 40 && f[ETH + 6] == 6 => {
            let a: [u8; 16] = f[ETH + 8..ETH + 24].try_into().ok()?;
            (IpAddress::Ipv6(a.into()), ETH + 40)
        }
        _ => return None,
    };
    let t = f.get(l4..l4 + 14)?;
    (t[13] & 4 != 0).then(|| {
        (
            src,
            u16::from_be_bytes([t[0], t[1]]),
            u16::from_be_bytes([t[2], t[3]]),
        )
    })
}

/// The IPv4 header checksum of `h`.
fn ip_checksum(h: &[u8]) -> u16 {
    let mut s: u32 = 0;
    for c in h.chunks(2) {
        s += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

impl TxQueue {
    /// Put `frame` on the wire (dropped when the ring is full, or for a
    /// loopback-only device).
    fn wire(&mut self, frame: &[u8]) {
        let Some(q) = self.q.as_mut() else {
            return;
        };
        let Some(i) = self.free.pop() else {
            // Ring full: drop (TCP retransmits).
            super::bump(&self.stats.link[1].tx_dropped);
            return;
        };
        let len = frame.len().min(BUF - HDR);
        self.stats.link[1].tx(len);
        let b = q.buf(i);
        unsafe {
            core::ptr::write_bytes(b, 0, HDR);
            core::ptr::copy_nonoverlapping(frame.as_ptr(), b.add(HDR), len);
        }
        q.push(i, (HDR + len) as u32, 0);
        q.notify();
    }
}

impl VirtioNet {
    /// A frame from a packet socket: onto lo (delivered to the stack unless
    /// `martian` rejects it) or the wire.
    pub fn send_frame(
        &mut self,
        mut frame: Vec<u8>,
        lo: bool,
        martian: fn(&[u8]) -> bool,
        csum: super::rxmeta::Csum,
    ) {
        let t = &mut self.tx;
        super::packet::tap_csum(t.ns_id, &frame, lo, true, t.mac, csum);
        if !lo {
            t.reclaim();
            t.wire(&frame);
            return;
        }
        if martian(&frame) {
            super::packet::tap_csum(t.ns_id, &frame, true, false, t.mac, csum);
            return;
        }
        // lo takes any destination: address it to the stack.
        frame[..6].copy_from_slice(&t.mac);
        t.push_looped(
            frame,
            false,
            Sent {
                csum,
                ..Sent::default()
            },
        );
    }
}

impl phy::Device for VirtioNet {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _ts: Instant) -> Option<(RxToken, TxToken<'_>)> {
        loop {
            let mut dev = if self.tx.looped.is_empty() { 2 } else { 1 };
            let mut via_lo = false;
            let mut sent = Sent::default();
            let mut ours = false;
            let f = if let Some((f, lo, by)) = self.tx.pop_looped() {
                sent = by;
                via_lo = lo;
                if is_ip4(&f) {
                    super::bump(&self.tx.stats.ip_in);
                }
                super::packet::tap_csum(self.tx.ns_id, &f, true, false, self.tx.mac, sent.csum);
                f
            } else if let Some((f, on, by, own)) = self.tx.groups.pop_front() {
                (dev, ours) = (on, own.is_some());
                if on == 1 {
                    super::packet::tap(self.tx.ns_id, &f, true, false, self.tx.mac);
                }
                if is_ip4(&f) {
                    super::bump(&self.tx.stats.ip_in);
                }
                sent = by;
                if let Some(lo) = own {
                    dev = if lo { 1 } else { 2 };
                }
                f
            } else {
                let rx = self.rx.as_mut()?;
                let (id, len) = rx.pop_used()?;
                let n = (len as usize).clamp(HDR, BUF);
                let data =
                    unsafe { core::slice::from_raw_parts(rx.buf(id).add(HDR), n - HDR) }.to_vec();
                rx.push(id, BUF as u32, DESC_F_WRITE);
                rx.notify();
                self.tx.stats.link[1].rx(data.len());
                super::packet::tap(self.tx.ns_id, &data, false, false, self.tx.mac);
                self.tx.note_claim(&data);
                if super::ra::is_advert(&data) && self.tx.adverts.len() < super::ra::MAX {
                    self.tx.adverts.push(data.clone());
                }
                if is_ip4(&data) {
                    super::bump(&self.tx.stats.ip_in);
                }
                if martian(&data, &self.tx.local) {
                    continue;
                }
                data
            };
            // IPv6 fragments are reassembled here (smoltcp doesn't).
            if let Some(f) = self.tx.reasm.offer(f) {
                // Multicast for nobody here ends here, and UDP goes to every
                // member socket (each copy carrying its header fields), then
                // to smoltcp for raw sockets only.
                let (all, own) = (&self.tx.broadcast, &self.tx.local6);
                use super::mcast::{For, intercept};
                let raws = match intercept(self.tx.ns_id, &f, dev, sent, all, own) {
                    For::Nobody if !ours => continue,
                    For::Nobody => true,
                    For::Raws => true,
                    For::All => false,
                };
                // Nobody would take the note of one that only raw sockets get.
                let id = match raws {
                    true => 0,
                    false => super::rxmeta::record(&f, via_lo, sent),
                };
                if let Some(r) = tcp_rst(&f) {
                    self.tx.rsts.push(r);
                }
                let tos = echo(&f).filter(|e| e.0).map(|e| e.1);
                let mut m = phy::PacketMeta::default();
                (m.id, m.by_lo, m.raw_only, m.ours) = (id, dev == 1, raws, ours);
                m.train = sent.train;
                return Some((RxToken(f, m), TxToken(&mut self.tx, tos)));
            }
        }
    }

    fn transmit(&mut self, _ts: Instant) -> Option<TxToken<'_>> {
        self.tx.reclaim();
        if self.tx.q.is_some() && self.tx.free.is_empty() {
            return None;
        }
        Some(TxToken(&mut self.tx, None))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ethernet;
        // lo's MTU: loopback frames go whole; the wire's are fragmented on
        // the way out. 65535, not 65536: smoltcp's TCP MSS follows it,
        // and an IPv4 packet's length must fit 16 bits (Linux caps the
        // MSS the same way).
        c.max_transmission_unit = super::STACK_MTU + ETH;
        c.max_burst_size = Some(64);
        c
    }
}

/// In-kernel test (`test=reasm`): IPv6 reassembly on hostile input.
pub fn ktest() {
    // A frame with a fragment header: offset `off`, more `m`, `data`.
    let frag = |id: u32, off: usize, m: bool, data: &[u8], plen: Option<u16>| {
        let mut f = alloc::vec![0u8; ETH];
        f[12] = 0x86;
        f[13] = 0xdd;
        let pl = plen.unwrap_or((8 + data.len()) as u16);
        f.extend_from_slice(&[0x60, 0, 0, 0]);
        f.extend_from_slice(&pl.to_be_bytes());
        f.extend_from_slice(&[44, 64]);
        f.extend_from_slice(&[0xfe; 32]);
        f.extend_from_slice(&[17, 0]);
        f.extend_from_slice(&((off as u16) | m as u16).to_be_bytes());
        f.extend_from_slice(&id.to_be_bytes());
        f.extend_from_slice(data);
        f
    };
    let mut r = Reasm6::default();
    // Payload length under 8: dropped, no panic.
    assert!(r.offer(frag(1, 0, true, &[0; 8], Some(4))).is_none());
    // Fragments past the end: (16,8,M) (24,8,M) (0,8,M) (8,8,last).
    for (o, m) in [(16, true), (24, true), (0, true), (8, false)] {
        assert!(r.offer(frag(2, o, m, &[1; 8], None)).is_none());
    }
    // Overlap drops the datagram.
    assert!(r.offer(frag(3, 0, true, &[1; 16], None)).is_none());
    assert!(r.offer(frag(3, 8, false, &[2; 16], None)).is_none());
    assert!(r.offer(frag(3, 16, false, &[2; 8], None)).is_none());
    // A duplicate is ignored; the datagram still completes.
    assert!(r.offer(frag(4, 0, true, &[7; 16], None)).is_none());
    assert!(r.offer(frag(4, 0, true, &[7; 16], None)).is_none());
    let v = r
        .offer(frag(4, 16, false, &[9; 4], None))
        .expect("reassembled");
    assert_eq!(v.len(), ETH + 40 + 20);
    assert_eq!(v[ETH + 6], 17);
    assert_eq!(&v[ETH + 40..ETH + 56], &[7; 16]);
    assert_eq!(&v[ETH + 56..], &[9; 4]);
    // A flood that never completes stays bounded.
    let big = alloc::vec![0u8; 1440];
    for id in 100..200u32 {
        for k in 0..45 {
            r.offer(frag(id, k * 1440, true, &big, None));
        }
    }
    assert!(r.mem <= REASM_MEM && r.pending.len() <= 8);
    let held: usize = r.pending.iter().map(|p| p.have).sum();
    assert_eq!(held, r.mem);
    // In order and out of order, with a non-multiple-of-8 last part.
    let mut r = Reasm6::default();
    assert!(r.offer(frag(5, 24, false, &[3; 5], None)).is_none());
    assert!(r.offer(frag(5, 0, true, &[1; 16], None)).is_none());
    let v = r
        .offer(frag(5, 16, true, &[2; 8], None))
        .expect("reassembled");
    assert_eq!(v.len(), ETH + 40 + 29);
    assert_eq!(r.mem, 0);
}
