//! Legacy (0.9.5) virtio-net driver over the PCI I/O BAR, polled.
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
    q: Option<Queue>,
    free: Vec<u16>,
    mac: [u8; 6],
    /// Frames addressed to ourselves, delivered back to the stack (loopback).
    pub looped: VecDeque<Vec<u8>>,
    /// IPv4 addresses on the stack, besides 127.0.0.0/8.
    local: Vec<[u8; 4]>,
    /// IPv6 addresses on the stack.
    local6: Vec<[u8; 16]>,
    pub stats: Arc<super::Stats>,
    /// The namespace it belongs to (packet socket taps).
    pub ns_id: u64,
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

/// Fill in the ICMPv6 checksum of an Ethernet+IPv6 frame with payload
/// length `plen`: pseudo-header (src, dst, length, next header) + payload.
fn icmp6_checksum(f: &mut [u8], plen: usize) {
    f[56..58].fill(0);
    let mut sum: u32 = 0;
    let mut add = |b: &[u8]| {
        for c in b.chunks(2) {
            sum += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
        }
    };
    add(&f[22..54]);
    add(&(plen as u32).to_be_bytes());
    add(&[0, 0, 0, 58]);
    add(&f[54..54 + plen]);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    f[56..58].copy_from_slice(&(!(sum as u16)).to_be_bytes());
}

/// A neighbor solicitation for ::1 (smoltcp never answers those): retarget it
/// to ::1 itself and loop it back, so the stack learns its own MAC from the
/// source link-layer option.
fn ndp_loop(f: &mut [u8]) -> bool {
    const LO6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    if f.len() < 78 || f[12..14] != [0x86, 0xdd] || f[20] != 58 || f[54] != 135 || f[62..78] != LO6
    {
        return false;
    }
    f[38..54].copy_from_slice(&LO6);
    let plen = u16::from_be_bytes([f[18], f[19]]) as usize;
    if 54 + plen > f.len() {
        return false;
    }
    icmp6_checksum(f, plen);
    true
}

impl TxQueue {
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

impl TxQueue {
    fn reclaim(&mut self) {
        let Some(q) = self.q.as_mut() else { return };
        while let Some((id, _)) = q.pop_used() {
            self.free.push(id);
        }
    }
}

impl VirtioNet {
    /// Set the IPv4 addresses whose ARP requests are answered locally, and
    /// announce them.
    pub fn set_local(&mut self, v: Vec<[u8; 4]>, v6: Vec<[u8; 16]>) {
        self.tx.local = v;
        self.tx.local6 = v6;
        self.announce();
    }

    /// Loop back an ARP reply from ourselves for each local address, so the
    /// stack's neighbor cache knows them without asking: smoltcp sends one
    /// ARP request per second at most, which would stall the next lookup.
    pub fn announce(&mut self) {
        let m = self.tx.mac;
        for ip in self.tx.local.clone() {
            let mut f = Vec::with_capacity(42);
            f.extend_from_slice(&m);
            f.extend_from_slice(&m);
            f.extend_from_slice(&[0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 2]);
            f.extend_from_slice(&m);
            f.extend_from_slice(&ip);
            f.extend_from_slice(&m);
            f.extend_from_slice(&ip);
            self.tx.looped.push_back(f);
        }
        // IPv6: a neighbor advertisement (solicited, override) from each.
        for ip in self.tx.local6.clone() {
            let mut f = Vec::with_capacity(86);
            f.extend_from_slice(&m);
            f.extend_from_slice(&m);
            f.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0, 0, 32, 58, 255]);
            f.extend_from_slice(&ip);
            f.extend_from_slice(&ip);
            f.extend_from_slice(&[136, 0, 0, 0, 0x60, 0, 0, 0]);
            f.extend_from_slice(&ip);
            f.extend_from_slice(&[2, 1]);
            f.extend_from_slice(&m);
            icmp6_checksum(&mut f, 32);
            self.tx.looped.push_back(f);
        }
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
        self.tx.looped.push_back(f);
    }

    pub fn looped_pending(&self) -> bool {
        !self.tx.looped.is_empty()
    }

    /// A device that only loops back frames to itself (a namespace's lo).
    pub fn loopback() -> VirtioNet {
        let mac = [0x02, 0, 0, 0, 0, 1];
        VirtioNet {
            mac,
            rx: None,
            tx: TxQueue {
                reasm: Reasm6::default(),
                q: None,
                free: Vec::new(),
                mac,
                looped: VecDeque::new(),
                local: Vec::new(),
                local6: Vec::new(),
                stats: Arc::default(),
                ns_id: 0,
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
                    q: Some(tq),
                    free,
                    mac,
                    looped: VecDeque::new(),
                    local: Vec::new(),
                    local6: Vec::new(),
                    stats: Arc::default(),
                    ns_id: 0,
                },
            })
        }
    }
}

pub struct RxToken(Vec<u8>);
pub struct TxToken<'a>(&'a mut TxQueue);

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let t = self.0;
        t.reclaim();
        let mut frame = alloc::vec![0u8; len];
        let r = f(&mut frame);
        if is_ip4(&frame) {
            super::bump(&t.stats.ip_out);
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
                t.looped.push_back(frame);
            }
            return r;
        }
        // Our own neighbor solicitation for ::1 (Linux sends none on lo).
        if ndp_loop(&mut frame) {
            t.looped.push_back(frame);
            return r;
        }
        if t.q.is_some() {
            super::packet::tap(t.ns_id, &frame, false, true, t.mac);
        }
        if frame.len() > ETH + WIRE_MTU {
            for f in fragment(&frame, WIRE_MTU) {
                t.wire(&f);
            }
        } else {
            t.wire(&frame);
        }
        r
    }
}

const ETH: usize = 14;
const LO_MTU: usize = 65536;
/// The wire's MTU (the stack's is lo's, 65536: loopback frames go whole).
const WIRE_MTU: usize = 1500;

/// IPv6 fragment identification.
static FRAG_ID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);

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
            let id = FRAG_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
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
/// identification); a datagram not complete within 60 s is dropped, and
/// at most 8 are pending.
#[derive(Default)]
pub struct Reasm6 {
    pending: Vec<Pending6>,
}

struct Pending6 {
    key: ([u8; 32], u32),
    /// Frame up to the fragment header, its next header.
    head: Vec<u8>,
    next: u8,
    parts: Vec<(usize, Vec<u8>)>,
    /// Payload length, once the last fragment came.
    total: Option<usize>,
    since: u64,
}

impl Reasm6 {
    /// `f`, or the datagram it completes; None while incomplete.
    fn offer(&mut self, f: Vec<u8>) -> Option<Vec<u8>> {
        // A fragment header right after the fixed header.
        if f.len() < ETH + 48 || f[12..14] != [0x86, 0xdd] || f[ETH + 6] != 44 {
            return Some(f);
        }
        let plen = u16::from_be_bytes([f[ETH + 4], f[ETH + 5]]) as usize;
        let end = (ETH + 40 + plen).min(f.len());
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
        let now = crate::arch::time::monotonic_ns();
        self.pending.retain(|p| now - p.since < 60_000_000_000);
        let key: ([u8; 32], u32) = (f[ETH + 8..ETH + 40].try_into().unwrap(), id);
        let i = match self.pending.iter().position(|p| p.key == key) {
            Some(i) => i,
            None => {
                if self.pending.len() >= 8 {
                    self.pending.remove(0);
                }
                self.pending.push(Pending6 {
                    key,
                    head: f[..ETH + 40].to_vec(),
                    next: fh[0],
                    parts: Vec::new(),
                    total: None,
                    since: now,
                });
                self.pending.len() - 1
            }
        };
        let p = &mut self.pending[i];
        if off + data.len() > 65535 {
            self.pending.remove(i);
            return None;
        }
        if off == 0 {
            p.head = f[..ETH + 40].to_vec();
            p.next = fh[0];
        }
        if !more {
            p.total = Some(off + data.len());
        }
        p.parts.push((off, data));
        let total = p.total?;
        p.parts.sort_by_key(|x| x.0);
        let mut have = 0;
        for (o, d) in &p.parts {
            if *o > have {
                return None;
            }
            have = have.max(o + d.len());
        }
        if have < total {
            return None;
        }
        let p = self.pending.remove(i);
        let mut v = p.head;
        v[ETH + 6] = p.next;
        v[ETH + 4..ETH + 6].copy_from_slice(&(total as u16).to_be_bytes());
        v.resize(ETH + 40 + total, 0);
        for (o, d) in &p.parts {
            let n = d.len().min(total.saturating_sub(*o));
            v[ETH + 40 + o..ETH + 40 + o + n].copy_from_slice(&d[..n]);
        }
        Some(v)
    }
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
    pub fn send_frame(&mut self, mut frame: Vec<u8>, lo: bool, martian: fn(&[u8]) -> bool) {
        let t = &mut self.tx;
        super::packet::tap(t.ns_id, &frame, lo, true, t.mac);
        if !lo {
            t.reclaim();
            t.wire(&frame);
            return;
        }
        if martian(&frame) {
            super::packet::tap(t.ns_id, &frame, true, false, t.mac);
            return;
        }
        // lo takes any destination: address it to the stack.
        frame[..6].copy_from_slice(&t.mac);
        t.looped.push_back(frame);
    }
}

impl phy::Device for VirtioNet {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _ts: Instant) -> Option<(RxToken, TxToken<'_>)> {
        loop {
            let f = if let Some(f) = self.tx.looped.pop_front() {
                if is_ip4(&f) {
                    super::bump(&self.tx.stats.ip_in);
                }
                super::packet::tap(self.tx.ns_id, &f, true, false, self.tx.mac);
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
                if is_ip4(&data) {
                    super::bump(&self.tx.stats.ip_in);
                }
                data
            };
            // IPv6 fragments are reassembled here (smoltcp doesn't).
            if let Some(f) = self.tx.reasm.offer(f) {
                return Some((RxToken(f), TxToken(&mut self.tx)));
            }
        }
    }

    fn transmit(&mut self, _ts: Instant) -> Option<TxToken<'_>> {
        self.tx.reclaim();
        if self.tx.q.is_some() && self.tx.free.is_empty() {
            return None;
        }
        Some(TxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ethernet;
        // lo's MTU: loopback frames go whole; the wire's are fragmented on
        // the way out. 65535, not 65536: smoltcp's TCP MSS follows it,
        // and an IPv4 packet's length must fit 16 bits (Linux caps the
        // MSS the same way).
        c.max_transmission_unit = 65535 + ETH;
        c.max_burst_size = Some(64);
        c
    }
}
