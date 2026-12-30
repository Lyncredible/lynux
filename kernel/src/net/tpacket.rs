//! PACKET_RX_RING (packet_mmap.txt): a ring the process maps, which the
//! kernel fills with captured frames instead of queueing them. TPACKET_V1
//! and V2 have fixed frames, handed back by status; V3 packs frames into
//! blocks, retired when full or after a timeout. Layouts and offsets as
//! Linux's af_packet.c.
use crate::errno::*;
use crate::mm::frame;
use alloc::sync::Weak;
use alloc::vec::Vec;

pub const TPACKET_V1: i32 = 0;
pub const TPACKET_V2: i32 = 1;
pub const TPACKET_V3: i32 = 2;

const PAGE: u64 = 4096;
const TP_STATUS_KERNEL: u32 = 0;
pub const TP_STATUS_USER: u32 = 1;
const TP_STATUS_LOSING: u32 = 4;
pub const TP_STATUS_CSUMNOTREADY: u32 = 8;
const TP_STATUS_BLK_TMO: u32 = 0x20;
/// sizeof(struct sockaddr_ll).
const SLL_LEN: u32 = 20;
/// sizeof(struct tpacket_block_desc).
const BLK_HDR: u32 = 48;
/// Retire timeout when the request leaves it 0 (DEFAULT_PRB_RETIRE_TOV).
const DEFAULT_TOV_MS: u64 = 8;

fn align16(x: u32) -> u32 {
    x.next_multiple_of(16)
}

/// sizeof the frame header of `ver` (PACKET_HDRLEN).
pub fn hdr_size(ver: i32) -> Option<u32> {
    match ver {
        TPACKET_V1 | TPACKET_V2 => Some(32),
        TPACKET_V3 => Some(48),
        _ => None,
    }
}

/// po->tp_hdrlen: the header, aligned, and a sockaddr_ll.
pub fn tp_hdrlen(ver: i32) -> u32 {
    align16(hdr_size(ver).unwrap_or(32)) + SLL_LEN
}

/// A frame to store, with what the header reports about it.
pub struct Capture<'a> {
    /// From the link header (SOCK_RAW) or the network header (SOCK_DGRAM).
    pub data: &'a [u8],
    pub vnet: &'a [u8],
    /// Its length before the filter trimmed it.
    pub orig: u32,
    /// The link header precedes `data` in the frame (SOCK_RAW).
    pub raw: bool,
    pub partial: bool,
    pub sll: [u8; SLL_LEN as usize],
}

pub struct Ring {
    /// There is more for the program to read, a frame or (V3) a block.
    pub fresh: bool,
    pub ver: i32,
    pages: Vec<u64>,
    block_size: u32,
    block_nr: u32,
    frame_size: u32,
    frame_nr: u32,
    reserve: u32,
    /// V1/V2: the next frame; V3: the current block.
    head: u32,
    // V3.
    tov_ns: u64,
    /// tp_sizeof_priv and tp_feature_req_word, for sock_diag.
    priv_size: u32,
    features: u32,
    first_off: u32,
    /// Where the next packet goes in the current block (from its start).
    blk_off: u32,
    pkts: u32,
    last_pkt: Option<u32>,
    seq: u64,
    opened: u64,
    frozen: bool,
    pub freeze_cnt: u32,
    /// Mapped by the process (the ring can't be replaced or freed).
    /// The mappings' node (see MappedPages): mapped while it lives.
    pub map: Weak<crate::fs::MappedPages>,
}

impl Drop for Ring {
    fn drop(&mut self) {
        for &p in &self.pages {
            frame::decref(p);
        }
    }
}

fn now_real() -> (u32, u32) {
    let ns = crate::arch::time::realtime_ns();
    ((ns / 1_000_000_000) as u32, (ns % 1_000_000_000) as u32)
}

impl Ring {
    /// Validate a PACKET_RX_RING request (struct tpacket_req, or
    /// tpacket_req3 for V3) and build the ring.
    pub fn new(ver: i32, reserve: u32, req: &[u8]) -> KResult<Option<Ring>> {
        let need = if ver == TPACKET_V3 { 28 } else { 16 };
        if req.len() < need {
            return Err(EINVAL);
        }
        let w = |o: usize| u32::from_le_bytes(req[o..o + 4].try_into().unwrap());
        let (block_size, block_nr, frame_size, frame_nr) = (w(0), w(4), w(8), w(12));
        if block_nr == 0 {
            if frame_nr != 0 {
                return Err(EINVAL);
            }
            return Ok(None);
        }
        if block_size == 0 || !(block_size as u64).is_multiple_of(PAGE) {
            return Err(EINVAL);
        }
        let (tov, priv_size, features) = if ver == TPACKET_V3 {
            (w(16), w(20), w(24))
        } else {
            (0, 0, 0)
        };
        if ver == TPACKET_V3 && priv_size as u64 >= block_size as u64 - BLK_HDR as u64 {
            return Err(EINVAL);
        }
        // A frame must fit after the block header and private area.
        let min_frame = tp_hdrlen(ver) as u64 + reserve as u64;
        if ver == TPACKET_V3
            && block_size as u64
                <= (BLK_HDR as u64 + (priv_size as u64).next_multiple_of(8)) + min_frame
        {
            return Err(EINVAL);
        }
        if frame_size < tp_hdrlen(ver) + reserve || !frame_size.is_multiple_of(16) {
            return Err(EINVAL);
        }
        let fpb = block_size / frame_size;
        if fpb == 0 || fpb.checked_mul(block_nr) != Some(frame_nr) {
            return Err(EINVAL);
        }
        let total = block_size as u64 * block_nr as u64;
        if total > 1 << 30 {
            return Err(ENOMEM);
        }
        let mut pages = Vec::new();
        for _ in 0..total / PAGE {
            match frame::alloc() {
                Some(p) => pages.push(p),
                None => {
                    for p in pages {
                        frame::decref(p);
                    }
                    return Err(ENOMEM);
                }
            }
        }
        let mut r = Ring {
            fresh: false,
            ver,
            pages,
            block_size,
            block_nr,
            frame_size,
            frame_nr,
            reserve,
            head: 0,
            tov_ns: if tov == 0 { DEFAULT_TOV_MS } else { tov as u64 } * 1_000_000,
            priv_size,
            features,
            first_off: (BLK_HDR + priv_size).next_multiple_of(8),
            blk_off: 0,
            pkts: 0,
            last_pkt: None,
            seq: 0,
            opened: 0,
            frozen: false,
            freeze_cnt: 0,
            map: Weak::new(),
        };
        if ver == TPACKET_V3 {
            r.open_block(0);
        }
        Ok(Some(r))
    }

    /// struct packet_diag_ring: the request, V3's own fields 0 before V3.
    pub fn diag(&self) -> [u32; 7] {
        let v3 = self.ver == TPACKET_V3;
        let tmo = if v3 {
            (self.tov_ns / 1_000_000) as u32
        } else {
            0
        };
        let (sp, ft) = if v3 {
            (self.priv_size, self.features)
        } else {
            (0, 0)
        };
        [
            self.block_size,
            self.block_nr,
            self.frame_size,
            self.frame_nr,
            tmo,
            sp,
            ft,
        ]
    }

    pub fn size(&self) -> u64 {
        self.pages.len() as u64 * PAGE
    }

    pub fn pages(&self) -> &[u64] {
        &self.pages
    }
    pub fn mapped(&self) -> bool {
        self.map.strong_count() > 0
    }
    pub fn page(&self, idx: u64) -> Option<u64> {
        self.pages.get(idx as usize).copied()
    }

    fn ptr(&self, off: u32) -> *mut u8 {
        let p = self.pages[(off as u64 / PAGE) as usize];
        unsafe { crate::phys_to_virt(p).add((off as u64 % PAGE) as usize) }
    }
    fn r32(&self, off: u32) -> u32 {
        unsafe { core::ptr::read_volatile(self.ptr(off) as *const u32) }
    }
    fn w32(&self, off: u32, v: u32) {
        unsafe { core::ptr::write_volatile(self.ptr(off) as *mut u32, v) }
    }
    fn w16(&self, off: u32, v: u16) {
        unsafe { core::ptr::write_volatile(self.ptr(off) as *mut u16, v) }
    }
    fn w64(&self, off: u32, v: u64) {
        self.w32(off, v as u32);
        self.w32(off + 4, (v >> 32) as u32);
    }
    fn write(&self, mut off: u32, mut data: &[u8]) {
        while !data.is_empty() {
            let room = (PAGE - off as u64 % PAGE) as usize;
            let n = room.min(data.len());
            unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), self.ptr(off), n) };
            off += n as u32;
            data = &data[n..];
        }
    }

    /// Where the frame's data and network header go (macoff, netoff).
    fn offsets(&self, c: &Capture) -> (u32, u32) {
        let hdrlen = tp_hdrlen(self.ver);
        if c.raw {
            let net = align16(hdrlen + 16) + self.reserve + c.vnet.len() as u32;
            (net - 14, net)
        } else {
            let net = align16(hdrlen) + 16 + self.reserve;
            (net, net)
        }
    }

    // Linux reserves the configured size but places the basic
    // virtio_net_hdr immediately before tp_mac even for size 12.
    fn write_vnet(&self, mac: u32, c: &Capture) {
        if !c.vnet.is_empty() {
            self.write(mac - 10, &c.vnet[..10]);
        }
    }

    /// Store a captured frame; false when the ring has no room (a drop).
    pub fn store(&mut self, c: &Capture, losing: bool) -> bool {
        if self.ver == TPACKET_V3 {
            return self.store_v3(c);
        }
        let base = self.frame_base(self.head);
        if self.r32(base) != TP_STATUS_KERNEL {
            return false;
        }
        let (mac, net) = self.offsets(c);
        if !c.vnet.is_empty() && net > u16::MAX as u32 {
            return false;
        }
        // A short frame still publishes the descriptor with snaplen 0.
        if mac <= self.frame_size {
            self.write_vnet(base + mac, c);
        }
        let snap = (c.data.len() as u32).min(self.frame_size.saturating_sub(mac));
        self.write(base + mac, &c.data[..snap as usize]);
        let (sec, nsec) = now_real();
        let mut status = TP_STATUS_USER;
        if c.partial {
            status |= TP_STATUS_CSUMNOTREADY;
        }
        if losing {
            status |= TP_STATUS_LOSING;
        }
        if self.ver == TPACKET_V1 {
            self.w32(base + 8, c.orig);
            self.w32(base + 12, snap);
            self.w16(base + 16, mac as u16);
            self.w16(base + 18, net as u16);
            self.w32(base + 20, sec);
            self.w32(base + 24, nsec / 1000);
        } else {
            self.w32(base + 4, c.orig);
            self.w32(base + 8, snap);
            self.w16(base + 12, mac as u16);
            self.w16(base + 14, net as u16);
            self.w32(base + 16, sec);
            self.w32(base + 20, nsec);
            self.w32(base + 24, 0); // vlan
        }
        self.write(base + 32, &c.sll);
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        if self.ver == TPACKET_V1 {
            self.w64(base, status as u64);
        } else {
            self.w32(base, status);
        }
        self.head = (self.head + 1) % self.frame_nr;
        self.fresh = true;
        true
    }

    fn frame_base(&self, i: u32) -> u32 {
        let fpb = self.block_size / self.frame_size;
        (i / fpb) * self.block_size + (i % fpb) * self.frame_size
    }

    fn blk(&self, b: u32) -> u32 {
        b * self.block_size
    }

    /// Start block `b` (V3).
    fn open_block(&mut self, b: u32) {
        let base = self.blk(b);
        self.seq += 1;
        let (sec, nsec) = now_real();
        self.w32(base, TPACKET_V3 as u32);
        self.w32(base + 4, BLK_HDR);
        self.w32(base + 12, 0);
        self.w32(base + 16, self.first_off);
        self.w32(base + 20, self.first_off);
        self.w64(base + 24, self.seq);
        self.w32(base + 32, sec);
        self.w32(base + 36, nsec);
        self.head = b;
        self.blk_off = self.first_off;
        self.pkts = 0;
        self.last_pkt = None;
        self.opened = crate::arch::time::monotonic_ns();
        self.frozen = false;
    }

    /// Hand the current block to the process; move to the next, or freeze
    /// if the process still holds it.
    fn close_block(&mut self, tmo: bool) {
        let base = self.blk(self.head);
        if let Some(p) = self.last_pkt {
            self.w32(p, 0);
        }
        let (sec, nsec) = now_real();
        self.w32(base + 40, sec);
        self.w32(base + 44, nsec);
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        let st = TP_STATUS_USER | if tmo { TP_STATUS_BLK_TMO } else { 0 };
        self.w32(base + 8, st);
        self.fresh = true;
        let next = (self.head + 1) % self.block_nr;
        self.head = next;
        self.pkts = 0;
        self.last_pkt = None;
        if self.r32(self.blk(next) + 8) == TP_STATUS_KERNEL {
            self.open_block(next);
        } else {
            self.frozen = true;
            self.freeze_cnt += 1;
        }
    }

    fn store_v3(&mut self, c: &Capture) -> bool {
        if self.frozen {
            if self.r32(self.blk(self.head) + 8) != TP_STATUS_KERNEL {
                return false;
            }
            self.open_block(self.head);
        }
        let (mac, net) = self.offsets(c);
        if !c.vnet.is_empty() && net > u16::MAX as u32 {
            return false;
        }
        let max = self.block_size - self.first_off;
        let snap = (c.data.len() as u32).min(max.saturating_sub(mac));
        let total = (mac + snap).next_multiple_of(8);
        if self.blk_off + total >= self.block_size {
            self.close_block(false);
            if self.frozen {
                return false;
            }
        }
        // Never past the block (the request checks keep a frame fitting).
        if self.blk_off + total > self.block_size {
            return false;
        }
        let base = self.blk(self.head);
        let p = base + self.blk_off;
        self.write_vnet(p + mac, c);
        self.write(p + mac, &c.data[..snap as usize]);
        let (sec, nsec) = now_real();
        let mut status = TP_STATUS_USER;
        if c.partial {
            status |= TP_STATUS_CSUMNOTREADY;
        }
        self.w32(p, total);
        self.w32(p + 4, sec);
        self.w32(p + 8, nsec);
        self.w32(p + 12, snap);
        self.w32(p + 16, c.orig);
        self.w32(p + 20, status);
        self.w16(p + 24, mac as u16);
        self.w16(p + 26, net as u16);
        for o in (28..48).step_by(4) {
            self.w32(p + o, 0);
        }
        self.write(p + 48, &c.sll);
        self.blk_off += total;
        self.pkts += 1;
        self.last_pkt = Some(p);
        self.w32(base + 12, self.pkts);
        self.w32(base + 20, self.blk_off);
        self.w32(base + 40, sec);
        self.w32(base + 44, nsec);
        true
    }

    /// V3: retire the current block if it has packets and its timeout has
    /// passed; true when a block was handed over.
    pub fn retire(&mut self, now: u64) -> bool {
        if self.ver != TPACKET_V3 || self.pkts == 0 || self.frozen {
            return false;
        }
        if now < self.opened + self.tov_ns {
            return false;
        }
        self.close_block(true);
        true
    }

    /// Whether the process has something to read (packet_poll: the
    /// previous frame or block isn't the kernel's).
    pub fn readable(&self) -> bool {
        if self.ver == TPACKET_V3 {
            let prev = (self.head + self.block_nr - 1) % self.block_nr;
            self.r32(self.blk(prev) + 8) != TP_STATUS_KERNEL
        } else {
            let prev = (self.head + self.frame_nr - 1) % self.frame_nr;
            self.r32(self.frame_base(prev)) != TP_STATUS_KERNEL
        }
    }
}
