//! Block devices: legacy (0.9.5) virtio-blk over the PCI I/O BAR, synchronous
//! polled requests; exposed as /dev/vdX (major 254, 16 minors per disk) and
//! to filesystems. MBR and GPT partitions appear as /dev/vdXN (N <= 15).
use crate::arch::io::*;
use crate::errno::*;
use crate::fs::*;
use crate::mm::frame;
use crate::phys_to_virt;
use crate::sync::SpinLock;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{Ordering, fence};

const REG_DEV_FEATURES: u16 = 0x00;
const REG_GUEST_FEATURES: u16 = 0x04;
const REG_QUEUE_PFN: u16 = 0x08;
const REG_QUEUE_SIZE: u16 = 0x0c;
const REG_QUEUE_SEL: u16 = 0x0e;
const REG_QUEUE_NOTIFY: u16 = 0x10;
const REG_STATUS: u16 = 0x12;
const REG_CAPACITY: u16 = 0x14;

const F_FLUSH: u32 = 1 << 9;
const F_RO: u32 = 1 << 5;
const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2;
const T_IN: u32 = 0;
const T_OUT: u32 = 1;
const T_FLUSH: u32 = 4;

pub const SECTOR: usize = 512;
/// Largest transfer per request (bounce buffer size).
const MAX_IO: usize = 64 * 1024;
pub const MAJOR: u64 = 254;

#[repr(C)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

struct Vq {
    io: u16,
    size: u16,
    base: *mut u8,
    used_off: usize,
    last_used: u16,
    /// Physical: [0..16) request header, [16] status, [4096..) data bounce buffer.
    buf: u64,
}

unsafe impl Send for Vq {}

impl Vq {
    fn desc(&self, i: u16) -> *mut Desc {
        unsafe { (self.base as *mut Desc).add(i as usize) }
    }
    fn avail(&self, off: usize) -> *mut u16 {
        unsafe { self.base.add(16 * self.size as usize + off) as *mut u16 }
    }
    fn used_idx(&self) -> u16 {
        unsafe { read_volatile(self.base.add(self.used_off + 2) as *const u16) }
    }

    /// One request using `len` bytes of the bounce buffer (device-written if `rd`).
    fn request(&mut self, ty: u32, sector: u64, len: usize, rd: bool) -> KResult<()> {
        unsafe {
            let h = phys_to_virt(self.buf);
            write_volatile(h as *mut u32, ty);
            write_volatile(h.add(4) as *mut u32, 0);
            write_volatile(h.add(8) as *mut u64, sector);
            write_volatile(h.add(16), 0xff);
            write_volatile(
                self.desc(0),
                Desc {
                    addr: self.buf,
                    len: 16,
                    flags: DESC_F_NEXT,
                    next: 1,
                },
            );
            let st = if len > 0 {
                write_volatile(
                    self.desc(1),
                    Desc {
                        addr: self.buf + 4096,
                        len: len as u32,
                        flags: DESC_F_NEXT | if rd { DESC_F_WRITE } else { 0 },
                        next: 2,
                    },
                );
                2
            } else {
                1
            };
            write_volatile(
                self.desc(st),
                Desc {
                    addr: self.buf + 16,
                    len: 1,
                    flags: DESC_F_WRITE,
                    next: 0,
                },
            );
            let a = read_volatile(self.avail(2));
            write_volatile(self.avail(4 + 2 * (a % self.size) as usize), 0);
            fence(Ordering::SeqCst);
            write_volatile(self.avail(2), a.wrapping_add(1));
            fence(Ordering::SeqCst);
            outw(self.io + REG_QUEUE_NOTIFY, 0);
            while self.used_idx() == self.last_used {
                core::hint::spin_loop();
            }
            fence(Ordering::SeqCst);
            self.last_used = self.last_used.wrapping_add(1);
            // Acknowledge the (unused) interrupt so the line deasserts.
            let _ = inb(self.io + 0x13);
            if read_volatile(h.add(16)) != 0 {
                return Err(EIO);
            }
        }
        Ok(())
    }
}

pub struct Disk {
    pub name: String,
    pub sectors: u64,
    pub read_only: bool,
    /// Device number (MAJOR, 16 * disk + partition number).
    pub rdev: u64,
    flush: bool,
    /// The queue of a whole disk (None: a partition).
    vq: Option<SpinLock<Vq>>,
    /// A partition: its disk, first sector and number.
    pub part: Option<(Arc<Disk>, u64, u32)>,
    /// Test hook (sysfs lynux_fail_after): successful writes left before
    /// one write fails with EIO; -1 = off.
    pub fail_after: core::sync::atomic::AtomicI64,
    /// I/O done (/proc/diskstats): reads, sectors read, writes, sectors
    /// written, flushes. A partition's I/O counts on its disk too.
    pub io: [core::sync::atomic::AtomicU64; 5],
}

impl Disk {
    fn count(&self, ios: usize, sectors: usize, n: usize) {
        use core::sync::atomic::Ordering::Relaxed;
        self.io[ios].fetch_add(1, Relaxed);
        self.io[sectors].fetch_add((n / SECTOR) as u64, Relaxed);
    }

    /// The 17 I/O statistics fields of /proc/diskstats and sysfs `stat`
    /// (Linux's part_stat order); times, merges, in-flight and discards 0.
    pub fn stat_fields(&self) -> [u64; 17] {
        use core::sync::atomic::Ordering::Relaxed;
        let io: [u64; 5] = core::array::from_fn(|i| self.io[i].load(Relaxed));
        let mut f = [0; 17];
        (f[0], f[2], f[4], f[6], f[15]) = (io[0], io[1], io[2], io[3], io[4]);
        f
    }

    pub fn size(&self) -> u64 {
        self.sectors * SECTOR as u64
    }

    /// Read `buf.len()` bytes (a multiple of 512) starting at `sector`.
    pub fn read(&self, mut sector: u64, buf: &mut [u8]) -> KResult<()> {
        if !buf.len().is_multiple_of(SECTOR) || sector + (buf.len() / SECTOR) as u64 > self.sectors
        {
            return Err(EIO);
        }
        self.count(0, 1, buf.len());
        let vq = match (&self.vq, &self.part) {
            (Some(vq), _) => vq,
            (None, Some((d, start, _))) => return d.read(start + sector, buf),
            _ => return Err(EIO),
        };
        crate::task::acct::block_io(false, buf.len());
        let mut vq = vq.lock();
        for chunk in buf.chunks_mut(MAX_IO) {
            vq.request(T_IN, sector, chunk.len(), true)?;
            unsafe {
                core::ptr::copy_nonoverlapping(
                    phys_to_virt(vq.buf + 4096),
                    chunk.as_mut_ptr(),
                    chunk.len(),
                );
            }
            sector += (chunk.len() / SECTOR) as u64;
        }
        Ok(())
    }

    pub fn write(&self, mut sector: u64, buf: &[u8]) -> KResult<()> {
        if self.read_only {
            return Err(EROFS);
        }
        use core::sync::atomic::Ordering::Relaxed;
        match self.fail_after.load(Relaxed) {
            0 => {
                // One transient error, then writes work again.
                self.fail_after.store(-1, Relaxed);
                return Err(EIO);
            }
            n if n > 0 => self.fail_after.store(n - 1, Relaxed),
            _ => {}
        }
        if !buf.len().is_multiple_of(SECTOR) || sector + (buf.len() / SECTOR) as u64 > self.sectors
        {
            return Err(EIO);
        }
        self.count(2, 3, buf.len());
        let vq = match (&self.vq, &self.part) {
            (Some(vq), _) => vq,
            (None, Some((d, start, _))) => return d.write(start + sector, buf),
            _ => return Err(EIO),
        };
        crate::task::acct::block_io(true, buf.len());
        let mut vq = vq.lock();
        for chunk in buf.chunks(MAX_IO) {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    chunk.as_ptr(),
                    phys_to_virt(vq.buf + 4096),
                    chunk.len(),
                );
            }
            vq.request(T_OUT, sector, chunk.len(), false)?;
            sector += (chunk.len() / SECTOR) as u64;
        }
        Ok(())
    }

    pub fn flush(&self) -> KResult<()> {
        self.io[4].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        if let Some((d, _, _)) = &self.part {
            return d.flush();
        }
        if self.flush
            && let Some(vq) = &self.vq
        {
            vq.lock().request(T_FLUSH, 0, 0, false)?;
        }
        Ok(())
    }

    /// The whole disk this is (or is a partition of).
    pub fn whole(self: &Arc<Self>) -> Arc<Disk> {
        self.part
            .as_ref()
            .map_or_else(|| self.clone(), |p| p.0.clone())
    }

    /// Byte-granular read (read-modify on partial sectors).
    pub fn read_bytes(&self, off: u64, buf: &mut [u8]) -> KResult<()> {
        let s0 = off / SECTOR as u64;
        let end = off + buf.len() as u64;
        let s1 = end.div_ceil(SECTOR as u64);
        let mut tmp = alloc::vec![0u8; ((s1 - s0) as usize) * SECTOR];
        self.read(s0, &mut tmp)?;
        let o = (off - s0 * SECTOR as u64) as usize;
        buf.copy_from_slice(&tmp[o..o + buf.len()]);
        Ok(())
    }

    pub fn write_bytes(&self, off: u64, buf: &[u8]) -> KResult<()> {
        let s0 = off / SECTOR as u64;
        let end = off + buf.len() as u64;
        let s1 = end.div_ceil(SECTOR as u64);
        let mut tmp = alloc::vec![0u8; ((s1 - s0) as usize) * SECTOR];
        let o = (off - s0 * SECTOR as u64) as usize;
        if o != 0 || !buf.len().is_multiple_of(SECTOR) {
            self.read(s0, &mut tmp)?;
        }
        tmp[o..o + buf.len()].copy_from_slice(buf);
        self.write(s0, &tmp)
    }
}

static DISKS: SpinLock<Vec<Arc<Disk>>> = SpinLock::new(Vec::new());
/// Partitions of every disk, in disk then partition order.
static PARTS: SpinLock<Vec<Arc<Disk>>> = SpinLock::new(Vec::new());

/// Whole disks.
pub fn disks() -> Vec<Arc<Disk>> {
    DISKS.lock().clone()
}

/// Whole disks, each followed by its partitions.
pub fn all() -> Vec<Arc<Disk>> {
    let parts = PARTS.lock().clone();
    let mut v = Vec::new();
    for d in disks() {
        v.push(d.clone());
        v.extend(parts.iter().filter(|p| p.rdev & !15 == d.rdev).cloned());
    }
    v
}

pub fn by_rdev(rdev: u64) -> Option<Arc<Disk>> {
    if rdev >> 8 != MAJOR {
        return None;
    }
    if (rdev & 0xff).is_multiple_of(16) {
        return DISKS.lock().get(((rdev & 0xff) / 16) as usize).cloned();
    }
    PARTS.lock().iter().find(|p| p.rdev == rdev).cloned()
}

fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// The partition table of `d`: (number, first sector, sectors). GPT
/// (behind a protective MBR) or MBR primaries 1-4 and logical partitions
/// from 5 (extended containers themselves are not listed).
fn read_table(d: &Disk) -> KResult<Vec<(u32, u64, u64)>> {
    let mut mbr = [0u8; SECTOR];
    d.read(0, &mut mbr)?;
    let mut v = Vec::new();
    if mbr[510] != 0x55 || mbr[511] != 0xaa {
        return Ok(v);
    }
    let entry = |b: &[u8], k: usize| {
        let e = &b[446 + 16 * k..462 + 16 * k];
        (e[4], le32(e, 8) as u64, le32(e, 12) as u64)
    };
    if (0..4).any(|k| entry(&mbr, k).0 == 0xee) {
        let mut h = [0u8; SECTOR];
        d.read(1, &mut h)?;
        if &h[..8] != b"EFI PART" {
            return Ok(v);
        }
        let (lba, n, esz) = (le64(&h, 72), le32(&h, 80) as usize, le32(&h, 84) as usize);
        if !(128..=4096).contains(&esz) || n == 0 {
            return Ok(v);
        }
        let n = n.min(128);
        let mut t = alloc::vec![0u8; (n * esz).next_multiple_of(SECTOR)];
        d.read(lba, &mut t)?;
        for i in 0..n {
            let e = &t[i * esz..(i + 1) * esz];
            let (first, last) = (le64(e, 32), le64(e, 40));
            if e[..16].iter().all(|&x| x == 0) || last < first || i >= 15 {
                continue;
            }
            v.push((i as u32 + 1, first, last - first + 1));
        }
        return Ok(v);
    }
    let mut next = 5;
    for k in 0..4 {
        let (ty, start, count) = entry(&mbr, k);
        if ty == 0 || count == 0 {
            continue;
        }
        if !matches!(ty, 0x05 | 0x0f | 0x85) {
            v.push((k as u32 + 1, start, count));
            continue;
        }
        // Extended: a chain of EBRs, each with a logical partition (relative
        // to the EBR) and the next EBR (relative to the extended start).
        let mut ebr = start;
        for _ in 0..11 {
            let mut b = [0u8; SECTOR];
            d.read(ebr, &mut b)?;
            if b[510] != 0x55 || b[511] != 0xaa {
                break;
            }
            let (lty, ls, lc) = entry(&b, 0);
            if lty != 0 && lc != 0 && next <= 15 {
                v.push((next, ebr + ls, lc));
                next += 1;
            }
            let (nty, ns, _) = entry(&b, 1);
            if nty == 0 || ns == 0 {
                break;
            }
            ebr = start + ns;
        }
    }
    Ok(v)
}

/// Whether a filesystem uses `d`, the disk it is part of, or one of its
/// partitions.
pub fn busy(d: &Arc<Disk>) -> bool {
    use crate::fs::ext2::disk_in_use;
    let whole = d.whole();
    disk_in_use(d)
        || disk_in_use(&whole)
        || (d.part.is_none()
            && PARTS
                .lock()
                .clone()
                .iter()
                .any(|p| p.rdev & !15 == whole.rdev && disk_in_use(p)))
}

/// (Re)read `disk`'s partition table. EBUSY if a current partition is in
/// use by a filesystem.
pub fn rescan(disk: &Arc<Disk>) -> KResult<()> {
    let old: Vec<Arc<Disk>> = PARTS
        .lock()
        .iter()
        .filter(|p| p.rdev & !15 == disk.rdev)
        .cloned()
        .collect();
    if old.iter().any(crate::fs::ext2::disk_in_use) {
        return Err(EBUSY);
    }
    let table = read_table(disk)?;
    let parts: Vec<Arc<Disk>> = table
        .into_iter()
        .filter(|&(_, start, count)| start > 0 && start + count <= disk.sectors)
        .map(|(n, start, count)| {
            Arc::new(Disk {
                name: alloc::format!("{}{}", disk.name, n),
                sectors: count,
                read_only: disk.read_only,
                rdev: disk.rdev + n as u64,
                flush: disk.flush,
                vq: None,
                part: Some((disk.clone(), start, n)),
                fail_after: core::sync::atomic::AtomicI64::new(-1),
                io: Default::default(),
            })
        })
        .collect();
    let mut all = PARTS.lock();
    all.retain(|p| p.rdev & !15 != disk.rdev);
    all.extend(parts);
    all.sort_by_key(|p| p.rdev);
    Ok(())
}

fn probe_one(d: &crate::pci::Dev, idx: usize) -> Option<Disk> {
    crate::pci::enable(d);
    let bar = crate::pci::bar(d, 0);
    if bar & 1 == 0 {
        return None;
    }
    let io = (bar & !3) as u16;
    unsafe {
        outb(io + REG_STATUS, 0);
        outb(io + REG_STATUS, 1 | 2);
        let f = inl(io + REG_DEV_FEATURES);
        outl(io + REG_GUEST_FEATURES, f & (F_FLUSH | F_RO));
        outw(io + REG_QUEUE_SEL, 0);
        let size = inw(io + REG_QUEUE_SIZE);
        if size < 3 {
            return None;
        }
        let n = size as usize;
        let used_off = (16 * n + 6 + 2 * n).next_multiple_of(4096);
        let total = used_off + (6 + 8 * n).next_multiple_of(4096);
        let pa = frame::alloc_contig(total / 4096, 4096)?;
        core::ptr::write_bytes(phys_to_virt(pa), 0, total);
        let buf = frame::alloc_contig(1 + MAX_IO / 4096, 4096)?;
        outl(io + REG_QUEUE_PFN, (pa / 4096) as u32);
        // Interrupts are not used: ask the device not to raise them.
        write_volatile(phys_to_virt(pa).add(16 * n) as *mut u16, 1);
        outb(io + REG_STATUS, 1 | 2 | 4);
        let lo = inl(io + REG_CAPACITY) as u64;
        let hi = inl(io + REG_CAPACITY + 4) as u64;
        let name = alloc::format!("vd{}", (b'a' + idx as u8) as char);
        let sectors = lo | hi << 32;
        crate::kprintln!("virtio-blk: {} {} MiB", name, sectors / 2048);
        Some(Disk {
            name,
            sectors,
            read_only: f & F_RO != 0,
            rdev: crate::dev::mkdev(MAJOR, 16 * idx as u64),
            part: None,
            flush: f & F_FLUSH != 0,
            fail_after: core::sync::atomic::AtomicI64::new(-1),
            io: Default::default(),
            vq: Some(SpinLock::new(Vq {
                io,
                size,
                base: phys_to_virt(pa),
                used_off,
                last_used: 0,
                buf,
            })),
        })
    }
}

pub fn init() {
    let devs: Vec<_> = crate::pci::scan()
        .into_iter()
        .filter(|d| d.vendor == 0x1af4 && d.device == 0x1001)
        .collect();
    let mut v = DISKS.lock();
    for d in devs {
        let idx = v.len();
        if let Some(disk) = probe_one(&d, idx) {
            v.push(Arc::new(disk));
        }
    }
    let found = v.clone();
    drop(v);
    for d in found {
        if let Err(e) = rescan(&d) {
            crate::kprintln!("virtio-blk: {}: partition table: {:?}", d.name, e);
        }
        for p in PARTS.lock().iter().filter(|p| p.rdev & !15 == d.rdev) {
            crate::kprintln!("virtio-blk: {} {} MiB", p.name, p.sectors / 2048);
        }
    }
}

/// /dev/vdX opened: byte-addressed access to the whole disk.
struct BlkNode {
    disk: Arc<Disk>,
    inode: Arc<dyn Node>,
}

impl Node for BlkNode {
    crate::forward_inode_attrs!();
    fn fsync(&self) -> KResult<()> {
        self.disk.flush()
    }
    fn stat(&self) -> Stat {
        self.inode.stat()
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn seek_end(&self) -> u64 {
        self.disk.size()
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        let n = (buf.len() as u64).min(self.disk.size().saturating_sub(off)) as usize;
        if n > 0 {
            self.disk.read_bytes(off, &mut buf[..n])?;
        }
        Ok(n)
    }
    fn write_at(&self, off: u64, buf: &[u8], _nb: bool) -> KResult<usize> {
        if off >= self.disk.size() && !buf.is_empty() {
            return Err(ENOSPC);
        }
        let n = (buf.len() as u64).min(self.disk.size() - off) as usize;
        self.disk.write_bytes(off, &buf[..n])?;
        Ok(n)
    }
    fn ioctl(&self, cmd: u32, arg: u64) -> KResult<u64> {
        match cmd {
            0x1260 => {
                // BLKGETSIZE (sectors, unsigned long)
                crate::uaccess::write::<u64>(arg, self.disk.sectors)?;
                Ok(0)
            }
            0x80081272 => {
                // BLKGETSIZE64
                crate::uaccess::write::<u64>(arg, self.disk.size())?;
                Ok(0)
            }
            0x1268 | 0x127b => {
                // BLKSSZGET, BLKPBSZGET
                crate::uaccess::write::<i32>(arg, SECTOR as i32)?;
                Ok(0)
            }
            0x1261 => Ok(0), // BLKFLSBUF
            0x125d => {
                crate::uaccess::write::<i32>(arg, self.disk.read_only as i32)?; // BLKROGET
                Ok(0)
            }
            0x125f => {
                // BLKRRPART: whole disks only; then /dev and /sys follow.
                if self.disk.part.is_some() {
                    return Err(EINVAL);
                }
                if !crate::task::cred::capable(crate::ns::CAP_SYS_ADMIN) {
                    return Err(EACCES);
                }
                rescan(&self.disk)?;
                crate::init::sync_block_nodes();
                crate::fs::sysfs::sync_block();
                Ok(0)
            }
            _ => Err(ENOTTY),
        }
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

pub fn open(inode: Arc<dyn Node>, rdev: u64) -> KResult<Arc<dyn Node>> {
    let disk = by_rdev(rdev).ok_or(ENXIO)?;
    Ok(Arc::new(BlkNode { disk, inode }))
}
