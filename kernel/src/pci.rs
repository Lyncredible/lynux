//! PCI configuration space access (mechanism #1) and bus scan.
use crate::arch::io::{inb, inl, inw, outb, outl, outw};
use crate::sync::SpinLock;
use alloc::vec::Vec;

/// Serializes the 0xcf8/0xcfc address-then-data pair across CPUs.
static CONFIG: SpinLock<()> = SpinLock::new(());

/// Each function found by the first scan, with its resources as sized
/// then (before any driver enabled it).
static DEVICES: SpinLock<Option<Vec<Info>>> = SpinLock::new(None);

/// A function's resources, as Linux's /proc/bus/pci/devices shows them.
#[derive(Clone, Copy, Debug)]
pub struct Info {
    pub dev: Dev,
    /// The interrupt line, 0 without an interrupt pin.
    pub irq: u8,
    /// The 6 BARs and the expansion ROM: (start | the BAR's flag bits, size).
    pub res: [(u64, u64); 7],
}

#[derive(Clone, Copy, Debug)]
pub struct Dev {
    pub bus: u8,
    pub slot: u8,
    pub func: u8,
    pub vendor: u16,
    pub device: u16,
}

fn addr(bus: u8, slot: u8, func: u8, off: u8) -> u32 {
    0x8000_0000
        | (bus as u32) << 16
        | (slot as u32) << 11
        | (func as u32) << 8
        | (off as u32 & 0xfc)
}

fn raw_read(bus: u8, slot: u8, func: u8, off: u8) -> u32 {
    let _g = CONFIG.lock();
    // SAFETY: configuration mechanism #1's ports; the lock keeps the
    // address and data accesses paired.
    unsafe {
        outl(0xcf8, addr(bus, slot, func, off));
        inl(0xcfc)
    }
}

pub fn read32(d: &Dev, off: u8) -> u32 {
    raw_read(d.bus, d.slot, d.func, off)
}

pub fn write32(d: &Dev, off: u8, v: u32) {
    d.write(off as usize, 4, v);
}

/// Configuration space accessed in naturally aligned 1-, 2- or 4-byte
/// transactions, as the hardware decodes them: a narrower write leaves
/// the rest of its dword (such as the status register's write-one-to-
/// clear bits beside the command register) untouched.
pub trait Config {
    fn read(&self, off: usize, width: usize) -> u32;
    fn write(&self, off: usize, width: usize, v: u32);
}

impl Config for Dev {
    fn read(&self, off: usize, width: usize) -> u32 {
        let _g = CONFIG.lock();
        let port = 0xcfc + (off & 3) as u16;
        // SAFETY: as raw_read; the data port is offset by the byte lane.
        unsafe {
            outl(0xcf8, addr(self.bus, self.slot, self.func, off as u8));
            match width {
                1 => inb(port) as u32,
                2 => inw(port) as u32,
                _ => inl(0xcfc),
            }
        }
    }
    fn write(&self, off: usize, width: usize, v: u32) {
        let _g = CONFIG.lock();
        let port = 0xcfc + (off & 3) as u16;
        // SAFETY: as read.
        unsafe {
            outl(0xcf8, addr(self.bus, self.slot, self.func, off as u8));
            match width {
                1 => outb(port, v as u8),
                2 => outw(port, v as u16),
                _ => outl(0xcfc, v),
            }
        }
    }
}

/// The transactions Linux's proc_bus_pci_read and proc_bus_pci_write make
/// for `len` bytes at `pos`: a byte to reach 2-byte alignment, a word to
/// reach 4, dwords, then a trailing word and byte. Each (offset, width).
pub fn split(pos: usize, len: usize) -> Vec<(usize, usize)> {
    let (mut pos, mut cnt) = (pos, len);
    let mut v = Vec::new();
    let mut step = |pos: &mut usize, cnt: &mut usize, w: usize| {
        v.push((*pos, w));
        *pos += w;
        *cnt -= w;
    };
    if pos & 1 != 0 && cnt > 0 {
        step(&mut pos, &mut cnt, 1);
    }
    if pos & 3 != 0 && cnt > 2 {
        step(&mut pos, &mut cnt, 2);
    }
    while cnt >= 4 {
        step(&mut pos, &mut cnt, 4);
    }
    if cnt >= 2 {
        step(&mut pos, &mut cnt, 2);
    }
    if cnt > 0 {
        step(&mut pos, &mut cnt, 1);
    }
    v
}

/// Read `buf.len()` bytes of configuration space at `pos`.
pub fn read_bytes(c: &impl Config, pos: usize, buf: &mut [u8]) {
    let mut i = 0;
    for (off, w) in split(pos, buf.len()) {
        let v = c.read(off, w);
        buf[i..i + w].copy_from_slice(&v.to_le_bytes()[..w]);
        i += w;
    }
}

/// Write `buf` to configuration space at `pos`.
pub fn write_bytes(c: &impl Config, pos: usize, buf: &[u8]) {
    let mut i = 0;
    for (off, w) in split(pos, buf.len()) {
        let mut b = [0u8; 4];
        b[..w].copy_from_slice(&buf[i..i + w]);
        c.write(off, w, u32::from_le_bytes(b));
        i += w;
    }
}

/// Size a BAR (or ROM, `rom`) at `off`: write all ones, read back the
/// mask, restore. Decoding must be off.
fn size_bar(d: &Dev, off: u8, rom: bool) -> (u32, u32) {
    let orig = read32(d, off);
    write32(d, off, if rom { 0xffff_f800 } else { u32::MAX });
    let mask = read32(d, off);
    write32(d, off, orig);
    (orig, mask)
}

/// Resources of `d`, sized with I/O and memory decoding off.
fn info_of(d: Dev) -> Info {
    let hdr = (read32(&d, 0x0c) >> 16) as u8 & 0x7f;
    let (nbars, rom_off) = match hdr {
        0 => (6, 0x30),
        1 => (2, 0x38),
        _ => (0, 0),
    };
    let cmd = d.read(4, 2);
    d.write(4, 2, cmd & !0x3);
    let mut res = [(0u64, 0u64); 7];
    let mut i = 0;
    while i < nbars {
        let (orig, mask) = size_bar(&d, 0x10 + 4 * i as u8, false);
        if orig & 1 == 1 {
            let m = mask & 0xffff_fffc;
            let size = if m == 0 {
                0
            } else {
                (!m).wrapping_add(1) & 0xffff
            };
            res[i] = ((orig & !0x3) as u64 | 1, size as u64);
        } else if orig & 0x6 == 0x4 && i + 1 < nbars {
            // 64-bit memory: the next BAR holds the high half.
            let (hi, hmask) = size_bar(&d, 0x14 + 4 * i as u8, false);
            let m = (hmask as u64) << 32 | (mask & 0xffff_fff0) as u64;
            let size = if m == 0 { 0 } else { (!m).wrapping_add(1) };
            res[i] = (
                (hi as u64) << 32 | (orig & !0xf) as u64 | (orig & 0xf) as u64,
                size,
            );
            i += 1;
        } else {
            let m = mask & 0xffff_fff0;
            let size = if m == 0 { 0 } else { (!m).wrapping_add(1) };
            res[i] = ((orig & !0xf) as u64 | (orig & 0xf) as u64, size as u64);
        }
        i += 1;
    }
    if rom_off != 0 {
        let (orig, mask) = size_bar(&d, rom_off, true);
        let m = mask & 0xffff_f800;
        let size = if m == 0 { 0 } else { (!m).wrapping_add(1) };
        res[6] = ((orig & 0xffff_f800) as u64 | (orig & 1) as u64, size as u64);
    }
    d.write(4, 2, cmd);
    let line = read32(&d, 0x3c);
    let irq = if (line >> 8) as u8 != 0 {
        line as u8
    } else {
        0
    };
    Info { dev: d, irq, res }
}

/// Every function with its resources, as found by the first scan.
pub fn devices() -> Vec<Info> {
    if DEVICES.lock().is_none() {
        scan();
    }
    DEVICES.lock().clone().unwrap_or_default()
}

/// Enable I/O, memory decoding and bus mastering (a 16-bit command write,
/// leaving the status register alone).
pub fn enable(d: &Dev) {
    let c = d.read(4, 2);
    d.write(4, 2, c | 0x7);
}

pub fn bar(d: &Dev, i: u8) -> u32 {
    read32(d, 0x10 + 4 * i)
}

/// All functions on buses 0..=255 with a valid vendor ID. The first scan
/// also sizes their resources (drivers enable devices only after it).
pub fn scan() -> Vec<Dev> {
    if let Some(v) = DEVICES.lock().as_ref() {
        return v.iter().map(|i| i.dev).collect();
    }
    let v = probe();
    let infos: Vec<Info> = v.iter().map(|d| info_of(*d)).collect();
    *DEVICES.lock() = Some(infos);
    v
}

fn probe() -> Vec<Dev> {
    let mut v = Vec::new();
    for bus in 0..=255u8 {
        for slot in 0..32u8 {
            for func in 0..8u8 {
                let id = raw_read(bus, slot, func, 0);
                if id & 0xffff == 0xffff {
                    if func == 0 {
                        break;
                    }
                    continue;
                }
                v.push(Dev {
                    bus,
                    slot,
                    func,
                    vendor: id as u16,
                    device: (id >> 16) as u16,
                });
                if func == 0 {
                    let hdr = raw_read(bus, slot, 0, 0x0c) >> 16;
                    if hdr & 0x80 == 0 {
                        break;
                    }
                }
            }
        }
    }
    v
}
