//! PCI configuration space access (mechanism #1) and bus scan.
use crate::arch::io::{inl, outl};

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

pub fn read32(d: &Dev, off: u8) -> u32 {
    unsafe {
        outl(0xcf8, addr(d.bus, d.slot, d.func, off));
        inl(0xcfc)
    }
}

pub fn write32(d: &Dev, off: u8, v: u32) {
    unsafe {
        outl(0xcf8, addr(d.bus, d.slot, d.func, off));
        outl(0xcfc, v);
    }
}

/// Enable I/O, memory decoding and bus mastering.
pub fn enable(d: &Dev) {
    let c = read32(d, 4);
    write32(d, 4, (c & 0xffff_0000) | (c & 0xffff) | 0x7);
}

pub fn bar(d: &Dev, i: u8) -> u32 {
    read32(d, 0x10 + 4 * i)
}

/// All functions on buses 0..=255 with a valid vendor ID.
pub fn scan() -> alloc::vec::Vec<Dev> {
    let mut v = alloc::vec::Vec::new();
    for bus in 0..=255u8 {
        for slot in 0..32u8 {
            for func in 0..8u8 {
                let id = unsafe {
                    outl(0xcf8, addr(bus, slot, func, 0));
                    inl(0xcfc)
                };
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
                    let hdr = unsafe {
                        outl(0xcf8, addr(bus, slot, 0, 0x0c));
                        inl(0xcfc) >> 16
                    };
                    if hdr & 0x80 == 0 {
                        break;
                    }
                }
            }
        }
    }
    v
}
