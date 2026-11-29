//! Legacy 8259 PIC, remapped to vectors 0x20..0x2f.
use super::io::{inb, outb};

pub const IRQ_BASE: u8 = 0x20;

pub fn init() {
    unsafe {
        outb(0x20, 0x11);
        outb(0xa0, 0x11);
        outb(0x21, IRQ_BASE);
        outb(0xa1, IRQ_BASE + 8);
        outb(0x21, 4);
        outb(0xa1, 2);
        outb(0x21, 1);
        outb(0xa1, 1);
        outb(0x21, 0xff);
        outb(0xa1, 0xff);
    }
}

pub fn unmask(irq: u8) {
    unsafe {
        if irq < 8 {
            outb(0x21, inb(0x21) & !(1 << irq));
        } else {
            outb(0xa1, inb(0xa1) & !(1 << (irq - 8)));
            outb(0x21, inb(0x21) & !(1 << 2));
        }
    }
}

pub fn eoi(irq: u8) {
    unsafe {
        if irq >= 8 {
            outb(0xa0, 0x20);
        }
        outb(0x20, 0x20);
    }
}
