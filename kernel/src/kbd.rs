//! PS/2 keyboard (i8042, IRQ 1): scancode set 1 (the controller translates)
//! with a US layout, as the Linux console's default keymap: bytes and
//! escape sequences go to the active VT; Alt+F1..F6 switch VTs.
use crate::arch::io::{inb, outb};
use crate::sync::SpinLock;

const DATA: u16 = 0x60;
const STATUS: u16 = 0x64;

struct Kbd {
    e0: bool,
    shift: u8,
    ctrl: u8,
    alt: u8,
    caps: bool,
}

static KBD: SpinLock<Kbd> = SpinLock::new(Kbd {
    e0: false,
    shift: 0,
    ctrl: 0,
    alt: 0,
    caps: false,
});

// Set 1 make codes 0x00..0x3a: unshifted and shifted characters (0: none).
const NORMAL: &[u8; 0x3a] =
    b"\0\x1b1234567890-=\x7f\tqwertyuiop[]\r\0asdfghjkl;'`\0\\zxcvbnm,./\0*\0 ";
const SHIFTED: &[u8; 0x3a] =
    b"\0\x1b!@#$%^&*()_+\x7f\tQWERTYUIOP{}\r\0ASDFGHJKL:\"~\0|ZXCVBNM<>?\0*\0 ";

fn wait_write() {
    for _ in 0..100_000 {
        if unsafe { inb(STATUS) } & 2 == 0 {
            return;
        }
    }
}

fn wait_read() -> bool {
    for _ in 0..100_000 {
        if unsafe { inb(STATUS) } & 1 != 0 {
            return true;
        }
    }
    false
}

/// Enable the keyboard port and its interrupt (the firmware left the
/// controller translating to set 1).
pub fn init() {
    unsafe {
        if inb(STATUS) == 0xff {
            return; // no controller
        }
        while inb(STATUS) & 1 != 0 {
            inb(DATA);
        }
        wait_write();
        outb(STATUS, 0x20); // read the configuration byte
        if !wait_read() {
            return;
        }
        let cfg = inb(DATA);
        wait_write();
        outb(STATUS, 0x60);
        wait_write();
        // Port 1 interrupt and clock on, translation kept.
        outb(DATA, (cfg | 1) & !0x10);
        wait_write();
        outb(STATUS, 0xae);
    }
    crate::arch::pic::unmask(1);
}

/// IRQ 1: drain the controller.
pub fn irq() {
    loop {
        let st = unsafe { inb(STATUS) };
        if st & 1 == 0 {
            break;
        }
        let b = unsafe { inb(DATA) };
        if st & 0x20 != 0 {
            continue; // mouse
        }
        scancode(b);
    }
}

fn scancode(b: u8) {
    let mut out: [u8; 8] = [0; 8];
    let mut n = 0;
    let mut push = |s: &[u8]| {
        for &c in s {
            if n < out.len() {
                out[n] = c;
                n += 1;
            }
        }
    };
    let mut switch = 0;
    {
        let mut k = KBD.lock();
        if b == 0xe0 {
            k.e0 = true;
            return;
        }
        let e0 = core::mem::take(&mut k.e0);
        let up = b & 0x80 != 0;
        let code = b & 0x7f;
        let bit = if e0 { 2 } else { 1 };
        match code {
            0x2a | 0x36 if !e0 => {
                // Shift (e0 2a/aa: fake shifts around some keys).
                let bit = if code == 0x2a { 1 } else { 2 };
                if up {
                    k.shift &= !bit;
                } else {
                    k.shift |= bit;
                }
                return;
            }
            0x2a | 0x36 => return,
            0x1d => {
                if up {
                    k.ctrl &= !bit;
                } else {
                    k.ctrl |= bit;
                }
                return;
            }
            0x38 => {
                if up {
                    k.alt &= !bit;
                } else {
                    k.alt |= bit;
                }
                return;
            }
            _ => {}
        }
        if up {
            return;
        }
        let (shift, ctrl, alt) = (k.shift != 0, k.ctrl != 0, k.alt != 0);
        if e0 {
            let seq: &[u8] = match code {
                0x48 => b"\x1b[A",
                0x50 => b"\x1b[B",
                0x4d => b"\x1b[C",
                0x4b => b"\x1b[D",
                0x47 => b"\x1b[1~",
                0x4f => b"\x1b[4~",
                0x49 => b"\x1b[5~",
                0x51 => b"\x1b[6~",
                0x52 => b"\x1b[2~",
                0x53 => b"\x1b[3~",
                0x1c => b"\r",
                0x35 => b"/",
                _ => b"",
            };
            push(seq);
        } else {
            match code {
                0x3a => k.caps = !k.caps,
                0x3b..=0x44 | 0x57 | 0x58 => {
                    let f = match code {
                        0x57 => 11,
                        0x58 => 12,
                        c => (c - 0x3a) as usize,
                    };
                    if alt {
                        switch = f;
                    } else {
                        const F: [&[u8]; 12] = [
                            b"\x1b[[A",
                            b"\x1b[[B",
                            b"\x1b[[C",
                            b"\x1b[[D",
                            b"\x1b[[E",
                            b"\x1b[17~",
                            b"\x1b[18~",
                            b"\x1b[19~",
                            b"\x1b[20~",
                            b"\x1b[21~",
                            b"\x1b[23~",
                            b"\x1b[24~",
                        ];
                        push(F[f - 1]);
                    }
                }
                0x47..=0x53 => {
                    // Keypad (NumLock on).
                    const KP: &[u8; 13] = b"789-456+1230.";
                    push(&[KP[(code - 0x47) as usize]]);
                }
                c if (c as usize) < NORMAL.len() => {
                    let lower = NORMAL[c as usize];
                    let letter = lower.is_ascii_lowercase();
                    let mut ch = if shift ^ (letter && k.caps) {
                        SHIFTED[c as usize]
                    } else {
                        lower
                    };
                    if ch == 0 {
                        return;
                    }
                    if ctrl {
                        ch = match lower {
                            b'a'..=b'z' | b'[' | b'\\' | b']' => lower & 0x1f,
                            b'2' | b' ' => 0,
                            b'6' => 0x1e,
                            b'-' | b'/' => 0x1f,
                            0x7f => 8,
                            _ => ch,
                        };
                    }
                    if alt {
                        push(b"\x1b");
                    }
                    push(&[ch]);
                }
                _ => {}
            }
        }
    }
    if switch > 0 {
        let _ = crate::vt::activate(switch);
        return;
    }
    if n > 0 && crate::task::has_current() {
        crate::tty::vt_input(crate::vt::active(), &out[..n]);
    }
}
