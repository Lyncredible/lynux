//! Virtual terminals on the VGA text screen: tty1-tty6 (/dev/tty0 is the
//! active one), each an 80x25 screen with the Linux console's common escape
//! sequences (TERM=linux), shown when active. /dev/vcsN and /dev/vcsaN read
//! a screen's text and attributes. Alt+Fn (kbd.rs) or VT_ACTIVATE switch.
use crate::errno::*;
use crate::fs::*;
use crate::sync::SpinLock;
use crate::task::wait::{WaitQueue, wait_event};
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub const NVT: usize = 6;
pub const ROWS: usize = 25;
pub const COLS: usize = 80;
const DEF_ATTR: u8 = 0x07;

#[derive(Clone, Copy, PartialEq)]
enum Parse {
    Normal,
    Esc,
    Csi,
    Osc,
    /// ESC ( x and similar: one more byte to skip.
    Skip,
}

struct Screen {
    cells: [u16; ROWS * COLS],
    x: usize,
    y: usize,
    /// Wrap before the next printable (cursor sits past the last column).
    wrap: bool,
    fg: u8,
    bg: u8,
    bold: bool,
    blink: bool,
    reverse: bool,
    saved: (usize, usize, u8, u8, bool, bool),
    top: usize,
    bot: usize,
    cursor_on: bool,
    autowrap: bool,
    insert: bool,
    state: Parse,
    params: [u32; 16],
    np: usize,
    private: bool,
    /// UTF-8 sequence in progress: code point so far and bytes left.
    utf: (u32, u8),
    /// Replies to queries (DSR, DA), fed to the terminal's input later.
    reply: VecDeque<u8>,
    /// Cells changed since the last update of the VGA memory.
    dirty: Option<(usize, usize)>,
    kd_mode: i32,
    kb_mode: i32,
}

impl Screen {
    const fn new() -> Screen {
        Screen {
            cells: [(DEF_ATTR as u16) << 8 | b' ' as u16; ROWS * COLS],
            x: 0,
            y: 0,
            wrap: false,
            fg: 7,
            bg: 0,
            bold: false,
            blink: false,
            reverse: false,
            saved: (0, 0, 7, 0, false, false),
            top: 0,
            bot: ROWS - 1,
            cursor_on: true,
            autowrap: true,
            insert: false,
            state: Parse::Normal,
            params: [0; 16],
            np: 0,
            private: false,
            utf: (0, 0),
            reply: VecDeque::new(),
            dirty: None,
            kd_mode: 0,
            kb_mode: 3, // K_UNICODE
        }
    }

    fn attr(&self) -> u8 {
        let (mut f, mut b) = (self.fg, self.bg);
        if self.reverse {
            core::mem::swap(&mut f, &mut b);
        }
        if self.bold {
            f |= 8;
        }
        (b & 7) << 4 | f | if self.blink { 0x80 } else { 0 }
    }

    fn blank(&self) -> u16 {
        // Erased cells take the background colour only.
        let b = if self.reverse { self.fg } else { self.bg };
        ((b & 7) as u16) << 12 | (7 << 8) | b' ' as u16
    }

    fn touch(&mut self, a: usize, b: usize) {
        self.dirty = Some(match self.dirty {
            Some((x, y)) => (x.min(a), y.max(b)),
            None => (a, b),
        });
    }

    fn set(&mut self, i: usize, v: u16) {
        self.cells[i] = v;
        self.touch(i, i + 1);
    }

    fn fill(&mut self, a: usize, b: usize) {
        let v = self.blank();
        for c in &mut self.cells[a..b] {
            *c = v;
        }
        if a < b {
            self.touch(a, b);
        }
    }

    /// Scroll rows top..=bot up by n (new blank rows at the bottom).
    fn scroll_up(&mut self, top: usize, n: usize) {
        let bot = self.bot;
        let n = n.min(bot + 1 - top);
        self.cells
            .copy_within((top + n) * COLS..(bot + 1) * COLS, top * COLS);
        self.fill((bot + 1 - n) * COLS, (bot + 1) * COLS);
        self.touch(top * COLS, (bot + 1) * COLS);
    }

    fn scroll_down(&mut self, top: usize, n: usize) {
        let bot = self.bot;
        let n = n.min(bot + 1 - top);
        self.cells
            .copy_within(top * COLS..(bot + 1 - n) * COLS, (top + n) * COLS);
        self.fill(top * COLS, (top + n) * COLS);
        self.touch(top * COLS, (bot + 1) * COLS);
    }

    fn lf(&mut self) {
        if self.y == self.bot {
            self.scroll_up(self.top, 1);
        } else if self.y < ROWS - 1 {
            self.y += 1;
        }
    }

    fn ri(&mut self) {
        if self.y == self.top {
            self.scroll_down(self.top, 1);
        } else if self.y > 0 {
            self.y -= 1;
        }
    }

    fn put(&mut self, ch: u8) {
        if self.wrap && self.autowrap {
            self.x = 0;
            self.lf();
        }
        self.wrap = false;
        let i = self.y * COLS + self.x;
        if self.insert {
            let end = (self.y + 1) * COLS;
            self.cells.copy_within(i..end - 1, i + 1);
            self.touch(i, end);
        }
        let v = (self.attr() as u16) << 8 | ch as u16;
        self.set(i, v);
        if self.x == COLS - 1 {
            self.wrap = true;
        } else {
            self.x += 1;
        }
    }

    fn p(&self, i: usize, def: u32) -> u32 {
        if i < self.np && self.params[i] != 0 {
            self.params[i]
        } else {
            def
        }
    }

    fn goto(&mut self, x: usize, y: usize) {
        self.x = x.min(COLS - 1);
        self.y = y.min(ROWS - 1);
        self.wrap = false;
    }

    fn reset(&mut self) {
        let reply = core::mem::take(&mut self.reply);
        let (k, b) = (self.kd_mode, self.kb_mode);
        *self = Screen::new();
        self.reply = reply;
        self.kd_mode = k;
        self.kb_mode = b;
        self.touch(0, ROWS * COLS);
    }

    fn sgr(&mut self) {
        let n = self.np.max(1);
        let mut i = 0;
        while i < n {
            let v = if i < self.np { self.params[i] } else { 0 };
            // ANSI colour order to VGA's.
            const MAP: [u8; 8] = [0, 4, 2, 6, 1, 5, 3, 7];
            match v {
                0 => {
                    (self.fg, self.bg) = (7, 0);
                    (self.bold, self.blink, self.reverse) = (false, false, false);
                }
                1 => self.bold = true,
                2 | 22 => self.bold = false,
                5 => self.blink = true,
                25 => self.blink = false,
                7 => self.reverse = true,
                27 => self.reverse = false,
                30..=37 => self.fg = MAP[(v - 30) as usize],
                39 => self.fg = 7,
                40..=47 => self.bg = MAP[(v - 40) as usize],
                49 => self.bg = 0,
                90..=97 => self.fg = MAP[(v - 90) as usize] | 8,
                100..=107 => self.bg = MAP[(v - 100) as usize],
                38 | 48 => {
                    // 38;5;n (256 colours: the first 16 kept) or 38;2;r;g;b.
                    let c = match self.params.get(i + 1) {
                        Some(5) if i + 2 < self.np => {
                            let c = self.params[i + 2];
                            i += 2;
                            (c < 16).then(|| MAP[(c & 7) as usize] | if c >= 8 { 8 } else { 0 })
                        }
                        Some(2) => {
                            i += 4;
                            None
                        }
                        _ => None,
                    };
                    if let Some(c) = c {
                        if v == 38 {
                            self.fg = c;
                        } else {
                            self.bg = c & 7;
                        }
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }

    fn csi(&mut self, f: u8) {
        let (x, y) = (self.x, self.y);
        match f {
            b'A' => self.goto(x, y.saturating_sub(self.p(0, 1) as usize)),
            b'B' | b'e' => self.goto(x, y + self.p(0, 1) as usize),
            b'C' | b'a' => self.goto(x + self.p(0, 1) as usize, y),
            b'D' => self.goto(x.saturating_sub(self.p(0, 1) as usize), y),
            b'E' => self.goto(0, y + self.p(0, 1) as usize),
            b'F' => self.goto(0, y.saturating_sub(self.p(0, 1) as usize)),
            b'G' | b'`' => self.goto(self.p(0, 1) as usize - 1, y),
            b'd' => self.goto(x, self.p(0, 1) as usize - 1),
            b'H' | b'f' => self.goto(self.p(1, 1) as usize - 1, self.p(0, 1) as usize - 1),
            b'J' => {
                let i = y * COLS + x;
                match self.p(0, 0) {
                    0 => self.fill(i, ROWS * COLS),
                    1 => self.fill(0, i + 1),
                    _ => self.fill(0, ROWS * COLS),
                }
            }
            b'K' => {
                let (a, i, b) = (y * COLS, y * COLS + x, (y + 1) * COLS);
                match self.p(0, 0) {
                    0 => self.fill(i, b),
                    1 => self.fill(a, i + 1),
                    _ => self.fill(a, b),
                }
            }
            b'L' | b'M' if (self.top..=self.bot).contains(&y) => {
                let n = self.p(0, 1) as usize;
                if f == b'L' {
                    self.scroll_down(y, n);
                } else {
                    self.scroll_up(y, n);
                }
                self.x = 0;
            }
            b'P' | b'@' | b'X' => {
                let i = y * COLS + x;
                let end = (y + 1) * COLS;
                let n = (self.p(0, 1) as usize).min(end - i);
                match f {
                    b'P' => {
                        self.cells.copy_within(i + n..end, i);
                        self.fill(end - n, end);
                    }
                    b'@' => {
                        self.cells.copy_within(i..end - n, i + n);
                        self.fill(i, i + n);
                    }
                    _ => self.fill(i, i + n),
                }
                self.touch(i, end);
            }
            b'm' => self.sgr(),
            b'r' => {
                let t = self.p(0, 1) as usize - 1;
                let b = (self.p(1, ROWS as u32) as usize - 1).min(ROWS - 1);
                if t < b {
                    (self.top, self.bot) = (t, b);
                    self.goto(0, 0);
                }
            }
            b's' => self.save(),
            b'u' => self.restore(),
            b'h' | b'l' => {
                let on = f == b'h';
                for i in 0..self.np.max(1) {
                    match (self.private, self.params[i]) {
                        (true, 25) => self.cursor_on = on,
                        (true, 7) => self.autowrap = on,
                        (false, 4) => self.insert = on,
                        _ => {}
                    }
                }
            }
            b'n' => match self.p(0, 0) {
                5 => self.reply.extend(b"\x1b[0n"),
                6 => {
                    let r = alloc::format!("\x1b[{};{}R", self.y + 1, self.x + 1);
                    self.reply.extend(r.bytes());
                }
                _ => {}
            },
            b'c' if !self.private => self.reply.extend(b"\x1b[?6c"),
            _ => {}
        }
    }

    fn save(&mut self) {
        self.saved = (self.x, self.y, self.fg, self.bg, self.bold, self.reverse);
    }

    fn restore(&mut self) {
        let (x, y, f, b, bo, r) = self.saved;
        self.goto(x, y);
        (self.fg, self.bg, self.bold, self.reverse) = (f, b, bo, r);
    }

    fn byte(&mut self, c: u8) {
        match self.state {
            Parse::Normal => {}
            Parse::Skip => {
                self.state = Parse::Normal;
                return;
            }
            Parse::Osc => {
                // Until BEL or ESC (ST).
                if c == 7 {
                    self.state = Parse::Normal;
                } else if c == 0x1b {
                    self.state = Parse::Esc;
                }
                return;
            }
            Parse::Esc => {
                self.state = Parse::Normal;
                match c {
                    b'[' => {
                        self.state = Parse::Csi;
                        self.np = 0;
                        self.params = [0; 16];
                        self.private = false;
                    }
                    b']' => self.state = Parse::Osc,
                    b'(' | b')' | b'#' | b'%' => self.state = Parse::Skip,
                    b'7' => self.save(),
                    b'8' => self.restore(),
                    b'D' => self.lf(),
                    b'E' => {
                        self.x = 0;
                        self.lf();
                    }
                    b'M' => self.ri(),
                    b'c' => self.reset(),
                    b'Z' => self.reply.extend(b"\x1b[?6c"),
                    _ => {}
                }
                return;
            }
            Parse::Csi => {
                match c {
                    b'0'..=b'9' => {
                        if self.np == 0 {
                            self.np = 1;
                        }
                        let p = &mut self.params[self.np - 1];
                        *p = p.saturating_mul(10).saturating_add((c - b'0') as u32);
                    }
                    b';' => {
                        if self.np == 0 {
                            self.np = 1;
                        }
                        if self.np < 16 {
                            self.np += 1;
                        }
                    }
                    b'?' | b'>' | b'=' => self.private = true,
                    0x20..=0x2f => {} // intermediates
                    0x40..=0x7e => {
                        self.state = Parse::Normal;
                        self.csi(c);
                    }
                    0x18 | 0x1a => self.state = Parse::Normal,
                    _ => self.control(c),
                }
                return;
            }
        }
        if c < 0x20 || c == 0x7f {
            self.utf = (0, 0);
            self.control(c);
            return;
        }
        // UTF-8 to the VGA font (code page 437).
        if c < 0x80 {
            self.utf = (0, 0);
            self.put(c);
        } else if c & 0xc0 == 0x80 {
            if self.utf.1 == 0 {
                return;
            }
            self.utf.0 = self.utf.0 << 6 | (c & 0x3f) as u32;
            self.utf.1 -= 1;
            if self.utf.1 == 0 {
                self.put(cp437(self.utf.0));
            }
        } else {
            self.utf = match c {
                0xc0..=0xdf => ((c & 0x1f) as u32, 1),
                0xe0..=0xef => ((c & 0x0f) as u32, 2),
                _ => ((c & 0x07) as u32, 3),
            };
        }
    }

    fn control(&mut self, c: u8) {
        match c {
            b'\n' | 0x0b | 0x0c => {
                self.wrap = false;
                self.lf();
            }
            b'\r' => self.goto(0, self.y),
            8 => {
                if self.wrap {
                    self.wrap = false;
                } else if self.x > 0 {
                    self.x -= 1;
                }
            }
            b'\t' => self.goto(((self.x / 8) + 1) * 8, self.y),
            0x1b => self.state = Parse::Esc,
            0x9b => self.state = Parse::Csi,
            _ => {}
        }
    }
}

/// A Unicode code point in the VGA font (code page 437), else '?'.
fn cp437(u: u32) -> u8 {
    const T: &[(u32, u8)] = &[
        (0xa0, 0xff),
        (0xa1, 0xad),
        (0xa2, 0x9b),
        (0xa3, 0x9c),
        (0xa5, 0x9d),
        (0xa7, 0x15),
        (0xab, 0xae),
        (0xb0, 0xf8),
        (0xb1, 0xf1),
        (0xb2, 0xfd),
        (0xb5, 0xe6),
        (0xb6, 0x14),
        (0xb7, 0xfa),
        (0xbb, 0xaf),
        (0xbc, 0xac),
        (0xbd, 0xab),
        (0xbf, 0xa8),
        (0xc4, 0x8e),
        (0xc5, 0x8f),
        (0xc7, 0x80),
        (0xc9, 0x90),
        (0xd1, 0xa5),
        (0xd6, 0x99),
        (0xdc, 0x9a),
        (0xdf, 0xe1),
        (0xe0, 0x85),
        (0xe1, 0xa0),
        (0xe2, 0x83),
        (0xe4, 0x84),
        (0xe5, 0x86),
        (0xe7, 0x87),
        (0xe8, 0x8a),
        (0xe9, 0x82),
        (0xea, 0x88),
        (0xeb, 0x89),
        (0xec, 0x8d),
        (0xed, 0xa1),
        (0xee, 0x8c),
        (0xef, 0x8b),
        (0xf1, 0xa4),
        (0xf2, 0x95),
        (0xf3, 0xa2),
        (0xf4, 0x93),
        (0xf6, 0x94),
        (0xf7, 0xf6),
        (0xf9, 0x97),
        (0xfa, 0xa3),
        (0xfb, 0x96),
        (0xfc, 0x81),
        (0xff, 0x98),
        (0x2022, 0x07),
        (0x2190, 0x1b),
        (0x2191, 0x18),
        (0x2192, 0x1a),
        (0x2193, 0x19),
        (0x2500, 0xc4),
        (0x2502, 0xb3),
        (0x250c, 0xda),
        (0x2510, 0xbf),
        (0x2514, 0xc0),
        (0x2518, 0xd9),
        (0x251c, 0xc3),
        (0x2524, 0xb4),
        (0x252c, 0xc2),
        (0x2534, 0xc1),
        (0x253c, 0xc5),
        (0x2550, 0xcd),
        (0x2551, 0xba),
        (0x2554, 0xc9),
        (0x2557, 0xbb),
        (0x255a, 0xc8),
        (0x255d, 0xbc),
        (0x256d, 0xda),
        (0x256e, 0xbf),
        (0x256f, 0xd9),
        (0x2570, 0xc0),
        (0x2580, 0xdf),
        (0x2584, 0xdc),
        (0x2588, 0xdb),
        (0x2591, 0xb0),
        (0x2592, 0xb1),
        (0x2593, 0xb2),
        (0x25a0, 0xfe),
        (0x25b2, 0x1e),
        (0x25ba, 0x10),
        (0x25bc, 0x1f),
        (0x25c4, 0x11),
        (0x2713, 0xfb),
        (0x2714, 0xfb),
    ];
    T.binary_search_by_key(&u, |e| e.0)
        .map(|i| T[i].1)
        .unwrap_or(b'?')
}

struct Vts {
    s: [Screen; NVT],
}

static VTS: SpinLock<Vts> = SpinLock::new(Vts {
    s: [const { Screen::new() }; NVT],
});
/// The active VT (1-based).
static ACTIVE: AtomicUsize = AtomicUsize::new(1);
/// Kernel messages are shown on the active VT (console=tty0 or ttyN).
pub static KCONSOLE: AtomicBool = AtomicBool::new(false);
/// /dev/console is VT n (console=ttyN, or tty0: the active one); 0: serial.
pub static CONSOLE_VT: AtomicUsize = AtomicUsize::new(0);
static ACTIVATED: WaitQueue = WaitQueue::new();
static READY: AtomicBool = AtomicBool::new(false);

fn vga() -> *mut u16 {
    crate::phys_to_virt(0xb8000) as *mut u16
}

/// Copy changed cells of the active screen to VGA memory; place the cursor.
fn show(n: usize, s: &mut Screen) {
    if !READY.load(Ordering::Relaxed) || ACTIVE.load(Ordering::Relaxed) != n {
        s.dirty = None;
        return;
    }
    if let Some((a, b)) = s.dirty.take() {
        for i in a..b.min(ROWS * COLS) {
            unsafe { vga().add(i).write_volatile(s.cells[i]) };
        }
    }
    let pos = (s.y * COLS + s.x.min(COLS - 1)) as u16;
    use crate::arch::io::outb;
    unsafe {
        outb(0x3d4, 0x0a);
        outb(0x3d5, if s.cursor_on { 0x0e } else { 0x20 });
        outb(0x3d4, 0x0e);
        outb(0x3d5, (pos >> 8) as u8);
        outb(0x3d4, 0x0f);
        outb(0x3d5, pos as u8);
    }
}

/// Output to VT `n` (1-based).
pub fn write(n: usize, b: &[u8]) {
    let mut v = VTS.lock();
    let s = &mut v.s[n - 1];
    for &c in b {
        s.byte(c);
    }
    show(n, s);
}

/// Kernel messages (console=tty0): the active VT; never blocks.
pub fn kwrite(b: &[u8]) {
    if !KCONSOLE.load(Ordering::Relaxed) {
        return;
    }
    let n = ACTIVE.load(Ordering::Relaxed);
    if let Some(mut v) = VTS.try_lock() {
        let s = &mut v.s[n - 1];
        for &c in b {
            if c == b'\n' {
                s.byte(b'\r');
            }
            s.byte(c);
        }
        show(n, s);
    }
}

/// Pending replies of VT `n` (to feed to its input).
pub fn take_replies(n: usize) -> Vec<u8> {
    VTS.lock().s[n - 1].reply.drain(..).collect()
}

pub fn active() -> usize {
    ACTIVE.load(Ordering::Relaxed)
}

/// Show VT `n`.
pub fn activate(n: usize) -> KResult<()> {
    if !(1..=NVT).contains(&n) {
        return Err(ENXIO);
    }
    let mut v = VTS.lock();
    ACTIVE.store(n, Ordering::SeqCst);
    let s = &mut v.s[n - 1];
    s.touch(0, ROWS * COLS);
    show(n, s);
    drop(v);
    ACTIVATED.wake_all();
    Ok(())
}

pub fn wait_active(n: usize) -> KResult<()> {
    if !(1..=NVT).contains(&n) {
        return Err(ENXIO);
    }
    wait_event(&[&ACTIVATED], None, true, || (active() == n).then_some(())).map_err(|_| EINTR)
}

pub fn kd_mode(n: usize) -> i32 {
    VTS.lock().s[n - 1].kd_mode
}

pub fn set_kd_mode(n: usize, m: i32) {
    VTS.lock().s[n - 1].kd_mode = m;
}

pub fn kb_mode(n: usize) -> i32 {
    VTS.lock().s[n - 1].kb_mode
}

pub fn set_kb_mode(n: usize, m: i32) {
    VTS.lock().s[n - 1].kb_mode = m;
}

/// Parse console= and start showing VT 1 (with the boot messages so far,
/// when kernel messages go to it).
pub fn init(cmdline: &str) {
    for a in cmdline.split(' ') {
        let Some(c) = a.strip_prefix("console=") else {
            continue;
        };
        let c = c.split(',').next().unwrap_or("");
        if let Some(n) = c.strip_prefix("tty").and_then(|n| n.parse::<usize>().ok())
            && n <= NVT
        {
            KCONSOLE.store(true, Ordering::Relaxed);
            CONSOLE_VT.store(n.max(1), Ordering::Relaxed);
            if n > 0 {
                ACTIVE.store(n, Ordering::Relaxed);
            }
        } else {
            // The last console= is /dev/console.
            CONSOLE_VT.store(0, Ordering::Relaxed);
        }
    }
    {
        let mut v = VTS.lock();
        for s in v.s.iter_mut() {
            s.touch(0, ROWS * COLS);
        }
    }
    READY.store(true, Ordering::SeqCst);
    if KCONSOLE.load(Ordering::Relaxed) {
        let text = crate::console::log().text();
        kwrite(&text);
    } else {
        let n = active();
        let mut v = VTS.lock();
        show(n, &mut v.s[n - 1]);
    }
}

/// /dev/vcs[N] (text) and /dev/vcsa[N] (header, then character and
/// attribute pairs); N = 0: the active VT.
struct Vcs {
    n: usize,
    attrs: bool,
    inode: Arc<dyn Node>,
}

impl Vcs {
    fn image(&self) -> Vec<u8> {
        let n = if self.n == 0 { active() } else { self.n };
        let v = VTS.lock();
        let s = &v.s[n - 1];
        if !self.attrs {
            return s.cells.iter().map(|&c| c as u8).collect();
        }
        let mut b = Vec::with_capacity(4 + 2 * ROWS * COLS);
        b.extend([ROWS as u8, COLS as u8, s.x.min(COLS - 1) as u8, s.y as u8]);
        for &c in s.cells.iter() {
            b.extend(c.to_le_bytes());
        }
        b
    }
}

impl Node for Vcs {
    crate::forward_inode_attrs!();
    fn stat(&self) -> Stat {
        self.inode.stat()
    }
    fn open(self: Arc<Self>, _f: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    fn is_stream(&self) -> bool {
        false // positioned reads, as Linux's vcs
    }
    fn poll(&self) -> u16 {
        POLL_READ | POLL_WRITE | POLLPRI
    }
    fn can_poll(&self) -> bool {
        true
    }
    fn seek_end(&self) -> u64 {
        (if self.attrs {
            4 + 2 * ROWS * COLS
        } else {
            ROWS * COLS
        }) as u64
    }
    fn read_at(&self, off: u64, buf: &mut [u8], _nb: bool) -> KResult<usize> {
        let img = self.image();
        let off = (off as usize).min(img.len());
        let n = buf.len().min(img.len() - off);
        buf[..n].copy_from_slice(&img[off..off + n]);
        Ok(n)
    }
    fn write_at(&self, _off: u64, _buf: &[u8], _nb: bool) -> KResult<usize> {
        Err(EPERM)
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

/// Open /dev/vcs* (major 7).
pub fn open_vcs(inode: Arc<dyn Node>, rdev: u64) -> KResult<Arc<dyn Node>> {
    let m = (rdev & 0xff) as usize;
    let (n, attrs) = if m >= 128 {
        (m - 128, true)
    } else {
        (m, false)
    };
    if n > NVT {
        return Err(ENXIO);
    }
    Ok(Arc::new(Vcs { n, attrs, inode }))
}
