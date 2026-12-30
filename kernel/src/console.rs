//! Kernel log output: the serial console, and a ring buffer that syslog(2)
//! reads (dmesg). Ring lines carry Linux's "<6>[secs.usecs] " prefix.
use crate::sync::SpinLock;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicI32, Ordering::Relaxed};

pub const LOG_SIZE: usize = 64 * 1024;

/// The log ring. Positions are absolute byte counts since boot: `head`
/// bytes were written, and the last `LOG_SIZE` of them are kept, at
/// `buf[pos % LOG_SIZE]`. As Linux's syslog_seq and clear_seq, the READ
/// cursor (`read`) and the CLEAR boundary (`clear`) are independent.
pub struct Log {
    buf: [u8; LOG_SIZE],
    head: u64,
    /// Newlines written: the sequence number of the next record.
    lines: u64,
    read: u64,
    clear: u64,
    at_line_start: bool,
}

static LOCK: SpinLock<Log> = SpinLock::new(Log {
    buf: [0; LOG_SIZE],
    head: 0,
    lines: 0,
    read: 0,
    clear: 0,
    at_line_start: true,
});

/// Linux's console_printk, as kernel.printk shows it: the level below which
/// messages reach the console, that of /dev/kmsg writes without one, the
/// lowest the first may be set to by syslog(2), and its default.
pub static LEVELS: [AtomicI32; 4] = [
    AtomicI32::new(7),
    AtomicI32::new(4),
    AtomicI32::new(1),
    AtomicI32::new(7),
];
/// The console's level before SYSLOG_ACTION_CONSOLE_OFF, or -1.
static SAVED: AtomicI32 = AtomicI32::new(-1);

/// Console and /dev/kmsg boot parameters.
pub fn boot_level(cmdline: &str) {
    for a in cmdline.split(' ') {
        let level = match a {
            "quiet" => Some(4),
            "debug" => Some(10),
            _ => a.strip_prefix("loglevel=").and_then(|v| v.parse().ok()),
        };
        if a == "--" {
            break; // the rest is init's
        }
        if let Some(value) = a.strip_prefix("printk.devkmsg=") {
            crate::kmsg::boot_mode(value);
        }
        if let Some(l) = level {
            LEVELS[0].store(l, Relaxed);
        }
    }
}

/// SYSLOG_ACTION_CONSOLE_OFF, _ON and _LEVEL.
pub fn console_off() {
    let _ = SAVED.compare_exchange(-1, LEVELS[0].load(Relaxed), Relaxed, Relaxed);
    LEVELS[0].store(LEVELS[2].load(Relaxed), Relaxed);
}
pub fn console_on() {
    let l = SAVED.swap(-1, Relaxed);
    if l != -1 {
        LEVELS[0].store(l, Relaxed);
    }
}
pub fn console_level(l: i32) {
    LEVELS[0].store(l.max(LEVELS[2].load(Relaxed)), Relaxed);
    SAVED.store(-1, Relaxed);
}

/// Readers blocked in SYSLOG_ACTION_READ; `WRITTEN` says to wake them. The
/// wake is left to the timer interrupt, as printing may happen anywhere
/// (scheduler, interrupt handlers).
pub static READERS: crate::task::wait::WaitQueue = crate::task::wait::WaitQueue::new();
static WRITTEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Called from the timer interrupt.
pub fn wake_readers() {
    if WRITTEN.swap(false, core::sync::atomic::Ordering::Relaxed) {
        READERS.wake_all();
        crate::task::wait::poll_wake(); // poll/epoll on /dev/kmsg
    }
}

impl Log {
    fn push(&mut self, b: u8) {
        self.buf[(self.head % LOG_SIZE as u64) as usize] = b;
        self.head += 1;
        self.lines += (b == b'\n') as u64;
    }

    fn at(&self, p: u64) -> u8 {
        self.buf[(p % LOG_SIZE as u64) as usize]
    }

    /// The start of the first whole record at or after `p`.
    fn line_start(&self, p: u64) -> u64 {
        let p = p.max(self.first());
        if p == 0 || (p > self.first() && self.at(p - 1) == b'\n') {
            return p;
        }
        (p..self.head)
            .find(|&q| self.at(q) == b'\n')
            .map_or(self.head, |q| q + 1)
    }

    /// Where /dev/kmsg readers start: the oldest record kept (SEEK_SET),
    /// the first after the last CLEAR (SEEK_DATA), or the next one to be
    /// written (SEEK_END).
    pub fn kmsg_start(&self) -> u64 {
        self.line_start(0)
    }

    /// The messages kept, as shown on a console (no `<pri>` prefixes).
    pub fn text(&self) -> alloc::vec::Vec<u8> {
        let mut v = alloc::vec::Vec::new();
        let mut start = true;
        let mut skip = false;
        for p in self.line_start(0)..self.head {
            let c = self.at(p);
            if start && c == b'<' {
                skip = true;
            }
            start = false;
            if skip {
                skip = c != b'>';
                continue;
            }
            v.push(c);
            start = c == b'\n';
        }
        v
    }
    pub fn kmsg_clear(&self) -> u64 {
        self.line_start(self.clear)
    }
    pub fn kmsg_end(&self) -> u64 {
        if self.at_line_start {
            return self.head;
        }
        (self.first()..self.head)
            .rev()
            .find(|&q| self.at(q) == b'\n')
            .map_or(self.head, |q| q + 1)
    }

    /// The sequence number of the record starting at `pos`.
    pub fn seq_of(&self, pos: u64) -> u64 {
        self.lines - (pos..self.head).filter(|&q| self.at(q) == b'\n').count() as u64
    }

    /// Whether `pos` was overwritten.
    pub fn lost(&self, pos: u64) -> bool {
        pos < self.first()
    }

    /// The complete record at `pos` (without its newline) and the next
    /// record's position.
    pub fn record(&self, pos: u64) -> Option<(alloc::vec::Vec<u8>, u64)> {
        if self.lost(pos) {
            return None;
        }
        let end = (pos..self.head).find(|&q| self.at(q) == b'\n')?;
        Some((self.bytes(pos, end), end + 1))
    }

    /// The oldest position still kept.
    fn first(&self) -> u64 {
        self.head.saturating_sub(LOG_SIZE as u64)
    }

    fn bytes(&self, from: u64, to: u64) -> alloc::vec::Vec<u8> {
        (from..to)
            .map(|p| match self.buf[(p % LOG_SIZE as u64) as usize] {
                NL_IN_RECORD => b'\n',
                c => c,
            })
            .collect()
    }

    /// Drop a partial first line from `v`, when `v` was cut at its start.
    fn whole_lines(mut v: alloc::vec::Vec<u8>) -> alloc::vec::Vec<u8> {
        if let Some(p) = v.iter().position(|&c| c == b'\n') {
            v.drain(..=p);
        }
        v
    }

    /// The last `n` bytes (at most) since the CLEAR boundary, starting at a
    /// line boundary (READ_ALL, READ_CLEAR).
    pub fn tail(&self, n: usize) -> alloc::vec::Vec<u8> {
        let start = self.clear.max(self.first());
        let from = self.head.saturating_sub(n as u64).max(start);
        let v = self.bytes(from, self.head);
        if from > start || (from == self.first() && from > 0) {
            Self::whole_lines(v)
        } else {
            v
        }
    }

    /// Take up to `n` unread bytes (READ). When the reader fell behind the
    /// ring, it resumes at the first whole line still kept.
    pub fn take(&mut self, n: usize) -> alloc::vec::Vec<u8> {
        let mut from = self.read.max(self.first());
        if self.read < self.first() {
            if let Some(nl) =
                (from..self.head).find(|&p| self.buf[(p % LOG_SIZE as u64) as usize] == b'\n')
            {
                if nl + 1 < self.head {
                    from = nl + 1;
                }
            }
        }
        let to = (from + n as u64).min(self.head);
        self.read = to;
        self.bytes(from, to)
    }

    /// CLEAR: later READ_ALLs start here. Unread data stays for READ.
    pub fn clear(&mut self) {
        self.clear = self.head;
    }

    pub fn unread(&self) -> usize {
        (self.head - self.read.max(self.first())) as usize
    }
}

/// Add a record from userspace (/dev/kmsg) with syslog priority `pri`, on
/// a line of its own; it goes to the console too. The bytes are kept as
/// given (no NULs); inner newlines are stored as NUL (`NL_IN_RECORD`) so
/// the record stays one ring line.
pub fn log_record(pri: u32, text: &[u8]) {
    let mut g = LOCK.lock();
    if !g.at_line_start {
        // The kernel's own unfinished line, shown as it is.
        Out(Some(&mut g), None, shown(None)).put(b'\n', b'\n');
    }
    let mut out = Out(Some(&mut g), Some(pri), shown(Some(pri)));
    for &c in text {
        out.put(c, if c == b'\n' { NL_IN_RECORD } else { c });
    }
    out.put(b'\n', b'\n');
    WRITTEN.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// A newline inside a record, in the ring; read back as '\n'.
const NL_IN_RECORD: u8 = 0;

/// The kernel log, for syslog(2).
pub fn log() -> crate::sync::SpinLockGuard<'static, Log> {
    LOCK.lock()
}

/// Console output, also logged unless the log is None; `.1` is the syslog
/// priority of the lines written (default 6, kernel info).
/// `.2`: whether the console shows it, as a panic always.
struct Out<'a>(Option<&'a mut Log>, Option<u32>, bool);

/// Whether the console shows messages of priority `pri`.
fn shown(pri: Option<u32>) -> bool {
    ((pri.unwrap_or(6) & 7) as i32) < LEVELS[0].load(Relaxed)
}

impl Write for Out<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            self.put(b, if b == 0 { b' ' } else { b });
        }
        if self.2 {
            crate::vt::kwrite(s.as_bytes());
        }
        Ok(())
    }
}

impl Out<'_> {
    /// `b` to the console, `r` to the ring.
    fn put(&mut self, b: u8, r: u8) {
        if self.2 {
            if b == b'\n' {
                crate::serial::write_byte(b'\r');
            }
            crate::serial::write_byte(b);
        }
        if let Some(log) = self.0.as_deref_mut() {
            if log.at_line_start {
                log.at_line_start = false;
                let ns = crate::arch::time::monotonic_ns();
                let mut p = Prefix([0; 32], 0);
                let _ = write!(
                    p,
                    "<{}>[{:5}.{:06}] ",
                    self.1.unwrap_or(6),
                    ns / 1_000_000_000,
                    ns / 1000 % 1_000_000
                );
                for &c in &p.0[..p.1] {
                    log.push(c);
                }
            }
            log.push(r);
            if r == b'\n' {
                log.at_line_start = true;
            }
        }
    }
}

/// A small fixed buffer to format the line prefix into.
struct Prefix([u8; 32], usize);
impl Write for Prefix {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let b = s.as_bytes();
        let n = b.len().min(self.0.len() - self.1);
        self.0[self.1..self.1 + n].copy_from_slice(&b[..n]);
        self.1 += n;
        Ok(())
    }
}

pub fn _print(args: fmt::Arguments) {
    let mut g = LOCK.lock();
    let _ = Out(Some(&mut g), None, shown(None)).write_fmt(args);
    WRITTEN.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// Used by the panic handler: bypass the lock.
pub fn _print_nolock(args: fmt::Arguments) {
    let _ = Out(None, None, true).write_fmt(args);
}

#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => ($crate::console::_print(format_args!($($arg)*)));
}

#[macro_export]
macro_rules! kprintln {
    () => ($crate::kprint!("\n"));
    ($($arg:tt)*) => ($crate::kprint!("{}\n", format_args!($($arg)*)));
}

/// In-kernel test (`test=klog`): after the ring wraps, short READs never
/// come back empty while bytes are unread, and resume on a line boundary.
pub fn ktest() {
    let mut i = 0;
    while log().head < 2 * LOG_SIZE as u64 + 1000 {
        crate::kprintln!("klog fill line {}", i);
        i += 1;
    }
    let mut g = log();
    assert!(g.read < g.first());
    // The first byte READ returns starts a record.
    let v = g.take(1);
    assert_eq!(v, b"<");
    let mut total = 1;
    for n in [1usize, 16, 7, 100].iter().cycle() {
        if g.unread() == 0 {
            break;
        }
        let v = g.take(*n);
        assert!(!v.is_empty(), "empty READ with {} unread", g.unread());
        total += v.len();
    }
    assert!(total > LOG_SIZE - 200 && total <= LOG_SIZE);
    // Fall behind again, then advance byte by byte until the oldest kept
    // byte is a newline: a one-byte READ must skip it, not return nothing.
    drop(g);
    while {
        let g = log();
        g.read >= g.first()
    } {
        crate::kprintln!("klog fill line {}", i);
        i += 1;
    }
    loop {
        let g = log();
        if g.buf[(g.first() % LOG_SIZE as u64) as usize] == b'\n' {
            break;
        }
        drop(g);
        crate::kprint!("x");
    }
    let mut g = log();
    assert!(g.read < g.first());
    let v = g.take(1);
    assert_eq!(v, b"<");
}
