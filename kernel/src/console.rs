//! Kernel log output: the serial console, and a ring buffer that syslog(2)
//! reads (dmesg). Ring lines carry Linux's "<6>[secs.usecs] " prefix.
use crate::sync::SpinLock;
use core::fmt::{self, Write};

pub const LOG_SIZE: usize = 64 * 1024;

/// The log ring. Positions are absolute byte counts since boot: `head`
/// bytes were written, and the last `LOG_SIZE` of them are kept, at
/// `buf[pos % LOG_SIZE]`. As Linux's syslog_seq and clear_seq, the READ
/// cursor (`read`) and the CLEAR boundary (`clear`) are independent.
pub struct Log {
    buf: [u8; LOG_SIZE],
    head: u64,
    read: u64,
    clear: u64,
    at_line_start: bool,
}

static LOCK: SpinLock<Log> = SpinLock::new(Log {
    buf: [0; LOG_SIZE],
    head: 0,
    read: 0,
    clear: 0,
    at_line_start: true,
});

/// Readers blocked in SYSLOG_ACTION_READ; `WRITTEN` says to wake them. The
/// wake is left to the timer interrupt, as printing may happen anywhere
/// (scheduler, interrupt handlers).
pub static READERS: crate::task::wait::WaitQueue = crate::task::wait::WaitQueue::new();
static WRITTEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Called from the timer interrupt.
pub fn wake_readers() {
    if WRITTEN.swap(false, core::sync::atomic::Ordering::Relaxed) {
        READERS.wake_all();
    }
}

impl Log {
    fn push(&mut self, b: u8) {
        self.buf[(self.head % LOG_SIZE as u64) as usize] = b;
        self.head += 1;
    }

    /// The oldest position still kept.
    fn first(&self) -> u64 {
        self.head.saturating_sub(LOG_SIZE as u64)
    }

    fn bytes(&self, from: u64, to: u64) -> alloc::vec::Vec<u8> {
        (from..to)
            .map(|p| self.buf[(p % LOG_SIZE as u64) as usize])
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

/// The kernel log, for syslog(2).
pub fn log() -> crate::sync::SpinLockGuard<'static, Log> {
    LOCK.lock()
}

struct Out<'a>(Option<&'a mut Log>);
impl Write for Out<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            if b == b'\n' {
                crate::serial::write_byte(b'\r');
            }
            crate::serial::write_byte(b);
            if let Some(log) = self.0.as_deref_mut() {
                if log.at_line_start {
                    log.at_line_start = false;
                    let ns = crate::arch::time::monotonic_ns();
                    let mut p = Prefix([0; 32], 0);
                    let _ = write!(
                        p,
                        "<6>[{:5}.{:06}] ",
                        ns / 1_000_000_000,
                        ns / 1000 % 1_000_000
                    );
                    for &c in &p.0[..p.1] {
                        log.push(c);
                    }
                }
                log.push(b);
                if b == b'\n' {
                    log.at_line_start = true;
                }
            }
        }
        Ok(())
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
    let _ = Out(Some(&mut g)).write_fmt(args);
    WRITTEN.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// Used by the panic handler: bypass the lock.
pub fn _print_nolock(args: fmt::Arguments) {
    let _ = Out(None).write_fmt(args);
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
