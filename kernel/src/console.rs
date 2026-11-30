//! Kernel log output: the serial console, and a ring buffer that syslog(2)
//! reads (dmesg). Ring lines carry Linux's "<6>[secs.usecs] " prefix.
use crate::sync::SpinLock;
use core::fmt::{self, Write};

pub const LOG_SIZE: usize = 64 * 1024;

/// The log ring: `buf[(start + i) % LOG_SIZE]` for i < len; `unread` bytes
/// at its end are not yet taken by SYSLOG_ACTION_READ.
pub struct Log {
    buf: [u8; LOG_SIZE],
    start: usize,
    len: usize,
    unread: usize,
    at_line_start: bool,
}

static LOCK: SpinLock<Log> = SpinLock::new(Log {
    buf: [0; LOG_SIZE],
    start: 0,
    len: 0,
    unread: 0,
    at_line_start: true,
});

impl Log {
    fn push(&mut self, b: u8) {
        let end = (self.start + self.len) % LOG_SIZE;
        self.buf[end] = b;
        if self.len == LOG_SIZE {
            self.start = (self.start + 1) % LOG_SIZE;
        } else {
            self.len += 1;
        }
        self.unread = (self.unread + 1).min(self.len);
    }

    /// The last `n` bytes (at most), starting at a line boundary when cut.
    pub fn tail(&self, n: usize) -> alloc::vec::Vec<u8> {
        let n = n.min(self.len);
        let mut v: alloc::vec::Vec<u8> = (self.len - n..self.len)
            .map(|i| self.buf[(self.start + i) % LOG_SIZE])
            .collect();
        if n < self.len {
            if let Some(p) = v.iter().position(|&c| c == b'\n') {
                v.drain(..=p);
            }
        }
        v
    }

    /// Take up to `n` unread bytes.
    pub fn take(&mut self, n: usize) -> alloc::vec::Vec<u8> {
        let n = n.min(self.unread);
        let from = self.len - self.unread;
        self.unread -= n;
        (from..from + n)
            .map(|i| self.buf[(self.start + i) % LOG_SIZE])
            .collect()
    }

    pub fn clear(&mut self) {
        self.start = (self.start + self.len) % LOG_SIZE;
        self.len = 0;
        self.unread = 0;
    }

    pub fn unread(&self) -> usize {
        self.unread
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
