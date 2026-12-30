//! /dev/kmsg (char 1:11): the kernel log as records, as Linux. Each read
//! returns one record, "PRI,SEQ,USEC,-;TEXT\n", with a cursor per open
//! file; a reader overtaken by the ring gets EPIPE once and resumes at the
//! oldest record. Each write adds one record ("<N>" sets the level; the
//! facility defaults to user), as kernel.printk_devkmsg lets it.
use crate::console;
use crate::errno::*;
use crate::fs::*;
use crate::sync::SpinLock;
use crate::task::wait::{WaitError, wait_event};
use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering::Relaxed};

pub const RDEV: u64 = 0x10b;
const CAP_SYSLOG: u32 = 34;

/// kernel.printk_devkmsg: what becomes of writes.
static WRITES: AtomicU8 = AtomicU8::new(RATELIMIT);
const RATELIMIT: u8 = 0;
const OFF: u8 = 2;
/// A file's writes within PERIOD that are kept, when limited.
const BURST: u32 = 10;
const PERIOD: u64 = 5_000_000_000;

static BOOT_LOCKED: AtomicBool = AtomicBool::new(false);
const MODES: [&str; 3] = ["ratelimit", "on", "off"];

/// Linux accepts a recognized prefix and locks the sysctl until reboot.
pub fn boot_mode(value: &str) {
    if let Some(mode) = MODES.iter().position(|name| value.starts_with(name)) {
        WRITES.store(mode as u8, Relaxed);
        BOOT_LOCKED.store(true, Relaxed);
    }
}

pub fn mode_name() -> &'static str {
    MODES[WRITES.load(Relaxed) as usize]
}

/// Set kernel.printk_devkmsg to `text`: it begins with one of the words, and
/// the write was of one more byte (devkmsg_sysctl_set_loglvl).
pub fn set_writes(text: &[u8], written: usize) -> KResult<()> {
    if BOOT_LOCKED.load(Relaxed) {
        return Err(EINVAL);
    }
    let w = MODES
        .iter()
        .position(|n| text.starts_with(n.as_bytes()) && written == n.len() + 1)
        .ok_or(EINVAL)?;
    WRITES.store(w as u8, Relaxed);
    Ok(())
}

/// Whether the caller may do syslog(2)'s action `ty`: without
/// kernel.dmesg_restrict anyone reads the log (READ_ALL) and its size.
pub fn may_syslog(ty: i32) -> KResult<()> {
    let open = matches!(ty, 3 | 10) && !crate::fs::procfs::dmesg_restrict();
    if open || crate::task::cred::ns_capable(&crate::userns::init(), CAP_SYSLOG) {
        return Ok(());
    }
    Err(EPERM)
}

pub struct Kmsg {
    inode: Arc<dyn Node>,
    /// Position and sequence number of the next record to read.
    cur: SpinLock<(u64, u64)>,
    limit: SpinLock<Limit>,
}

/// The writes of the period begun at `since`, and those not kept in all.
#[derive(Default)]
struct Limit {
    since: u64,
    kept: u32,
    missed: u32,
}

impl Drop for Kmsg {
    fn drop(&mut self) {
        let missed = self.limit.lock().missed;
        if missed > 0 {
            let mut text = b"printk: ".to_vec();
            text.extend_from_slice(crate::task::current().inner.lock().comm.as_bytes());
            text.extend(
                format!(": {missed} output lines suppressed due to ratelimiting").into_bytes(),
            );
            console::log_record(4, &text);
        }
    }
}

pub fn open(inode: Arc<dyn Node>, flags: u32) -> KResult<Arc<dyn Node>> {
    if WRITES.load(Relaxed) == OFF {
        return Err(EPERM);
    }
    if flags & 3 != crate::fd::O_WRONLY {
        may_syslog(3)?;
    }
    let log = console::log();
    let p = log.kmsg_start();
    let cur = (p, log.seq_of(p));
    drop(log);
    Ok(Arc::new(Kmsg {
        inode,
        cur: SpinLock::new(cur),
        limit: SpinLock::new(Limit::default()),
    }))
}

/// "PRI,SEQ,USEC,-;TEXT\n" from a ring line "<PRI>[SECS.USECS] TEXT".
fn format(line: &[u8], seq: u64) -> Vec<u8> {
    let (mut pri, mut usec, mut text) = (6u32, 0u64, line);
    // The ASCII prefix only: the text may be any bytes.
    let head = line
        .windows(2)
        .position(|w| w == b"] ")
        .map_or(&line[..0], |e| &line[..e + 2]);
    let s = core::str::from_utf8(head).unwrap_or("");
    if let Some(rest) = s.strip_prefix('<')
        && let Some((p, rest)) = rest.split_once('>')
        && let Some(rest) = rest.strip_prefix('[')
        && let Some((t, rest)) = rest.split_once("] ")
        && let Some((secs, us)) = t.trim().split_once('.')
    {
        pri = p.parse().unwrap_or(6);
        usec = secs.parse::<u64>().unwrap_or(0) * 1_000_000 + us.parse::<u64>().unwrap_or(0);
        text = &line[head.len() - rest.len()..];
    }
    let mut out = format!("{pri},{seq},{usec},-;").into_bytes();
    for &c in text {
        if !(0x20..0x7f).contains(&c) || c == b'\\' {
            out.extend_from_slice(format!("\\x{c:02x}").as_bytes());
        } else {
            out.push(c);
        }
    }
    out.push(b'\n');
    out
}

impl Kmsg {
    /// Count a write (___ratelimit).
    fn within_limit(&self) -> bool {
        let now = crate::arch::time::monotonic_ns();
        let mut l = self.limit.lock();
        if l.since == 0 || now > l.since + PERIOD {
            l.since = now;
            l.kept = 0;
        }
        if l.kept < BURST {
            l.kept += 1;
            return true;
        }
        l.missed += 1;
        false
    }

    /// The next record, formatted, or Err(EPIPE) when overtaken. With
    /// `take`, move past it (after EPIPE: to the oldest record kept).
    fn next(&self, take: bool) -> Option<KResult<Vec<u8>>> {
        let log = console::log();
        let mut cur = self.cur.lock();
        if log.lost(cur.0) {
            if take {
                let p = log.kmsg_start();
                *cur = (p, log.seq_of(p));
            }
            return Some(Err(EPIPE));
        }
        let (line, next) = log.record(cur.0)?;
        let out = format(&line, cur.1);
        if take {
            *cur = (next, cur.1 + 1);
        }
        Some(Ok(out))
    }
}

impl Node for Kmsg {
    crate::forward_inode_attrs!();
    fn stat(&self) -> Stat {
        self.inode.stat()
    }
    fn open(self: Arc<Self>, _flags: u32) -> KResult<Arc<dyn Node>> {
        Ok(self)
    }
    /// Unpositioned (the cursor is ours): a blocking read holds no file
    /// position lock.
    fn is_stream(&self) -> bool {
        true
    }
    fn pread_ok(&self) -> bool {
        true
    }
    fn read_at(&self, _off: u64, buf: &mut [u8], nb: bool) -> KResult<usize> {
        let r = wait_event(&[&console::READERS], None, true, || {
            match self.next(false) {
                None if nb => Some(Err(EAGAIN)),
                None => None,
                Some(Err(e)) => {
                    let _ = self.next(true); // EPIPE once, then resume
                    Some(Err(e))
                }
                Some(Ok(rec)) => {
                    // As Linux, the record is consumed even when it does
                    // not fit.
                    let _ = self.next(true);
                    if rec.len() > buf.len() {
                        return Some(Err(EINVAL));
                    }
                    buf[..rec.len()].copy_from_slice(&rec);
                    Some(Ok(rec.len()))
                }
            }
        });
        match r {
            Ok(r) => r,
            Err(WaitError::Interrupted) => Err(ERESTARTSYS),
            Err(_) => Err(EAGAIN),
        }
    }
    fn write_at(&self, _off: u64, buf: &[u8], _nb: bool) -> KResult<usize> {
        let how = WRITES.load(Relaxed);
        if how == OFF || (how == RATELIMIT && !self.within_limit()) {
            return Ok(buf.len());
        }
        // "<N>": level N & 7; its facility, if non-zero (else user).
        let default = console::LEVELS[1].load(Relaxed) as u32 & 7;
        let (mut level, mut fac, mut text) = (default, 1u32, buf);
        if buf.first() == Some(&b'<')
            && let Some(end) = buf.iter().position(|&c| c == b'>')
            && let Some(n) = core::str::from_utf8(&buf[1..end])
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
        {
            level = n & 7;
            if n >> 3 != 0 {
                fac = n >> 3;
            }
            text = &buf[end + 1..];
        }
        // As Linux (printk "%s"), the text ends at a NUL.
        let text = &text[..text.iter().position(|&c| c == 0).unwrap_or(text.len())];
        let text = text.strip_suffix(b"\n").unwrap_or(text);
        console::log_record(fac << 3 | level, text);
        Ok(buf.len())
    }
    fn poll(&self) -> u16 {
        match self.next(false) {
            Some(Ok(_)) => POLL_READ,
            Some(Err(_)) => POLL_READ | POLLERR | POLLPRI,
            None => 0,
        }
    }
    fn seek(&self, off: i64, whence: u32) -> Option<KResult<u64>> {
        if off != 0 {
            return Some(Err(ESPIPE));
        }
        let log = console::log();
        let p = match whence {
            0 => log.kmsg_start(),
            3 => log.kmsg_clear(), // SEEK_DATA: after the last CLEAR
            2 => log.kmsg_end(),
            _ => return Some(Err(EINVAL)),
        };
        *self.cur.lock() = (p, log.seq_of(p));
        Some(Ok(0))
    }
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}
