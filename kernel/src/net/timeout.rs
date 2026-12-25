//! SO_RCVTIMEO and SO_SNDTIMEO. Both timeval ABIs use two signed
//! 64-bit fields on x86-64. Store ticks like Linux's sk_{rcv,snd}timeo
//! so even values too large for a nanosecond deadline round-trip.
use crate::arch::time::{HZ, monotonic_ns};
use crate::errno::*;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

const INFINITE: u64 = i64::MAX as u64;
const TICK_US: u64 = 1_000_000 / HZ;

pub struct Timeout(AtomicU64);

impl Default for Timeout {
    fn default() -> Self {
        Self(AtomicU64::new(INFINITE))
    }
}

impl Timeout {
    pub fn set(&self, [sec, us]: [i64; 2]) -> KResult<()> {
        if !(0..1_000_000).contains(&us) {
            return Err(EDOM);
        }
        let ticks = if sec < 0 {
            // Disabled blocking and unlimited blocking both read back as zero.
            0
        } else if (sec == 0 && us == 0) || sec as u64 >= INFINITE / HZ - 1 {
            INFINITE
        } else {
            sec as u64 * HZ + (us as u64).div_ceil(TICK_US)
        };
        self.0.store(ticks, Ordering::Relaxed);
        Ok(())
    }

    pub fn bytes(&self) -> Vec<u8> {
        let ticks = self.0.load(Ordering::Relaxed);
        let ticks = if ticks == INFINITE { 0 } else { ticks };
        let mut v = (ticks / HZ).to_le_bytes().to_vec();
        v.extend_from_slice(&((ticks % HZ) * TICK_US).to_le_bytes());
        v
    }

    pub(super) fn deadline(&self) -> Option<u64> {
        let ticks = self.0.load(Ordering::Relaxed);
        (ticks != INFINITE)
            .then(|| monotonic_ns().saturating_add(ticks.saturating_mul(1_000_000_000 / HZ)))
    }
}

/// SO_TIMESTAMP, SO_TIMESTAMPNS and their _NEW forms: Linux's
/// SOCK_RCVTSTAMP, SOCK_RCVTSTAMPNS and SOCK_TSTAMP_NEW flags.
#[derive(Default)]
pub struct Tstamp(AtomicU8);

const RCV: u8 = 1;
const NS: u8 = 2;
const NEW: u8 = 4;
const SO_TIMESTAMP: i32 = 29;
const SO_TIMESTAMPNS: i32 = 35;
const SO_TIMESTAMP_NEW: i32 = 63;
const SO_TIMESTAMPNS_NEW: i32 = 64;

impl Tstamp {
    pub fn is_option(level: i32, name: i32) -> bool {
        level == 1
            && matches!(
                name,
                SO_TIMESTAMP | SO_TIMESTAMPNS | SO_TIMESTAMP_NEW | SO_TIMESTAMPNS_NEW
            )
    }

    /// As Linux's sock_set_timestamp.
    pub fn set(&self, name: i32, on: bool) {
        let f = if on {
            let new = matches!(name, SO_TIMESTAMP_NEW | SO_TIMESTAMPNS_NEW);
            let ns = matches!(name, SO_TIMESTAMPNS | SO_TIMESTAMPNS_NEW);
            RCV | if ns { NS } else { 0 } | if new { NEW } else { 0 }
        } else {
            self.0.load(Ordering::Relaxed) & NEW
        };
        self.0.store(f, Ordering::Relaxed);
    }

    /// SOCK_TSTAMP_NEW, which SO_TIMESTAMPING sets too.
    pub fn set_new(&self, new: bool) {
        if new {
            self.0.fetch_or(NEW, Ordering::Relaxed);
        } else {
            self.0.fetch_and(!NEW, Ordering::Relaxed);
        }
    }

    pub fn is_new(&self) -> bool {
        self.0.load(Ordering::Relaxed) & NEW != 0
    }

    /// As Linux's sk_getsockopt.
    pub fn get(&self, name: i32) -> bool {
        let f = self.0.load(Ordering::Relaxed);
        let has = |b| f & b != 0;
        match name {
            SO_TIMESTAMP => has(RCV) && !has(NEW) && !has(NS),
            SO_TIMESTAMPNS => has(NS) && !has(NEW),
            SO_TIMESTAMP_NEW => has(RCV) && has(NEW),
            _ => has(NS) && has(NEW),
        }
    }

    /// The control message for data that arrived at `ns` (CLOCK_REALTIME),
    /// if enabled: a timeval or timespec of two 64-bit fields.
    pub fn cmsg(&self, ns: u64) -> Option<(i32, i32, Vec<u8>)> {
        let f = self.0.load(Ordering::Relaxed);
        if f & RCV == 0 {
            return None;
        }
        let (ty, frac) = match (f & NS != 0, f & NEW != 0) {
            (false, false) => (SO_TIMESTAMP, ns % 1_000_000_000 / 1000),
            (false, true) => (SO_TIMESTAMP_NEW, ns % 1_000_000_000 / 1000),
            (true, false) => (SO_TIMESTAMPNS, ns % 1_000_000_000),
            (true, true) => (SO_TIMESTAMPNS_NEW, ns % 1_000_000_000),
        };
        let mut v = (ns / 1_000_000_000).to_le_bytes().to_vec();
        v.extend_from_slice(&frac.to_le_bytes());
        Some((1, ty, v))
    }
}

#[derive(Default)]
pub struct Timeouts {
    pub(super) recv: Timeout,
    pub(super) send: Timeout,
    /// Receive timestamps (kept here with the other generic SOL_SOCKET
    /// state every socket has).
    pub tstamp: Tstamp,
    stamp: Stamp,
    pub opts: super::sockopt::Opts,
}

/// What an accepted connection copies of these.
#[derive(Clone)]
pub struct Copied {
    recv: u64,
    send: u64,
    tstamp: u8,
    opts: super::sockopt::Vals,
}

/// SIOCGSTAMP: the time of the last packet read (Linux sk_stamp).
#[derive(Default)]
struct Stamp {
    /// ns; 0: none read, 1: read before anyone asked.
    at: AtomicU64,
    /// Linux stamps packets only once a query has asked for it.
    asked: core::sync::atomic::AtomicBool,
}

impl Timeouts {
    /// A packet that arrived at `at` was read.
    pub fn received(&self, at: u64) {
        let asked = self.stamp.asked.load(Ordering::Relaxed);
        self.stamp
            .at
            .store(if asked { at.max(1) } else { 1 }, Ordering::Relaxed);
    }

    /// SIOCGSTAMP and SIOCGSTAMPNS (each in its old and new form, the same
    /// on x86-64): ENOENT before the first packet; the first query of one
    /// that was not stamped gives the present.
    pub fn gstamp(&self, nano: bool, arg: u64) -> KResult<u64> {
        self.stamp.asked.store(true, Ordering::Relaxed);
        let mut at = self.stamp.at.load(Ordering::Relaxed);
        if at == 0 {
            return Err(ENOENT);
        }
        if at == 1 {
            at = crate::arch::time::realtime_ns();
            self.stamp.at.store(at, Ordering::Relaxed);
        }
        let frac = at % 1_000_000_000;
        let frac = if nano { frac } else { frac / 1000 };
        crate::uaccess::write(arg, [at / 1_000_000_000, frac])?;
        Ok(0)
    }

    pub fn option(&self, level: i32, name: i32) -> Option<&Timeout> {
        match (level, name) {
            (1, 20 | 66) => Some(&self.recv),
            (1, 21 | 67) => Some(&self.send),
            _ => None,
        }
    }

    pub(super) fn copied(&self) -> Copied {
        Copied {
            recv: self.recv.0.load(Ordering::Relaxed),
            send: self.send.0.load(Ordering::Relaxed),
            tstamp: self.tstamp.0.load(Ordering::Relaxed),
            opts: self.opts.vals.lock().clone(),
        }
    }

    pub(super) fn inherit(&self, c: Copied) {
        self.recv.0.store(c.recv, Ordering::Relaxed);
        self.send.0.store(c.send, Ordering::Relaxed);
        self.tstamp.0.store(c.tstamp, Ordering::Relaxed);
        *self.opts.vals.lock() = c.opts.inherited();
    }
}
