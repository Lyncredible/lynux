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
}

impl Timeouts {
    pub fn option(&self, level: i32, name: i32) -> Option<&Timeout> {
        match (level, name) {
            (1, 20 | 66) => Some(&self.recv),
            (1, 21 | 67) => Some(&self.send),
            _ => None,
        }
    }

    /// The receive and send timeouts and timestamp flags, for a copy.
    pub(super) fn raw(&self) -> (u64, u64, u8) {
        (
            self.recv.0.load(Ordering::Relaxed),
            self.send.0.load(Ordering::Relaxed),
            self.tstamp.0.load(Ordering::Relaxed),
        )
    }

    pub(super) fn set_raw(&self, (recv, send, tstamp): (u64, u64, u8)) {
        self.recv.0.store(recv, Ordering::Relaxed);
        self.send.0.store(send, Ordering::Relaxed);
        self.tstamp.0.store(tstamp, Ordering::Relaxed);
    }
}
