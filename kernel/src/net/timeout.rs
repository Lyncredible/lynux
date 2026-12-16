//! SO_RCVTIMEO and SO_SNDTIMEO. Both timeval ABIs use two signed
//! 64-bit fields on x86-64. Store ticks like Linux's sk_{rcv,snd}timeo
//! so even values too large for a nanosecond deadline round-trip.
use crate::arch::time::{HZ, monotonic_ns};
use crate::errno::*;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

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

#[derive(Default)]
pub struct Timeouts {
    pub(super) recv: Timeout,
    pub(super) send: Timeout,
}

impl Timeouts {
    pub fn option(&self, level: i32, name: i32) -> Option<&Timeout> {
        match (level, name) {
            (1, 20 | 66) => Some(&self.recv),
            (1, 21 | 67) => Some(&self.send),
            _ => None,
        }
    }

    pub(super) fn inherit(&self, listener: &Self) {
        for (to, from) in [(&self.recv, &listener.recv), (&self.send, &listener.send)] {
            to.0.store(from.0.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }
}
