//! Per-CPU real-time runtime and the RR interval. The common run queue
//! remains shared, so a throttled CPU skips RT tasks without removing them.
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// HZ is 1000, so one millisecond is one scheduler tick.
pub const DEFAULT_SLICE: u32 = 100;
pub static SLICE_MS: AtomicU32 = AtomicU32::new(DEFAULT_SLICE);

// Publish the pair as one value. Both proc entries are signed 32-bit
// microseconds, including -1 for unlimited runtime.
static LIMITS: AtomicU64 = AtomicU64::new(1_000_000 << 32 | 950_000);

pub fn set_limits(period: u32, runtime: i32) {
    LIMITS.store(
        u64::from(period) << 32 | u64::from(runtime as u32),
        Ordering::Relaxed,
    );
}

pub struct Budget {
    start: u64,
    last: u64,
    used: u64,
}

impl Budget {
    pub const fn new() -> Self {
        Self {
            start: 0,
            last: 0,
            used: 0,
        }
    }

    /// Charge the outgoing interval on every switch and RT tick. Only
    /// the portion in the current period counts, including across a long
    /// idle interval. Returns whether the CPU should throttle RT work.
    pub fn charge(&mut self, running_rt: bool) -> bool {
        let limits = LIMITS.load(Ordering::Relaxed);
        let period = (limits >> 32) * 1000;
        let runtime = u64::from(limits as u32) * 1000;
        let now = crate::arch::time::monotonic_ns();
        let elapsed = now.saturating_sub(self.start);
        if elapsed >= period {
            self.start = now - elapsed % period;
            self.used = 0;
        }
        if running_rt {
            self.used += now.saturating_sub(self.last.max(self.start));
        }
        self.last = now;
        runtime < period && self.used >= runtime
    }
}
