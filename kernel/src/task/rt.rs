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

    /// Account for the elapsed interval on every switch and RT tick.
    /// Returns whether the CPU should throttle RT work.
    pub fn charge(&mut self, running_rt: bool, now: u64) -> bool {
        let limits = LIMITS.load(Ordering::Relaxed);
        let period = (limits >> 32) * 1000;
        let runtime = u64::from(limits as u32) * 1000;
        self.account(running_rt, now, period, runtime)
    }

    fn account(&mut self, running_rt: bool, now: u64, period: u64, runtime: u64) -> bool {
        if runtime >= period {
            // This includes the unlimited runtime (-1).
            self.used = 0;
            self.start = now;
            self.last = now;
            return false;
        }
        let periods = now.saturating_sub(self.start) / period;
        if periods != 0 {
            self.start += periods * period;
            // A single tick can span several short periods. Charge the
            // completed intervals before replenishing so excess runtime
            // is carried forward. Unused budget cannot accumulate.
            if running_rt {
                self.used += self.start.saturating_sub(self.last);
            }
            self.used = self.used.saturating_sub(periods * runtime);
        }
        if running_rt {
            self.used += now.saturating_sub(self.last.max(self.start));
        }
        self.last = now;
        self.used >= runtime
    }
}

#[cfg(test)]
mod tests {
    use super::Budget;

    #[test]
    fn tick_at_same_phase_each_period() {
        for phase in [0, 100, 500, 999] {
            let mut b = Budget::new();
            assert!(!b.account(false, phase, 1000, 500));
            assert!(b.account(true, phase + 1000, 1000, 500));
            assert!(!b.account(false, phase + 2000, 1000, 500));
            assert!(b.account(true, phase + 3000, 1000, 500));
        }
    }

    #[test]
    fn several_periods_between_samples() {
        let mut b = Budget::new();
        assert!(b.account(true, 3000, 1000, 500));
        assert!(b.account(false, 5000, 1000, 500));
        assert!(!b.account(false, 6000, 1000, 500));
        assert!(!b.account(false, 100_900, 1000, 500));
        // First 100 of this interval used the previous period.
        assert!(!b.account(true, 101_499, 1000, 500));
        assert!(b.account(true, 101_500, 1000, 500));
    }
}
