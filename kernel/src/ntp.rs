//! NTP clock discipline, as Linux 7.0's kernel/time/ntp.c (without PPS,
//! as Ubuntu builds it): adjtimex's state, the PLL/FLL phase update, and
//! second_overflow at each wall-clock second, which sets the coming
//! second's length (tick, frequency, the offset's chunk, adjtime's 500 us)
//! and runs the leap-second state machine. The adjusted clocks run at
//! that length (arch::time::set_second_length).
use crate::sync::SpinLock;

pub const STA_PLL: i64 = 0x0001;
pub const STA_FLL: i64 = 0x0008;
pub const STA_INS: i64 = 0x0010;
pub const STA_DEL: i64 = 0x0020;
pub const STA_UNSYNC: i64 = 0x0040;
pub const STA_FREQHOLD: i64 = 0x0080;
pub const STA_CLOCKERR: i64 = 0x1000;
pub const STA_NANO: i64 = 0x2000;
pub const STA_MODE: i64 = 0x4000;
/// PPSSIGNAL, PPSJITTER, PPSWANDER, PPSERROR, CLOCKERR, NANO, MODE, CLK.
pub const STA_RONLY: i64 = 0xff00;

pub const TIME_OK: i32 = 0;
pub const TIME_INS: i32 = 1;
pub const TIME_DEL: i32 = 2;
pub const TIME_OOP: i32 = 3;
pub const TIME_WAIT: i32 = 4;
pub const TIME_ERROR: i32 = 5;

const NTP_SCALE_SHIFT: u32 = 32;
/// NTP_INTERVAL_FREQ: the reference kernel's HZ.
const HZ: i64 = 1000;
const USER_HZ: i64 = 100;
const SHIFT_PLL: i64 = 2;
const SHIFT_FLL: i64 = 2;
const SHIFT_USEC: u32 = 16;
pub const MAXTC: i64 = 10;
const MAXPHASE: i64 = 500_000_000;
const MAXFREQ: i64 = 500_000;
pub const MAXFREQ_SCALED: i64 = MAXFREQ << NTP_SCALE_SHIFT;
const MINSEC: i64 = 256;
const MAXSEC: i64 = 2048;
pub const NTP_PHASE_LIMIT: i64 = (MAXPHASE / 1000) << 5;
const PPM_SCALE: i64 = 1000 << (NTP_SCALE_SHIFT - SHIFT_USEC);
const PPM_SCALE_INV_SHIFT: u32 = 19;
const PPM_SCALE_INV: i64 = (1i64 << (PPM_SCALE_INV_SHIFT + NTP_SCALE_SHIFT)) / PPM_SCALE + 1;
const MAX_TICKADJ: i64 = 500; // us
const MAX_TICKADJ_SCALED: i64 = ((MAX_TICKADJ * 1000) << NTP_SCALE_SHIFT) / HZ;
pub const MAX_TAI_OFFSET: i64 = 100_000;
const SECS_PER_DAY: i64 = 86400;
pub const USER_TICK_USEC: i64 = 1_000_000 / USER_HZ;

/// shift_right: an arithmetic shift rounding toward zero.
fn shift_right(x: i64, s: i64) -> i64 {
    if x < 0 { -((-x) >> s) } else { x >> s }
}

pub struct Ntp {
    pub tick_usec: i64,
    tick_length: i64,
    tick_length_base: i64,
    pub time_state: i32,
    pub time_status: i64,
    time_offset: i64,
    pub time_constant: i64,
    pub time_maxerror: i64,
    pub time_esterror: i64,
    time_freq: i64,
    time_reftime: i64,
    /// adjtime's offset still to go in, us.
    pub time_adjust: i64,
    next_leap_sec: i64,
    pub tai: i32,
}

const NO_LEAP: i64 = i64::MAX;

pub static NTP: SpinLock<Ntp> = SpinLock::new(Ntp {
    tick_usec: USER_TICK_USEC,
    // ntp_init's ntp_clear: the nominal second, HZ ticks.
    tick_length: ((USER_TICK_USEC * 1000 * USER_HZ) << NTP_SCALE_SHIFT) / HZ,
    tick_length_base: ((USER_TICK_USEC * 1000 * USER_HZ) << NTP_SCALE_SHIFT) / HZ,
    time_state: TIME_OK,
    time_status: STA_UNSYNC,
    time_offset: 0,
    time_constant: 2,
    time_maxerror: NTP_PHASE_LIMIT,
    time_esterror: NTP_PHASE_LIMIT,
    time_freq: 0,
    time_reftime: 0,
    time_adjust: 0,
    next_leap_sec: NO_LEAP,
    tai: 0,
});

fn wall_secs() -> i64 {
    (crate::arch::time::realtime_ns() / 1_000_000_000) as i64
}

impl Ntp {
    /// Publish the second length the adjusted clocks run at.
    fn publish(&self) {
        crate::arch::time::set_second_length(self.tick_length as i128 * HZ as i128);
    }

    /// ntp_update_frequency: tick_length(_base) from tick_usec and
    /// time_freq, applied at once.
    fn update_frequency(&mut self) {
        let second_length = ((self.tick_usec * 1000 * USER_HZ) << NTP_SCALE_SHIFT) + self.time_freq;
        let new_base = second_length / HZ;
        self.tick_length += new_base - self.tick_length_base;
        self.tick_length_base = new_base;
    }

    fn update_offset_fll(&mut self, offset64: i64, secs: i64) -> i64 {
        self.time_status &= !STA_MODE;
        if secs < MINSEC {
            return 0;
        }
        if self.time_status & STA_FLL == 0 && secs <= MAXSEC {
            return 0;
        }
        self.time_status |= STA_MODE;
        (offset64 << (NTP_SCALE_SHIFT as i64 - SHIFT_FLL)) / secs
    }

    /// ntp_update_offset: ADJ_OFFSET feeds the PLL (or FLL).
    fn update_offset(&mut self, mut offset: i64) {
        if self.time_status & STA_PLL == 0 {
            return;
        }
        if self.time_status & STA_NANO == 0 {
            offset = offset.clamp(-1_000_000, 1_000_000) * 1000;
        }
        offset = offset.clamp(-MAXPHASE, MAXPHASE);
        let real = wall_secs();
        let mut secs = real - self.time_reftime;
        if self.time_status & STA_FREQHOLD != 0 {
            secs = 0;
        }
        self.time_reftime = real;
        let mut freq_adj = self.update_offset_fll(offset, secs);
        let cap = 1i64 << (SHIFT_PLL + 1 + self.time_constant);
        if secs > cap {
            secs = cap;
        }
        freq_adj +=
            (offset * secs) << (NTP_SCALE_SHIFT as i64 - 2 * (SHIFT_PLL + 2 + self.time_constant));
        freq_adj = (freq_adj + self.time_freq).min(MAXFREQ_SCALED);
        self.time_freq = freq_adj.max(-MAXFREQ_SCALED);
        self.time_offset = (offset << NTP_SCALE_SHIFT) / HZ;
    }

    /// ntp_clear, on a clock step: adjtime stops, unsynchronized.
    pub fn clear(&mut self) {
        self.time_adjust = 0;
        self.time_status |= STA_UNSYNC;
        self.time_maxerror = NTP_PHASE_LIMIT;
        self.time_esterror = NTP_PHASE_LIMIT;
        self.update_frequency();
        self.tick_length = self.tick_length_base;
        self.time_offset = 0;
        self.next_leap_sec = NO_LEAP;
        self.publish();
    }

    /// second_overflow at wall second `secs`: the leap state, maxerror,
    /// and the coming second's length. Returns the leap (-1 insert, 1
    /// delete) to apply.
    fn second_overflow(&mut self, secs: i64) -> i64 {
        let mut leap = 0;
        match self.time_state {
            TIME_OK => {
                if self.time_status & STA_INS != 0 {
                    self.time_state = TIME_INS;
                    self.next_leap_sec = secs + SECS_PER_DAY - secs.rem_euclid(SECS_PER_DAY);
                } else if self.time_status & STA_DEL != 0 {
                    self.time_state = TIME_DEL;
                    self.next_leap_sec = secs + SECS_PER_DAY - (secs + 1).rem_euclid(SECS_PER_DAY);
                }
            }
            TIME_INS => {
                if self.time_status & STA_INS == 0 {
                    self.next_leap_sec = NO_LEAP;
                    self.time_state = TIME_OK;
                } else if secs == self.next_leap_sec {
                    leap = -1;
                    self.time_state = TIME_OOP;
                }
            }
            TIME_DEL => {
                if self.time_status & STA_DEL == 0 {
                    self.next_leap_sec = NO_LEAP;
                    self.time_state = TIME_OK;
                } else if secs == self.next_leap_sec {
                    leap = 1;
                    self.next_leap_sec = NO_LEAP;
                    self.time_state = TIME_WAIT;
                }
            }
            TIME_OOP => {
                self.next_leap_sec = NO_LEAP;
                self.time_state = TIME_WAIT;
            }
            _ => {
                if self.time_status & (STA_INS | STA_DEL) == 0 {
                    self.time_state = TIME_OK;
                }
            }
        }
        self.time_maxerror += MAXFREQ / 1000;
        if self.time_maxerror > NTP_PHASE_LIMIT {
            self.time_maxerror = NTP_PHASE_LIMIT;
            self.time_status |= STA_UNSYNC;
        }
        self.tick_length = self.tick_length_base;
        let delta = shift_right(self.time_offset, SHIFT_PLL + self.time_constant);
        self.time_offset -= delta;
        self.tick_length += delta;
        if self.time_adjust > MAX_TICKADJ {
            self.time_adjust -= MAX_TICKADJ;
            self.tick_length += MAX_TICKADJ_SCALED;
        } else if self.time_adjust < -MAX_TICKADJ {
            self.time_adjust += MAX_TICKADJ;
            self.tick_length -= MAX_TICKADJ_SCALED;
        } else if self.time_adjust != 0 {
            self.tick_length += (self.time_adjust * 1000 / HZ) << NTP_SCALE_SHIFT;
            self.time_adjust = 0;
        }
        self.publish();
        leap
    }

    /// process_adj_status.
    pub fn set_status(&mut self, status: i64) {
        if self.time_status & STA_PLL != 0 && status & STA_PLL == 0 {
            self.time_state = TIME_OK;
            self.time_status = STA_UNSYNC;
            self.next_leap_sec = NO_LEAP;
        }
        if self.time_status & STA_PLL == 0 && status & STA_PLL != 0 {
            self.time_reftime = wall_secs();
        }
        self.time_status &= STA_RONLY;
        self.time_status |= status & !STA_RONLY;
    }

    /// ADJ_FREQUENCY: scaled ppm.
    pub fn set_freq(&mut self, freq: i64) {
        self.time_freq = freq
            .saturating_mul(PPM_SCALE)
            .clamp(-MAXFREQ_SCALED, MAXFREQ_SCALED);
    }

    /// ADJ_TIMECONST: plus 4 in microsecond mode, as Linux.
    pub fn set_constant(&mut self, c: i64) {
        let mut c = c.clamp(0, MAXTC);
        if self.time_status & STA_NANO == 0 {
            c += 4;
        }
        self.time_constant = c.clamp(0, MAXTC);
    }

    pub fn set_offset(&mut self, offset: i64) {
        self.update_offset(offset);
    }

    /// After ADJ_TICK, ADJ_FREQUENCY or ADJ_OFFSET.
    pub fn frequency_changed(&mut self) {
        self.update_frequency();
        self.publish();
    }

    /// adjtime: the new offset (us); returns the old one.
    pub fn set_adjust(&mut self, us: i64) -> i64 {
        let old = self.time_adjust;
        self.time_adjust = us;
        self.update_frequency();
        self.publish();
        old
    }

    /// The offset adjtimex reports (ns or us by STA_NANO).
    pub fn offset(&self) -> i64 {
        let o = shift_right(self.time_offset * HZ, NTP_SCALE_SHIFT as i64);
        if self.time_status & STA_NANO == 0 {
            o / 1000
        } else {
            o
        }
    }

    /// The frequency adjtimex reports (scaled ppm).
    pub fn freq(&self) -> i64 {
        shift_right(
            (self.time_freq >> PPM_SCALE_INV_SHIFT) * PPM_SCALE_INV,
            NTP_SCALE_SHIFT as i64,
        )
    }

    /// adjtimex's result and the time and TAI offset it reports at wall
    /// time `sec`, as ntp_adjtimex's leap handling.
    pub fn result(&self, sec: i64) -> (i32, i64, i32) {
        let mut r = self.time_state;
        if self.time_status & (STA_UNSYNC | STA_CLOCKERR) != 0 {
            r = TIME_ERROR;
        }
        let (mut s, mut tai) = (sec, self.tai);
        if sec >= self.next_leap_sec {
            if self.time_state == TIME_INS && self.time_status & STA_INS != 0 {
                r = TIME_OOP;
                tai += 1;
                s -= 1;
            }
            if self.time_state == TIME_DEL && self.time_status & STA_DEL != 0 {
                r = TIME_WAIT;
                tai -= 1;
                s += 1;
            }
            if self.time_state == TIME_OOP && sec == self.next_leap_sec {
                r = TIME_WAIT;
            }
        }
        (r, s, tai)
    }
}

/// The wall second last seen by `tick`.
static LAST_SEC: core::sync::atomic::AtomicI64 = core::sync::atomic::AtomicI64::new(-1);

/// Per timer tick: second_overflow for each wall second entered since
/// the last tick, as Linux's accumulation does, applying a leap second.
pub fn tick() {
    use core::sync::atomic::Ordering::Relaxed;
    if LAST_SEC.load(Relaxed) < 0 {
        stepped();
        return;
    }
    loop {
        let next = LAST_SEC.load(Relaxed) + 1;
        if wall_secs() < next {
            return;
        }
        LAST_SEC.store(next, Relaxed);
        let leap = {
            let mut n = NTP.lock();
            let l = n.second_overflow(next);
            if l != 0 {
                n.tai -= l as i32;
                crate::arch::time::set_tai(n.tai);
            }
            l
        };
        if leap != 0 {
            // Steps the wall clock and LAST_SEC with it.
            crate::syscall::time::leap_step(leap);
        }
    }
}

/// A clock step: the next tick doesn't count it as a new second.
pub fn stepped() {
    LAST_SEC.store(wall_secs(), core::sync::atomic::Ordering::Relaxed);
}
