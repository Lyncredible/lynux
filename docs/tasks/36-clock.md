# 36 — Setting the clock, RTC

- [x] clock_settime(CLOCK_REALTIME), settimeofday (timezone kept for
  gettimeofday): CAP_SYS_TIME, EINVAL before boot time or bad fields.
- [x] adjtimex / clock_adjtime: read (TIME_ERROR while STA_UNSYNC),
  ADJ_SETOFFSET, MICRO/NANO, STATUS, FREQUENCY, TICK, MAXERROR, ESTERROR,
  TIMECONST, TAI; ADJ_OFFSET and adjtime(3) slew at 500 ppm.
- [x] Clock steps: absolute CLOCK_REALTIME clock_nanosleep and timerfds
  follow; TFD_TIMER_CANCEL_ON_SET reads ECANCELED once.
- [x] /dev/rtc0 (CMOS): RTC_RD_TIME, RTC_SET_TIME (EACCES without
  CAP_SYS_TIME, rtc_valid_tm), single opener; no interrupts (EINVAL).
- [x] Absolute CLOCK_REALTIME(_ALARM) and CLOCK_TAI POSIX timers follow
  steps; missed periods become overruns, the phase is kept (test
  `timerstep`, as Linux 7.0).
- [x] Absolute CLOCK_REALTIME futex waits (FUTEX_CLOCK_REALTIME,
  LOCK_PI, futex_wait/waitv) follow steps (test `futexstep`, as Linux 7.0).
- [x] Frequency adjustments: ADJ_FREQUENCY, ADJ_TICK and the adjtime /
  ADJ_OFFSET slew set the rate of CLOCK_MONOTONIC, REALTIME and BOOTTIME
  against MONOTONIC_RAW, in the vDSO too (test `clockfreq`, output as
  Linux 7.0's).
- [x] NTP discipline as Linux 7.0's ntp.c (without PPS): second_overflow
  at each wall second sets the next second's length (tick, frequency,
  the PLL offset's share, adjtime's 500 us) and runs the leap-second
  state machine (applied to the wall clock and TAI offset); ADJ_OFFSET
  feeds the PLL/FLL (frequency from the next offset); maxerror grows
  500 us a second to STA_UNSYNC; ADJ_TIMECONST +4 in us mode; STA_RONLY
  includes STA_NANO; a clock step clears the state (test `ntpstate`,
  output as Linux 7.0's).
- [x] adjtimex validation as timekeeping_validate_timex: ADJ_FREQUENCY
  overflow is EINVAL before anything applies; ADJ_SETOFFSET's fraction is
  ns only with ADJ_NANO in modes; second_overflow runs for each second a
  stalled tick crossed (test `ntpvalid`, output as Linux 7.0's).
- [x] CLOCK_TAI is CLOCK_REALTIME plus ADJ_TAI's offset (vDSO and
  syscall; absolute sleeps and POSIX timers; leap seconds move it), test
  `clocktai`, output as Linux 7.0's.
- [x] A TAI offset change moves waiting absolute CLOCK_TAI timers and
  sleeps; a leap second leaves them (CLOCK_TAI doesn't jump) and updates
  the wall clock and TAI offset in one vvar update (test `clocktai`).
- Tests: `clock` (vs reference Linux); `clocktools` (`date -s`, `hwclock
  --systohc/--show/--hctosys`, Python `time.clock_settime`).
- [x] Review fix: a forward step past a periodic absolute realtime timer's
  deadlines counts every elapsed period and keeps its phase.
