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
  Linux 7.0's). Linux starts and ends a slew at a second boundary;
  Lynux at once.
- Tests: `clock` (vs reference Linux); `clocktools` (`date -s`, `hwclock
  --systohc/--show/--hctosys`, Python `time.clock_settime`).
- [x] Review fix: a forward step past a periodic absolute realtime timer's
  deadlines counts every elapsed period and keeps its phase.
