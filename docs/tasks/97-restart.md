# 97. Syscall restart after interruption

Was: nanosleep, clock_nanosleep, poll, ppoll and select returned EINTR
whenever their wait was interrupted, even with no handler run (a
stop/continue, io_uring task work); timeouts weren't written back.

- [x] nanosleep and relative clock_nanosleep: ERESTART_RESTARTBLOCK
  (resume to the same deadline; `rem` written); absolute: ERESTARTNOHAND.
- [x] poll with a timeout: restart block; without, ppoll, select and
  pselect6: ERESTARTNOHAND.
- [x] select, pselect6 and ppoll write the time left back (not for a
  zero timeout); negative or out-of-range values give EINVAL; timeval
  microseconds past a second carry over.
- [x] msgsnd and msgrcv: ERESTARTNOHAND; userfaultfd and fanotify reads:
  ERESTARTSYS.
- Test: `sleeprestart` (Linux output).
