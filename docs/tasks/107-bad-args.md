# 107. Syscalls with bad arguments fail as Linux

A probe calls every syscall number with all arguments set to -1 and
compares the result with Ubuntu's 7.0 kernel. The set of numbers that give
ENOSYS already matches exactly. This task tracks the rest.

- [x] brk(-1), or any address past the top of user space, wrapped to 0
  and freed the whole heap, so the caller crashed. It now fails and
  returns the current break, as Linux (brkrange test).
- [ ] Errno order: when several arguments are bad, return the error Linux
  checks first (for example EINVAL for bad flags before EFAULT or EBADF).
- [ ] Calls that succeed on Lynux but fail on Linux with these arguments
  (msync, setitimer, timer_settime, close_range).
