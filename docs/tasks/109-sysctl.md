# 109. /proc/sys as Linux lays it out

Programs read and write /proc/sys directly (sysctl, systemd, tuning
scripts). The fs, kernel and user trees now hold every entry of Linux 7.0,
with its mode and default.

- [x] All entries of /proc/sys/fs, kernel and user and their
  subdirectories (fs/epoll, fanotify, inotify, quota, verity; kernel/keys,
  pty, random, seccomp, firmware_config, usermodehelper), with Linux's
  modes and defaults. Most keep what root writes, checked as numbers where
  Linux takes numbers; RAM-sized ones (file-max, threads-max, the
  inotify, fanotify and epoll limits, user/max_*_namespaces) use Linux's
  formulas.
- [x] Live: kernel.pid_max (default 32768; pids wrap around to 300 past
  it, skipping ids still used by a task, a zombie, a process group or a
  session), kernel.ns_last_pid (read and write), kernel.threads-max,
  fs.nr_open (bounds RLIMIT_NOFILE), fs.file-nr (open files),
  kernel.hostname and domainname (writable), fs.protected_symlinks and
  protected_hardlinks (0 turns the checks off), kernel.random.boot_id
  (one per boot; it changed on every read), and the IPC limits shmmax,
  shmall, shmmni, shm_rmid_forced, sem, msgmax, msgmnb and msgmni, which
  are per IPC namespace, writable and enforced by shmget, semget,
  semtimedop, msgget, msgsnd and msgctl.
- [x] Test `sysctl` prints the same ABI lines on Linux 7.0 and Lynux
  (tests/compare-tools.sh compares it too).
- [ ] /proc/sys/net (core, ipv4, ipv6) is missing.
- [ ] fs/binfmt_misc and fs/fuse are missing (Lynux has neither).
- [ ] protected_fifos and protected_regular are kept but not enforced;
  threads-max is not enforced on fork; most other stored values (panic,
  sysrq, printk and so on) change nothing.
- [x] The default hostname is "(none)", as Linux's (it was "lynux").
- [ ] kernel.ns_last_pid reads and sets the global pid counter; on Linux
  it belongs to the reader's pid namespace. Writing it needs
  CAP_CHECKPOINT_RESTORE or CAP_SYS_ADMIN, as on Linux, and the next
  fork then skips ids still in use.
