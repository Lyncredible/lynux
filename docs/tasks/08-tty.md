# 08 TTY, job control, /proc

- [x] Serial console line discipline: canonical/raw, echo, ERASE/KILL/WERASE/LNEXT/EOF, ISIG (INTR/QUIT/SUSP), ICRNL/ONLCR.
- [x] termios ioctls (TCGETS/TCSETS*, TCGETS2), TIOCGWINSZ/TIOCSWINSZ (`tty.rows=`/`tty.cols=` cmdline), FIONREAD, TCFLSH.
- [x] Controlling terminal: TIOCSCTTY/TIOCNOTTY, TIOCGPGRP/TIOCSPGRP/TIOCGSID, SIGTTIN/SIGTTOU, SIGHUP on leader exit.
- [x] Boot as Linux does: init runs in session 0 and process group 0 with
  no controlling terminal. Opening /dev/console or /dev/tty0 never makes
  one (TIOCSCTTY on them still does, as `setsid -c` uses), and the
  console's tty_nr is its serial line, ttyS0 (4:64). Init drops every
  signal it has neither a handler for nor blocked, SIGKILL included, and is in its process
  group's kill(2) targets. Compared by booting Ubuntu 7.0.0-44-generic in
  QEMU with the same static probe as rdinit.
- [x] The serial console (/dev/console, /dev/ttyS0) starts as Linux's
  8250 driver sets it up with no console= options: 9600 baud, CLOCAL, no
  IUTF8 and no window size (rows 0, columns 0; `tty.rows=` and `tty.cols=`
  on the command line set one). It was 38400 baud and 24x80. VTs keep
  38400 baud and their screen size, as on Linux.
- [x] Device fds report the device inode's stat (ttyname works).
- [x] /proc: self, PID dirs (fd magic links, exe, cwd, cmdline, environ, stat, status, maps, task), meminfo, cpuinfo, uptime, mounts, sys/kernel.
- [x] Tests: `proc` (script), `zsh-interactive` (expect-style serial input).
- [x] Pseudo-terminals (/dev/ptmx and devpts; `pty.rs`, test `pty`).
