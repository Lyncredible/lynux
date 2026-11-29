# 08 TTY, job control, /proc

- [x] Serial console line discipline: canonical/raw, echo, ERASE/KILL/WERASE/LNEXT/EOF, ISIG (INTR/QUIT/SUSP), ICRNL/ONLCR.
- [x] termios ioctls (TCGETS/TCSETS*, TCGETS2), TIOCGWINSZ/TIOCSWINSZ (`tty.rows=`/`tty.cols=` cmdline), FIONREAD, TCFLSH.
- [x] Controlling terminal: TIOCSCTTY/TIOCNOTTY, TIOCGPGRP/TIOCSPGRP/TIOCGSID, SIGTTIN/SIGTTOU, SIGHUP on leader exit.
- [x] Device fds report the device inode's stat (ttyname works).
- [x] /proc: self, PID dirs (fd magic links, exe, cwd, cmdline, environ, stat, status, maps, task), meminfo, cpuinfo, uptime, mounts, sys/kernel.
- [x] Tests: `proc` (script), `zsh-interactive` (expect-style serial input).
- [ ] Pseudo-terminals (/dev/ptmx) — if needed by later tasks.
