# 15 Pseudo-terminals

- [x] /dev/ptmx + devpts (/dev/pts/N, /dev/pts/ptmx): master/slave pair sharing the console's line discipline (`tty.rs` output sink per TTY, 64 KiB queues with blocking).
- [x] TIOCGPTN, TIOCSPTLCK/TIOCGPTLCK, TIOCGPTPEER, TIOCSCTTY, controlling terminal per session (/dev/tty, /proc tty_nr), SIGWINCH on resize.
- [x] Hangup: master close → SIGHUP+SIGCONT to session/foreground group, slave read EOF / write EIO; last slave close → master EIO + POLLHUP.
- [x] Blocking writes to either end wait until all is written, however slow the
  reader (test `ptywrite`, output as Linux's).
- [x] signalfd (282/289) with SIGCHLD code/pid/status; blocked signals are queued even when ignored.
- [x] Tests: `pty` (C; same assertions pass on host Linux), `basic` signalfd, `pty-tools` (script, python pty, tmux new/send-keys/split/capture/kill-server).
- [x] devpts instances (Linux 4.7+): every mount is a new instance with its own st_dev and slave numbering; uid=, gid=, mode= (default 600), ptmxmode= (default 000), max= (ENOSPC past it), newinstance accepted; options in /proc/mounts and mountinfo; remount and fspick reconfigure replace them. The boot /dev/pts is gid=5,mode=620,ptmxmode=666. A ptmx device node opens the instance at "pts" beside it (ENOENT with nothing there, ENODEV if it is not devpts); a 136:N node made outside devpts gives EIO. Test: `devpts` (same assertions pass on Linux).
- [x] umount(2) of a filesystem with open files (or a cwd) on it fails with EBUSY, as Linux (umountbusy test; see 35-pivot.md).
- [x] Terminal ioctls as Linux on both ends: TCGETA/TCSETA*, termios locks, TIOCEXCL, TIOCGETD, TIOCGDEV, soft carrier, window size in pixels, speeds from the cflag, TCFLSH and TCXONC arguments; ^S/^Q stop and restart output; TIOCPKT packet mode, EXTPROC, TIOCSIG; the slave's process group and session through the master. Test: `ttyioctl` (matches Linux).
- Limits: TIOCCONS is missing; TIOCVHANGUP leaves the slave's other descriptors usable; line disciplines other than N_TTY are EINVAL.
