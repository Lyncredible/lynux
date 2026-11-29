# 15 Pseudo-terminals

- [x] /dev/ptmx + devpts (/dev/pts/N, /dev/pts/ptmx): master/slave pair sharing the console's line discipline (`tty.rs` output sink per TTY, 64 KiB queues with blocking).
- [x] TIOCGPTN, TIOCSPTLCK/TIOCGPTLCK, TIOCGPTPEER, TIOCSCTTY, controlling terminal per session (/dev/tty, /proc tty_nr), SIGWINCH on resize.
- [x] Hangup: master close → SIGHUP+SIGCONT to session/foreground group, slave read EOF / write EIO; last slave close → master EIO + POLLHUP.
- [x] signalfd (282/289) with SIGCHLD code/pid/status; blocked signals are queued even when ignored.
- [x] Tests: `pty` (C; same assertions pass on host Linux), `basic` signalfd, `pty-tools` (script, python pty, tmux new/send-keys/split/capture/kill-server).
