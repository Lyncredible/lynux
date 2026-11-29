# 15 Pseudo-terminals

- [ ] /dev/ptmx + devpts (/dev/pts/N): master/slave pair sharing the line discipline with the console TTY.
- [ ] TIOCGPTN, TIOCSPTLCK, TIOCGPTPEER, TIOCSCTTY on slaves, window size propagation (SIGWINCH).
- [ ] Verify: `script`, tmux, nested zsh in tmux.
