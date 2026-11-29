# 12 Dotfiles end-to-end (stop condition)

- [x] Rootfs: tools used by install.sh/setup.sh, antigen and powerlevel10k (tar, gzip, sha256sum, jq, fzf, iconv + gconv, C.UTF-8 locale, mkfifo, ...).
- [x] Syscalls: get/setpriority (PRIO_PROCESS/PGRP/USER), sched_* (SCHED_OTHER only; others EINVAL).
- [x] Hermetic test `zsh-plugins`: plugin + repo cloned from the local HTTPS fixture; flock, fifo daemon, sysread timeout, precmd git prompt. Found a FIFO open race (fixed with open counters).
- [x] Live test `dotfiles` (`make test-live`; scheduled/manual Live workflow): `install.sh` (SKIP_CHSH=1) clones the repo and antigen over HTTPS, then interactive zsh installs oh-my-zsh, zsh-users plugins and powerlevel10k, fetches gitstatusd, and shows git status (`master`) in `~/.dotfiles`.
