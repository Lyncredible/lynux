# 12 Dotfiles end-to-end (stop condition)

- [x] Rootfs: tools used by install.sh/setup.sh, antigen and powerlevel10k (tar, gzip, sha256sum, jq, fzf, iconv + gconv, C.UTF-8 locale, mkfifo, ...).
- [x] Syscalls: get/setpriority (`nice`), sched_* policy queries (gitstatusd).
- [x] Live test `dotfiles` (`make test-live`, also in CI): `install.sh` (SKIP_CHSH=1) clones the repo and antigen over HTTPS, then interactive zsh installs oh-my-zsh, zsh-users plugins and powerlevel10k, fetches gitstatusd, and shows git status (`master`) in `~/.dotfiles`.
