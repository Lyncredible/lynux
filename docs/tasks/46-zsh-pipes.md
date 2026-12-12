# 46 Non-root zsh process substitution over SSH

Powerlevel10k opens pipes through /proc/self/fd. As dev, zsh failed to
source a process substitution because pipe metadata defaulted to root
with mode 0600. Capture the creator's filesystem IDs at allocation and
report them on both ends. Keep the normal permission check on reopen.

The server suite runs the following over SSH as dev and requires pipe-ok.

```sh
zsh -fc "source <(echo echo pipe-ok)"
```
