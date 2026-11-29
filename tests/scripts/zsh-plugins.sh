#!/bin/sh
# Hermetic dotfiles-style setup: clone repos over HTTPS from the local fixture,
# write ~/.zshrc, then run interactive zsh (driven by the harness).
set -e
export HOME=/root TERM=xterm-256color LANG=C.UTF-8
git config --global http.sslCAInfo /tests/fixture-ca.pem
git clone -q "$FIXTURE/plugin.git" "$HOME/.plugin"
git clone -q "$FIXTURE/repo.git" "$HOME/repo"
echo 'source ~/.plugin/plugin.zsh' > "$HOME/.zshrc"
echo "setup done"
exec zsh -i
