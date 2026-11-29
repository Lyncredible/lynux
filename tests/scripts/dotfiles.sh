#!/bin/sh
# End-to-end: install https://github.com/Lyncredible/dotfiles, then run zsh with them.
set -e
export HOME=/root SKIP_CHSH=1 TERM=xterm-256color LANG=C.UTF-8
cd "$HOME"
curl -fsSL https://raw.githubusercontent.com/Lyncredible/dotfiles/master/install.sh -o /tmp/install.sh
sh /tmp/install.sh
[ -f "$HOME/.zshrc" ] && [ -d "$HOME/.antigen" ] && [ -d "$HOME/.dotfiles/.git" ]
echo "install done"
exec zsh -i
