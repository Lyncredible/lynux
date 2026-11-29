#!/bin/sh
# Live HTTPS smoke test against GitHub (opt-in: LYNUX_LIVE=1).
set -e
curl -sSI -o /tmp/h https://github.com
head -1 /tmp/h | grep -q '^HTTP/[0-9.]* 200'
cd /tmp
git clone -q --depth 1 https://github.com/Lyncredible/dotfiles.git
[ -f dotfiles/install.sh ]
echo "TEST PASS https-live"
