#!/bin/sh
# HTTPS via curl (OpenSSL) and git (libcurl-gnutls).
set -e
curl -sSI https://github.com | head -1 | grep -q '^HTTP/2 200'
cd /tmp
git clone -q --depth 1 https://github.com/Lyncredible/dotfiles.git
[ -f dotfiles/install.sh ]
git --no-pager -C dotfiles log --oneline -1
echo "TEST PASS https"
