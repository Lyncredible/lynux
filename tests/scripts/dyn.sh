#!/bin/sh
# Dynamically linked distro binaries.
set -e
echo "dash: $0 $$"
uname -a
ls / | tr '\n' ' '; echo
mkdir -p /tmp/d && cd /tmp/d
echo hello > f && cat f | wc -c
ln -s f g && readlink g
cp f h && mv h i && ls
sort <<X | head -1
b
a
X
echo "a:b:c" | cut -d: -f2 | sed 's/b/B/' | grep B
awk 'BEGIN { print 6*7 }'
find /tmp/d -type f | sort | xargs echo
date +%Y | grep -q '^20'
x=$(echo sub)
test "$x" = sub
v=$(bash -c 'echo bash $BASH_VERSION')  # assignment: set -e checks bash's status
echo "$v" | cut -c1-9
zsh -c 'echo zsh $ZSH_VERSION; a=(1 2 3); print ${#a}'
zsh -fc 'zmodload zsh/system && zsystem supports flock && echo flock-ok'
sha256sum f | cut -c1-16
echo TEST PASS dynamic
