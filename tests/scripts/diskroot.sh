#!/bin/sh
# Booted from an ext3 root (root=/dev/vda, no initramfs).
set -e
fail() { echo "ROOT-FAIL $*"; exit 1; }
export HOME=/root
grep -q "^/dev/vda / ext3 rw" /proc/mounts || fail "$(cat /proc/mounts)"
grep -q " /dev devtmpfs" /proc/mounts || fail devtmpfs
[ -c /dev/null ] || fail null
if [ "$BOOT" = 1 ]; then
  [ ! -e /root/marker ] || fail stale
  zsh -c 'print -r -- zsh-$ZSH_VERSION' | grep -q '^zsh-5' || fail zsh
  git init -q /root/repo && echo hi > /root/repo/f && git -C /root/repo add f
  git -C /root/repo -c user.name=t -c user.email=t@t commit -qm first
  echo "boot1" > /root/marker
else
  [ "$(cat /root/marker)" = boot1 ] || fail marker
  [ "$(git -C /root/repo log --format=%s)" = first ] || fail git
  git -C /root/repo fsck --strict 2>/dev/null || fail git-fsck
  echo "boot2" >> /root/marker
fi
df / | grep -q /dev/vda || fail df
echo "TEST PASS diskroot"
