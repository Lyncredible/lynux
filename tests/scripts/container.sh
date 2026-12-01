#!/bin/sh
# A container root with util-linux: unshare -m, a tmpfs root with /usr bound
# in, pivot_root, lazy unmount of the old root; mount --move; chroot.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C
fail() { echo "FAIL: $*"; exit 1; }
mount -t proc proc /proc 2>/dev/null
mkdir -p /tmp/c
out=$(unshare -m sh -c '
  set -e
  mount -t tmpfs ctr /tmp/c
  mkdir /tmp/c/usr /tmp/c/old /tmp/c/proc /tmp/c/etc /tmp/c/tmp
  mount --bind /usr /tmp/c/usr
  for l in bin lib lib64 sbin; do if [ -L /$l ]; then cp -P /$l /tmp/c/$l; fi; done
  echo inside > /tmp/c/etc/hostname
  cd /tmp/c
  pivot_root . old
  exec /usr/bin/sh -c "
    mount -t proc proc /proc
    umount -l /old
    cat /etc/hostname
    findmnt -rn -o TARGET | sort | tr \"\n\" \" \"; echo
    [ -e /old/tests ] || echo isolated
    pwd
  "') || fail "container: $out"
echo "$out"
[ "$(echo "$out" | sed -n 1p)" = inside ] || fail hostname
[ "$(echo "$out" | sed -n 2p)" = "/ /proc /usr " ] || fail "mounts: $(echo "$out" | sed -n 2p)"
[ "$(echo "$out" | sed -n 3p)" = isolated ] || fail isolated
[ "$(echo "$out" | sed -n 4p)" = / ] || fail cwd
# The host namespace is untouched.
[ -e /tests/container.sh ] && ! grep -q " /tmp/c " /proc/self/mounts || fail host
echo "pivot_root ok"
# mount --move carries submounts; chroot into a mount sees it as /.
unshare -m sh -c '
  step() { echo "move: $1 failed"; cat /proc/self/mounts; exit 1; }
  mkdir -p /tmp/m1 /tmp/m2
  mount -t tmpfs a /tmp/m1 && mkdir /tmp/m1/s && mount -t tmpfs b /tmp/m1/s || step setup
  touch /tmp/m1/s/f
  # -n: no utab update (libmount 2.39 fails without /run/mount/utab).
  mount -n --move /tmp/m1 /tmp/m2 || step "mount --move"
  [ -e /tmp/m2/s/f ] && [ ! -e /tmp/m1/s ] || step moved
  findmnt -rn -o TARGET /tmp/m2/s | grep -qx /tmp/m2/s || step "findmnt $(findmnt -rn -o TARGET /tmp/m2/s)"
  mkdir -p /tmp/m2/usr && mount --bind /usr /tmp/m2/usr || step bind
  for l in bin lib lib64; do if [ -L /$l ]; then cp -P /$l /tmp/m2/$l; fi; done
  chroot /tmp/m2 /usr/bin/sh -c "[ -e /s/f ] && [ ! -e /tests ]" || step chroot
' || fail "move/chroot ($(mount --version))"
echo "move ok"
echo "TEST PASS container"
