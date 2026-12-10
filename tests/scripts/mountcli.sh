#!/bin/sh
# mount(8) workflows: tmpfs with options, bind, read-only bind remount
# (enforced per mount), move, filesystem remount ro/rw, umount. (Ubuntu's
# libmount is built without the fd-based mount API, so this is mount(2);
# the new API is covered by the mountapi C test.)
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C
fail() { echo "FAIL: $*"; exit 1; }
mount -t proc proc /proc 2>/dev/null
mkdir -p /mnt/a /mnt/b /mnt/c
mount -t tmpfs -o size=1m,mode=0700 scratch /mnt/a || fail "mount tmpfs"
grep -q '^scratch /mnt/a tmpfs rw' /proc/mounts || fail "not in /proc/mounts"
echo hi > /mnt/a/f || fail "write"
echo "fsmount ok"

mount --bind /mnt/a /mnt/b || fail "bind"
mount -o remount,ro,bind /mnt/b || fail "remount ro bind"
echo x 2>/tmp/err > /mnt/b/g && fail "wrote to ro bind"
grep -q "Read-only file system" /tmp/err || fail "no EROFS: $(cat /tmp/err)"
echo x > /mnt/a/g || fail "a not writable"
[ "$(cat /mnt/b/f)" = hi ] || fail "bind content"
echo "bind ok"

# -n: util-linux 2.39's libmount fails a move it can't record in utab.
mount -n --move /mnt/b /mnt/c || fail "move"
grep -q ' /mnt/b ' /proc/mounts && fail "b still mounted"
grep -q ' /mnt/c .* ro' /proc/mounts || fail "c not ro"
echo "move ok"

mount -o remount,ro /mnt/a || fail "remount ro"
echo x > /mnt/a/h 2>/dev/null && fail "wrote to ro fs"
mount -o remount,rw /mnt/a || fail "remount rw"
echo x > /mnt/a/h || fail "rw again"
echo "remount ok"

umount /mnt/c && umount /mnt/a || fail "umount"
grep -q /mnt/ /proc/mounts && fail "left mounted"
echo "TEST PASS mountcli"
