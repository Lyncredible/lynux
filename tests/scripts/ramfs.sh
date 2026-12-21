#!/bin/sh
# ramfs: mount options, statfs, ownership, unlimited writes and user
# namespace mounts. ABI lines are compared against Linux (compare-tools.sh).
set -u
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
rc() { "$@" 2>&1; echo "rc=$?"; }
mkdir -p /rf
echo "ABI listed $(grep -c '^nodev	ramfs$' /proc/filesystems)"
mount -t ramfs none /rf
echo "ABI default $(stat -c "%a %u %g" /rf) $(findmnt -no FSTYPE,OPTIONS /rf | tr -s " ")"
echo "ABI statf $(stat -fc '%T %t %s %S %b %f %a %c %d %l' /rf)"
echo "ABI df $(df --output=fstype,size,used,avail /rf | tail -1 | tr -s ' ')"
dd if=/dev/zero of=/rf/f bs=64k count=16 2>/dev/null
echo "ABI file $(stat -c '%s %b' /rf/f) $(df --output=used /rf | tail -1 | tr -d ' ')"
umount /rf
mount -t ramfs -o mode=1700,size=1m,bogus none /rf
echo "ABI opts $(stat -c '%a' /rf) $(grep ' /rf ' /proc/mounts)"
umount /rf
echo "ABI badmode $(rc mount -t ramfs -o mode=9 none /rf | tail -1)"
setpriv --reuid=1000 --regid=1000 --clear-groups unshare -Urm sh -c \
    'mount -t ramfs none /rf && echo "ABI userns $(stat -c "%a %u %g" /rf)"'
echo "TEST PASS ramfs"
