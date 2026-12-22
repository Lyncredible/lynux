#!/bin/sh
# e2fsprogs on an image file in tmpfs, gzip, iconv and locale: file I/O
# patterns (pread/pwrite at offsets, sparse images, fsync, ftruncate) and
# their results. Prints ABI lines compared against Linux
# (tests/compare-tools.sh). Times and UUIDs are fixed for repeatable output;
# what depends on the e2fsprogs version (default features, so free counts)
# is left out: only the journal's presence and changes in free counts.
set -u
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin E2FSPROGS_FAKE_TIME=1700000000
rc() { "$@" >/dev/null 2>&1; echo "rc=$?"; }
mkdir -p /ft
# The image must not land on the root file system.
mount -t tmpfs -o size=64m tmpfs /ft || { echo "ABI no tmpfs"; exit 1; }
img=/ft/img
U=11111111-2222-3333-4444-555555555555
echo "ABI mkfs $(rc mke2fs -q -F -t ext4 -b 4096 -U $U -E hash_seed=$U,root_owner=0:0,nodiscard -L lab -I 256 -N 2048 -g 2048 $img 32M)"
echo "ABI image $(stat -c '%s' $img) $(du -k --apparent-size $img | cut -f1) sparse=$([ "$(du -k $img | cut -f1)" -lt 32768 ] && echo 1 || echo 0)"
h() { dumpe2fs -h "$img" 2>/dev/null | grep -E "^($1):" | sed 's/[ \t][ \t]*/ /g' | tr '\n' '|'; }
# A superblock number, and whether the journal is on.
num() { dumpe2fs -h "$img" 2>/dev/null | sed -n "s/^$1: *//p"; }
journal() { dumpe2fs -h "$img" 2>/dev/null | grep '^Filesystem features:' | grep -qw has_journal && echo journal=1 || echo journal=0; }
echo "ABI super $(h 'Filesystem volume name|Filesystem UUID|Block count|Inode count|Block size|Inode size|Blocks per group|Filesystem state') $(journal)"
echo "ABI groups $(dumpe2fs $img 2>/dev/null | grep -c '^Group ') $(dumpe2fs $img 2>/dev/null | grep -oE 'superblock at [0-9]+' | tr '\n' ' ')"
echo "ABI fsck $(rc e2fsck -fn $img)"
echo "ABI tune $(rc tune2fs -L new -c 20 -i 1d -O ^has_journal $img) $(h 'Filesystem volume name|Maximum mount count|Check interval') $(journal)"
echo "ABI tune-journal $(rc tune2fs -O has_journal -J size=4 $img) $(journal)"
fb=$(num 'Free blocks'); fi=$(num 'Free inodes')
# debugfs writes files into the image (no mount needed).
printf 'hello ext4\n' > /ft/src
seq 1 20000 > /ft/big
debugfs -w -R "write /ft/src hello" $img >/dev/null 2>&1
debugfs -w -R "write /ft/big big" $img >/dev/null 2>&1
debugfs -w -R "mkdir d" $img >/dev/null 2>&1
echo "ABI ls $(debugfs -R 'ls -p /' $img 2>/dev/null | cut -d/ -f3,6,7 | tr '\n' ' ')"
echo "ABI cat $(debugfs -R 'cat /hello' $img 2>/dev/null)"
echo "ABI dump $(debugfs -R 'dump /big /ft/out' $img >/dev/null 2>&1; cmp /ft/big /ft/out && echo same) $(debugfs -R 'stat /big' $img 2>/dev/null | grep -oE 'Size: [0-9]+')"
echo "ABI fsck2 $(rc e2fsck -fy $img) $(rc e2fsck -fn $img) blocks-used=$((fb - $(num 'Free blocks'))) inodes-used=$((fi - $(num 'Free inodes')))"
# Corrupt the superblock's magic, then let e2fsck use a backup.
printf '\000\000' | dd of=$img bs=1 seek=$((1024 + 56)) conv=notrunc status=none
echo "ABI corrupt $(rc e2fsck -fn $img) $(rc e2fsck -fy -b 2048 -B 4096 $img) $(rc e2fsck -fn $img)"
echo "ABI resize $(rc truncate -s 48M $img) $(stat -c %s $img)"
# gzip: fixed names and times give fixed bytes.
gzip -9 -n -c /ft/big > /ft/big.gz
echo "ABI gzip $(stat -c %s /ft/big.gz) $(sha256sum < /ft/big.gz | cut -c1-16) $(gzip -t /ft/big.gz && echo ok) $(zcat /ft/big.gz | cmp - /ft/big && echo same)"
echo "ABI gzip-list $(gzip -l /ft/big.gz | tail -1 | tr -s ' ')"
printf 'garbage' > /ft/bad.gz
echo "ABI gzip-bad $(rc gzip -t /ft/bad.gz)"
# iconv and locale.
echo "ABI iconv $(printf 'caf\303\251' | iconv -f UTF-8 -t ISO-8859-1 | od -An -tx1 | tr -s ' ') $(rc sh -c 'printf "\303\251" | iconv -f UTF-8 -t ASCII')"
echo "ABI locale $(locale charmap) $(LC_ALL=C.UTF-8 locale charmap)"
umount /ft
echo "TEST PASS fs-tools"
