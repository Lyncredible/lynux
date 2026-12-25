#!/bin/sh
# ext2/3 tests on /dev/vda. Usage: ext.sh MODE [FSTYPE]; $BOOT = boot number.
set -e
mode=$1 ty=${2:-ext3}
mkdir -p /mnt
fail() { echo "EXT-FAIL $*"; exit 1; }
case $mode in
basic)
  mount -t "$ty" /dev/vda /mnt
  if [ "${BOOT:-1}" = 1 ]; then
    /tests/fstest /mnt /dev/vda
    /tests/xattr /mnt
    mkdir /mnt/persist
    seq 1 100000 > /mnt/persist/big
    echo small > /mnt/persist/small
    (cd /mnt/persist && md5sum big small > sums)
    touch -d '2020-01-02 03:04:05.123456789' /mnt/persist/ts
    /tests/tmpfile /mnt/persist | grep -q "TEST PASS tmpfile-dir" || fail tmpfile
    # A POSIX ACL in the on-disk ext4_acl format (checked by the host).
    echo acl > /mnt/persist/aclf
    chmod 600 /mnt/persist/aclf
    setfacl -m u:65534:r /mnt/persist/aclf
    if [ "$ty" = ext4 ]; then
      # A fragmented file: one extent per write, a multi-level extent tree.
      i=0
      while [ $i -lt 1500 ]; do
        dd if=/dev/urandom of=/mnt/persist/frag bs=4096 count=1 seek=$((i * 2)) conv=notrunc 2>/dev/null
        i=$((i + 1))
      done
      (cd /mnt/persist && md5sum frag > fragsum)
    fi
  else
    (cd /mnt/persist && md5sum -c sums) || fail sums
    if [ "$ty" = ext4 ]; then
      (cd /mnt/persist && md5sum -c fragsum) || fail frag
      # Shrink the tree, fill a hole, then check the result.
      head -c 2000000 /mnt/persist/frag > /tmp/f2
      dd of=/mnt/persist/frag bs=1 seek=2000000 count=0 2>/dev/null
      cmp /tmp/f2 /mnt/persist/frag || fail frag-trunc
      printf hole | dd of=/mnt/persist/frag bs=1 seek=4096 conv=notrunc 2>/dev/null
      [ "$(dd if=/mnt/persist/frag bs=1 skip=4096 count=4 2>/dev/null)" = hole ] || fail frag-hole
      sync
    fi
    /tests/xattr /mnt check | grep -q "TEST PASS xattr-check" || fail xattr-check
    [ "$(setpriv --reuid=65534 --regid=65534 --clear-groups cat /mnt/persist/aclf)" = acl ] || fail acl-read
    [ "$(cat /mnt/persist/tmpl)" = tmpfile-data ] || fail tmpfile-persist
    # Nanosecond timestamps persist on large-inode volumes (mkfs default 256 bytes).
    case $(stat -c %y /mnt/persist/ts) in
      "2020-01-02 03:04:05.123456789"*) ;;
      *.000000000*) [ "$(dumpe2fs -h /dev/vda 2>/dev/null | grep 'Inode size' | grep -o '[0-9]*$')" = 128 ] || fail ts-nsec ;;
      *) fail ts "$(stat -c %y /mnt/persist/ts)" ;;
    esac
    [ "$(cat /mnt/names/b)" = AAA ] || fail names
    [ -L /mnt/names/sl ] || fail symlink
    echo again >> /mnt/persist/small
  fi
  grep -q "/dev/vda /mnt $ty rw" /proc/mounts || fail mounts
  df /mnt | grep -q /dev/vda || fail df
  # Busy: an open file keeps a normal umount from succeeding.
  exec 3</mnt/persist/small
  if umount /mnt 2>/dev/null; then fail umount-busy; fi
  grep -q " /mnt " /proc/mounts || fail detached-while-busy
  exec 3<&-
  # Lazy: detached at once; the disk stays owned until the last file closes.
  exec 4>/mnt/persist/lazy
  umount -l /mnt
  grep -q " /mnt " /proc/mounts && fail lazy-still-listed
  echo late-write >&4
  if mount -t "$ty" /dev/vda /mnt 2>/dev/null; then fail double-mount; fi
  exec 4>&-
  mount -t "$ty" /dev/vda /mnt
  [ "$(cat /mnt/persist/lazy)" = late-write ] || fail lazy-data
  rm /mnt/persist/lazy
  # Read-only until unmounted, not for the next mount.
  mount -o remount,ro /mnt
  touch /mnt/ro 2>/dev/null && fail remount-ro
  umount /mnt
  mount -t "$ty" /dev/vda /mnt
  touch /mnt/rw && rm /mnt/rw || fail rw-again
  umount /mnt
  grep -q /mnt /proc/mounts && fail still-mounted
  ;;
host)
  mount -t "$ty" /dev/vda /mnt
  (cd /mnt && md5sum -c --quiet sums) || fail sums
  /tests/xattr /mnt host | grep -q "TEST PASS xattr-host" || fail xattr-host
  # An ACL set on the host (mkfs -d copies it).
  getfacl -c /mnt/aclf 2>/dev/null | grep -qx "user:nobody:r--" || fail "acl-host: $(getfacl -c /mnt/aclf)"
  [ "$(setpriv --reuid=65534 --regid=65534 --clear-groups cat /mnt/aclf)" = acl ] || fail acl-host-read
  [ "$(ls /mnt/bigdir | wc -l)" = 3000 ] || fail count
  for i in $(seq 0 2 2999); do rm /mnt/bigdir/f$i; done
  for i in $(seq 1 500); do echo $i > /mnt/bigdir/new$i; done
  [ "$(ls /mnt/bigdir | wc -l)" = 2000 ] || fail count2
  [ "$(cat /mnt/bigdir/f1)" = 1 ] || fail f1
  # Full disk: a failed xattr update keeps the old attributes.
  dd if=/dev/zero of=/mnt/fill bs=64k 2>/dev/null || true
  /tests/xattr /mnt enospc | grep -q "TEST PASS xattr-enospc" || fail xattr-enospc
  rm /mnt/fill
  umount /mnt
  ;;
journal)
  mount -t ext3 /dev/vda /mnt
  [ "$(cat /mnt/victim)" = replayed-content ] || fail "not replayed: $(cat /mnt/victim)"
  echo after > /mnt/after
  umount /mnt
  ;;
mkfs)
  mkfs.ext3 -q -F /dev/vda
  mount -t ext3 /dev/vda /mnt
  /tests/fstest /mnt
  umount /mnt
  e2fsck -fn /dev/vda || fail e2fsck
  ;;
ext4edge)
  # Extent transitions: an unwritten block right after a written one, and a
  # tree that can't grow on a full disk.
  mount -t ext4 /dev/vda /mnt
  blk() { head -c 4096 /dev/zero | tr '\0' "$1"; }
  if [ "${BOOT:-1}" = 1 ]; then
    # Creation time (i_crtime): set when made, kept by later writes.
    t0=$(date +%s)
    : > /mnt/born
    b=$(stat -c %W /mnt/born)
    [ "$b" -ge "$t0" ] && [ "$b" -le "$(date +%s)" ] || fail "born $t0 $b"
    echo "$b" > /mnt/born
    [ "$(stat -c %W /mnt/born)" = "$b" ] || fail born-write
    blk B | dd of=/mnt/pre bs=4096 seek=1 conv=notrunc 2>/dev/null
    # Four extents (logical gaps), then fill the disk but one block.
    for i in 0 2 4 6; do blk F | dd of=/mnt/frag bs=4096 seek=$i conv=notrunc 2>/dev/null; done
    blk o > /mnt/one
    sync
    free0=$(stat -f -c %f /mnt)
    dd if=/dev/zero of=/mnt/fill bs=4096 2>/dev/null || true
    rm /mnt/one
    sync
    [ "$(stat -f -c %f /mnt)" = 1 ] || fail "free $(stat -f -c %f /mnt)"
    # A fifth extent needs a tree block too: ENOSPC, and nothing leaks.
    if blk F | dd of=/mnt/frag bs=4096 seek=8 conv=notrunc 2>/dev/null; then fail grew; fi
    sync
    [ "$(stat -f -c %f /mnt)" = 1 ] || fail "leak $(stat -f -c %f /mnt)"
    rm /mnt/fill /mnt/frag
    sync
    [ "$(stat -f -c %f /mnt)" -ge $((free0 + 4)) ] || fail "recovered $free0 $(stat -f -c %f /mnt)"
  fi
  [ "$(head -c 4096 /mnt/pre | tr -d A | wc -c)" = 0 ] || fail pre-a
  [ "$(tail -c 4096 /mnt/pre | tr -d B | wc -c)" = 0 ] || fail pre-b
  [ "$(stat -c %s /mnt/pre)" = 8192 ] || fail pre-size
  [ "$(stat -c %W /mnt/born)" = "$(cat /mnt/born)" ] || fail born-kept
  # Made by debugfs on the host, with its own crtime.
  [ "$(stat -c %W /mnt/pre)" -gt 0 ] || fail pre-born
  umount /mnt
  ;;
ext4fail)
  # A write error (lynux_fail_after) at each point while a fifth extent
  # grows the tree: afterwards no block the (open) inode maps goes to
  # another file.
  mount -t ext4 /dev/vda /mnt
  F=/sys/block/vda/lynux_fail_after
  [ "$(cat $F)" = -1 ] || fail hook
  blk() { head -c 4096 /dev/zero | tr '\0' "$1"; }
  n=0 ok= fails=0
  while [ $n -lt 80 ] && [ -z "$ok" ]; do
    rm -f /mnt/g /mnt/o
    for i in 0 2 4 6; do blk G | dd of=/mnt/g bs=4096 seek=$i conv=notrunc 2>/dev/null; done
    dd if=/dev/null of=/mnt/g bs=4096 seek=10 2>/dev/null
    [ "$(stat -c %s /mnt/g)" = 40960 ] || fail size
    sync
    # Held open: the cached inode (what a failed write left) stays live.
    exec 3< /mnt/g
    echo $n > $F
    if blk V | dd of=/mnt/g bs=4096 seek=8 conv=notrunc 2>/dev/null; then ok=1; else fails=$((fails + 1)); fi
    echo -1 > $F
    b=$(/tests/fibmap /mnt/g 8) || fail fibmap
    echo "n=$n ok=$ok mapped=$b free=$(stat -f -c %f /mnt)"
    # Another file takes every free block.
    dd if=/dev/zero of=/mnt/o bs=4096 2>/dev/null || true
    if [ "$b" != 0 ] && /tests/fibmap /mnt/o all | grep -qx "$b"; then
      fail "n=$n: block $b of g given to o"
    fi
    exec 3<&-
    n=$((n + 1))
  done
  [ -n "$ok" ] && [ $fails -gt 2 ] || fail "ok=$ok fails=$fails"
  echo "failures $fails"
  [ "$(/tests/fibmap /mnt/g 8)" != 0 ] || fail mapped
  [ "$(dd if=/mnt/g bs=4096 skip=8 count=1 2>/dev/null | tr -d V | wc -c)" = 0 ] || fail content
  umount /mnt
  ;;
ext4ro)
  # A feature this driver cannot write (bigalloc): read-only.
  mount -t ext4 /dev/vda /mnt
  grep -q "/dev/vda /mnt ext4 ro" /proc/mounts || fail not-ro
  (cd /mnt && md5sum -c --quiet sums) || fail sums
  if touch /mnt/x 2>/dev/null; then fail writable; fi
  if mount -o remount,rw /mnt 2>/dev/null; then fail remount-rw; fi
  grep -q "/dev/vda /mnt ext4 ro" /proc/mounts || fail ro-after-remount
  if touch /mnt/x 2>/dev/null; then fail writable-after-remount; fi
  umount /mnt
  ;;
esac
echo "TEST PASS ext-$mode"
