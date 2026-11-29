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
    /tests/fstest /mnt
    mkdir /mnt/persist
    seq 1 100000 > /mnt/persist/big
    echo small > /mnt/persist/small
    (cd /mnt/persist && md5sum big small > sums)
  else
    (cd /mnt/persist && md5sum -c sums) || fail sums
    [ "$(cat /mnt/names/b)" = AAA ] || fail names
    [ -L /mnt/names/sl ] || fail symlink
    echo again >> /mnt/persist/small
  fi
  grep -q "/dev/vda /mnt $ty rw" /proc/mounts || fail mounts
  df /mnt | grep -q /dev/vda || fail df
  umount /mnt
  grep -q /mnt /proc/mounts && fail still-mounted
  ;;
host)
  mount -t "$ty" /dev/vda /mnt
  (cd /mnt && md5sum -c --quiet sums) || fail sums
  [ "$(ls /mnt/bigdir | wc -l)" = 3000 ] || fail count
  for i in $(seq 0 2 2999); do rm /mnt/bigdir/f$i; done
  for i in $(seq 1 500); do echo $i > /mnt/bigdir/new$i; done
  [ "$(ls /mnt/bigdir | wc -l)" = 2000 ] || fail count2
  [ "$(cat /mnt/bigdir/f1)" = 1 ] || fail f1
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
ext4ro)
  mount -t ext4 /dev/vda /mnt
  grep -q "/dev/vda /mnt ext4 ro" /proc/mounts || fail not-ro
  (cd /mnt && md5sum -c --quiet sums) || fail sums
  if touch /mnt/x 2>/dev/null; then fail writable; fi
  umount /mnt
  ;;
esac
echo "TEST PASS ext-$mode"
