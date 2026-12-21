#!/bin/sh
# Partitions. "root" (booted with root=/dev/vda2): the root filesystem is on
# a GPT partition. Otherwise, vda: a GPT disk made on the host (vda2 holds
# ext4 with a marker); vdb: blank, partitioned here with an MBR, primary and
# logical partitions, BLKRRPART; then mkfs, mount, lsblk, sysfs.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C
fail() { echo "FAIL: $*"; exit 1; }
mount -t proc proc /proc 2>/dev/null
mount -t sysfs sysfs /sys 2>/dev/null
if [ "$1" = root ]; then
  grep -q '^/dev/vda2 / ' /proc/mounts || fail "root: $(cat /proc/mounts)"
  echo hello > /root/partroot || fail "write root"
  sync
  echo "TEST PASS partroot"
  exit 0
fi
[ -b /dev/vda1 ] && [ -b /dev/vda2 ] && [ ! -e /dev/vda3 ] || fail "gpt nodes: $(ls /dev/vd*)"
[ "$(cat /sys/class/block/vda2/partition)" = 2 ] || fail "sysfs partition"
[ "$(cat /sys/class/block/vda2/start)" = 67584 ] || fail "sysfs start $(cat /sys/class/block/vda2/start)"
[ "$(cat /sys/class/block/vda1/size)" = 65536 ] || fail "sysfs size"
mkdir -p /mnt/a /mnt/b
mount /dev/vda2 /mnt/a || fail "mount vda2"
[ "$(cat /mnt/a/marker)" = on-vda2 ] || fail marker
blkid /dev/vda2 | grep -q 'TYPE="ext4"' || fail "blkid: $(blkid /dev/vda2)"
lsblk -rno NAME,TYPE,MOUNTPOINTS /dev/vda > /tmp/lsblk || fail lsblk
grep -qx 'vda2 part /mnt/a' /tmp/lsblk || fail "lsblk: $(cat /tmp/lsblk)"
mount /dev/vda /mnt/b 2>/dev/null && fail "whole disk mounted while vda2 is"
umount /mnt/a
echo "gpt ok"
# MBR in the guest: two primaries, an extended one with two logicals.
printf 'label: dos\n,16M,L\n,16M,L\n,,E\n,8M,L\n,,L\n' | sfdisk -q /dev/vdb 2>/tmp/sfdisk.err || fail "sfdisk: $(cat /tmp/sfdisk.err)"
for p in 1 2 5 6; do [ -b /dev/vdb$p ] || fail "vdb$p missing: $(ls /dev/vdb*)"; done
[ -e /dev/vdb3 ] && fail "extended container listed"
[ "$(cat /sys/class/block/vdb6/partition)" = 6 ] || fail "sysfs vdb6"
mkfs.ext4 -q /dev/vdb5 || fail mkfs
mount /dev/vdb5 /mnt/b || fail "mount vdb5"
echo data > /mnt/b/f && sync
blockdev --rereadpt /dev/vdb 2>/dev/null && fail "BLKRRPART while mounted"
umount /mnt/b
mount /dev/vdb5 /mnt/b && [ "$(cat /mnt/b/f)" = data ] || fail remount
umount /mnt/b
# A new table: the old partitions go.
printf 'label: dos\n,,L\n' | sfdisk -q /dev/vdb 2>/tmp/sfdisk.err || fail "sfdisk 2: $(cat /tmp/sfdisk.err)"
[ -b /dev/vdb1 ] && [ ! -e /dev/vdb5 ] && [ ! -e /sys/class/block/vdb5 ] || fail "after reread: $(ls /dev/vdb*)"
echo "mbr ok"
# /proc/partitions and /proc/diskstats (Linux's layouts); vdb1 was read.
[ "$(head -1 /proc/partitions)" = "major minor  #blocks  name" ] && [ -z "$(sed -n 2p /proc/partitions)" ] || fail "partitions header: $(head -2 /proc/partitions)"
grep -qE '^ 25[34]        0     131072 vda$' /proc/partitions || fail "partitions: $(cat /proc/partitions)"
grep -qE '^ 25[34]       17 +[0-9]+ vdb1$' /proc/partitions || fail "partitions vdb1: $(cat /proc/partitions)"
[ "$(awk '{print NF}' /proc/diskstats | sort -u)" = 20 ] || fail "diskstats: $(cat /proc/diskstats)"
dd if=/dev/vdb1 of=/dev/null bs=4k count=8 iflag=direct 2>/dev/null
awk '$3 == "vdb1" && $4 > 0 && $6 >= 64 {f=1} END {exit !f}' /proc/diskstats || fail "diskstats vdb1: $(grep vdb1 /proc/diskstats)"
awk '$3 == "vda" && $8 > 0 {f=1} END {exit !f}' /proc/diskstats || fail "diskstats vda writes: $(grep vda /proc/diskstats)"
awk 'NF == 17 && $1 > 0 && $3 >= 64 && length($0) == 17 * 9 - 1 {f=1} END {exit !f}' /sys/class/block/vdb1/stat || fail "sysfs stat: $(cat /sys/class/block/vdb1/stat)"
echo "stats ok"
echo "TEST PASS parts"
