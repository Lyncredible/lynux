#!/bin/sh
# sysfs: CPU topology and block devices, through lscpu, lsblk, nproc.
set -e
export LANG=C.UTF-8 PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
grep -q "^sysfs /sys sysfs " /proc/mounts
[ "$(cat /sys/devices/system/cpu/online)" = 0 ]
[ "$(nproc)" = 1 ] && [ "$(getconf _NPROCESSORS_CONF)" = 1 ]
lscpu | grep -q '^CPU(s): *1$'
lscpu | grep -q '^CPU op-mode(s): *32-bit, 64-bit$'
lscpu | grep -q '^NUMA node0 CPU(s): *0$'
echo "cpu ok"
# Each check prints what it saw when it fails.
want() {
    got=$(eval "$1" 2>&1) || true
    [ "$got" = "$2" ] || { echo "FAIL: $1: got '$got', want '$2'"; exit 1; }
}
want "readlink -f /sys/dev/block/254:0" /sys/devices/virtual/block/vda
want "cat /sys/block/vda/size" $((64 * 2048))
want "lsblk -dnb -o NAME,MAJ:MIN,SIZE,TYPE | tr -s ' '" "vda 254:0 67108864 disk"
if [ "$(lsblk -dn -o FSTYPE /dev/vda)" != ext3 ]; then
    # Diagnose: lsblk and libblkid debug logs.
    LSBLK_DEBUG=all LIBBLKID_DEBUG=all lsblk -dn -o FSTYPE /dev/vda 2>&1 | grep -v "^$" | head -150
    echo "FAIL: lsblk FSTYPE"
    exit 1
fi
echo "block ok"
mkdir -p /mnt/s
mount -t sysfs sysfs /mnt/s
[ "$(cat /mnt/s/block/vda/dev)" = 254:0 ]
umount /mnt/s
echo "TEST PASS sysfs"
