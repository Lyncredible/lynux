#!/bin/sh
# sysfs: CPU topology and block devices, through lscpu, lsblk, nproc.
set -e
export LANG=C.UTF-8 PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
grep -q "^sysfs /sys sysfs " /proc/mounts
# Every CPU of the VM, in the /sys mounted at boot.
n=$(grep -c ^processor /proc/cpuinfo)
[ "$n" -ge 2 ]
list=0-$((n - 1))
[ "$(cat /sys/devices/system/cpu/online)" = "$list" ]
[ "$(nproc)" = "$n" ] && [ "$(getconf _NPROCESSORS_CONF)" = "$n" ]
lscpu | grep -q "^CPU(s): *$n\$"
lscpu | grep -q '^CPU op-mode(s): *32-bit, 64-bit$'
# lscpu lists two CPUs as "0,1".
[ "$n" = 2 ] && nlist=0,1 || nlist=$list
lscpu | grep -q "^NUMA node0 CPU(s): *$nlist\$"
[ "$(ls /sys/devices/system/node/node0 | grep -c '^cpu[0-9]')" = "$n" ]
echo "cpu ok"
# Each check prints what it saw when it fails.
want() {
    got=$(eval "$1" 2>&1) || true
    [ "$got" = "$2" ] || { echo "FAIL: $1: got '$got', want '$2'"; exit 1; }
}
want "readlink -f /sys/dev/block/254:0" /sys/devices/virtual/block/vda
want "cat /sys/block/vda/size" $((64 * 2048))
want "lsblk -dnb -o NAME,MAJ:MIN,SIZE,TYPE | tr -s ' '" "vda 254:0 67108864 disk"
# lsblk takes FSTYPE from udev when libudev accepts /sys, and there is no
# udevd here (as on Linux without it); blkid probes the device itself.
want "blkid -o value -s TYPE /dev/vda" ext3
echo "block ok"
# Network interfaces (class/net), of the mounting namespace.
want "ls /sys/class/net | tr '\\n' ' '" "eth0 lo "
want "cat /sys/class/net/eth0/address" 52:54:00:12:34:56
want "cat /sys/class/net/lo/type /sys/class/net/eth0/type | tr '\\n' ' '" "772 1 "
want "cat /sys/class/net/eth0/mtu" 1500
want "cat /sys/class/net/eth0/ifindex" "$(ip -o link show eth0 | cut -d: -f1)"
want "cat /sys/class/net/eth0/operstate" up
want "cat /sys/class/net/lo/operstate" unknown
want "readlink -f /sys/class/net/lo" /sys/devices/virtual/net/lo
want "readlink -f /sys/class/net/eth0/subsystem" /sys/class/net
# Live: state and counters follow the interface.
ip link set eth0 down
want "cat /sys/class/net/eth0/operstate" down
want "cat /sys/class/net/eth0/carrier" 0
ip link set eth0 up
want "cat /sys/class/net/eth0/operstate" up
tx=$(cat /sys/class/net/eth0/statistics/tx_packets)
ping -c 1 -W 2 10.0.2.2 > /dev/null 2>&1 || true
[ "$(cat /sys/class/net/eth0/statistics/tx_packets)" -gt "$tx" ] || { echo "FAIL: tx_packets $tx"; exit 1; }
mkdir -p /mnt/s
if command -v unshare > /dev/null; then
    want "unshare -n sh -c 'mount -t sysfs sysfs /mnt/s && ls /mnt/s/class/net; umount /mnt/s'" lo
fi
echo "net ok"
mkdir -p /mnt/s
mount -t sysfs sysfs /mnt/s
[ "$(cat /mnt/s/block/vda/dev)" = 254:0 ]
umount /mnt/s
echo "TEST PASS sysfs"
