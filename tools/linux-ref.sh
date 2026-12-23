#!/bin/sh
# Run a static test binary as root on a real Linux kernel (the host's
# Ubuntu kernel version; only the capability LSM, so no AppArmor or Yama)
# under QEMU (KVM when /dev/kvm is usable, else emulation), as a reference
# for Lynux behavior; optionally on top of a rootfs cpio. The kernel package
# is downloaded once into build/ref. LYNUX_REF_KERNEL names another
# version's package, for a host not running an Ubuntu kernel (e.g.
# 7.0.0-44-generic, from linux-image-generic-hwe-24.04).
#   tools/linux-ref.sh build/user/bin/perm build/rootfs-base.cpio
set -e
[ -n "$1" ] || { echo "usage: $0 <static-binary> [rootfs.cpio]" >&2; exit 2; }
R=build/ref
K=$R/vmlinuz
if [ ! -f $K ]; then
    mkdir -p $R/dl
    (cd $R/dl && apt download "linux-image-${LYNUX_REF_KERNEL:-$(uname -r)}")
    dpkg-deb -x $R/dl/*.deb $R/x
    cp $R/x/boot/vmlinuz-* $K
fi
command rm -rf $R/root
mkdir -p $R/root/dev
gcc -static -O2 -o $R/root/refinit tools/refinit.c
cp "$1" $R/root/test
# LYNUX_REF_MODULES="fs/binfmt_misc ...": modules (paths under kernel/)
# that refinit loads first, from the same version's modules package; for
# features Ubuntu builds as modules that a distro loads on demand.
if [ -n "${LYNUX_REF_MODULES:-}" ]; then
    if [ ! -d $R/m ]; then
        mkdir -p $R/mdl
        (cd $R/mdl && apt download "linux-modules-${LYNUX_REF_KERNEL:-$(uname -r)}")
        dpkg-deb -x $R/mdl/*.deb $R/m
    fi
    mkdir -p $R/root/modules
    for m in $LYNUX_REF_MODULES; do
        cp $R/m/usr/lib/modules/*/kernel/$m.ko* $R/root/modules/
    done
fi
python3 tools/mkcpio.py $R/root $R/test.cpio >/dev/null
cat ${2:-} $R/test.cpio > $R/ref.cpio
# Without KVM, a TCG CPU without 5-level paging or protection keys, like
# the usual host (and like Lynux, which uses neither).
if [ -w /dev/kvm ]; then ACCEL="-enable-kvm -cpu host"; else ACCEL="-accel tcg -cpu max,la57=off,pku=off"; fi
# LYNUX_REF_NIC=1: a virtio NIC (eth0), for tests that need a second
# interface.
NIC=
[ -n "${LYNUX_REF_NIC:-}" ] && NIC="-nic user,model=virtio-net-pci"
# LYNUX_REF_DISK=IMG: a raw virtio disk (/dev/vda), for tests on a disk
# filesystem.
[ -n "${LYNUX_REF_DISK:-}" ] && NIC="$NIC -drive file=$LYNUX_REF_DISK,if=virtio,format=raw"
# shellcheck disable=SC2086
timeout 600 qemu-system-x86_64 $ACCEL -smp ${LYNUX_SMP:-2} -m 2G -kernel $K -initrd $R/ref.cpio \
    -append "console=ttyS0 rdinit=/refinit quiet panic=-1 loglevel=1 lsm=capability,landlock" \
    -nographic -no-reboot $NIC | tr -d '\r' | sed 's/.*\x1b\[2J//' |
    grep -av "SeaBIOS\|iPXE\|Booting from\|reboot: Power down\|^\s*$"
