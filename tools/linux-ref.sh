#!/bin/sh
# Run a static test binary as root on a real Linux kernel (the host's
# Ubuntu kernel version; only the capability LSM, so no AppArmor or Yama)
# under QEMU/KVM, as a reference for Lynux behavior; optionally on top of a
# rootfs cpio. The kernel package is downloaded once into build/ref.
#   tools/linux-ref.sh build/user/bin/perm build/rootfs-base.cpio
set -e
[ -n "$1" ] || { echo "usage: $0 <static-binary> [rootfs.cpio]" >&2; exit 2; }
R=build/ref
K=$R/vmlinuz
if [ ! -f $K ]; then
    mkdir -p $R/dl
    (cd $R/dl && apt download "linux-image-$(uname -r)")
    dpkg-deb -x $R/dl/*.deb $R/x
    cp $R/x/boot/vmlinuz-* $K
fi
command rm -rf $R/root
mkdir -p $R/root/dev
gcc -static -O2 -o $R/root/refinit tools/refinit.c
cp "$1" $R/root/test
python3 tools/mkcpio.py $R/root $R/test.cpio >/dev/null
cat ${2:-} $R/test.cpio > $R/ref.cpio
timeout 300 qemu-system-x86_64 -enable-kvm -cpu host -m 2G -kernel $K -initrd $R/ref.cpio \
    -append "console=ttyS0 rdinit=/refinit quiet panic=-1 loglevel=1 lsm=capability,landlock" \
    -nographic -no-reboot | tr -d '\r' | sed 's/.*\x1b\[2J//' |
    grep -av "SeaBIOS\|iPXE\|Booting from\|reboot: Power down\|^\s*$"
