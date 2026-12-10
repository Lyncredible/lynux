#!/bin/sh
# Usage: tools/qemu.sh KERNEL [INITRD] [CMDLINE] [extra qemu args...]
set -e
KERNEL=$1; INITRD=$2; CMDLINE=$3
shift 3 2>/dev/null || shift $#
ACCEL=${LYNUX_ACCEL:-kvm}
[ -w /dev/kvm ] || ACCEL=tcg
CPU=host
[ "$ACCEL" = kvm ] || CPU=max
set -- -machine q35,accel=$ACCEL -cpu $CPU -m ${LYNUX_MEM:-2G} -smp ${LYNUX_SMP:-2} \
  -nographic -no-reboot -serial stdio -monitor none \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
  -netdev user,id=n0${LYNUX_HOSTFWD:+,hostfwd=$LYNUX_HOSTFWD} -device virtio-net-pci,netdev=n0,disable-modern=on \
  -kernel "$KERNEL" -append "$CMDLINE" "$@"
[ -n "$INITRD" ] && set -- "$@" -initrd "$INITRD"
exec qemu-system-x86_64 "$@"
