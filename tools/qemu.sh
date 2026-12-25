#!/bin/sh
# Usage: tools/qemu.sh KERNEL [INITRD] [CMDLINE] [extra qemu args...]
# LYNUX_DISPLAY (gtk, sdl, vnc=:1...): show the VGA screen (VTs, keyboard);
# the serial console stays on stdio.
set -e
KERNEL=$1; INITRD=$2; CMDLINE=$3
shift 3 2>/dev/null || shift $#
ACCEL=${LYNUX_ACCEL:-kvm}
if [ "$ACCEL" = kvm ] && [ ! -w /dev/kvm ]; then
  if [ -n "$LYNUX_ACCEL" ]; then
    echo "LYNUX_ACCEL=kvm requires write access to /dev/kvm" >&2
    exit 1
  fi
  ACCEL=tcg
fi
CPU=host
[ "$ACCEL" = kvm ] || CPU=max
SCREEN=-nographic
[ -n "$LYNUX_DISPLAY" ] && SCREEN="-display $LYNUX_DISPLAY"
set -- -machine q35,accel=$ACCEL -cpu $CPU -m ${LYNUX_MEM:-2G} -smp ${LYNUX_SMP:-2} \
  $SCREEN -no-reboot -serial stdio -monitor none \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
  -netdev user,id=n0${LYNUX_HOSTFWD:+,hostfwd=$LYNUX_HOSTFWD} -device virtio-net-pci,netdev=n0,disable-modern=on,romfile= \
  -kernel "$KERNEL" -append "$CMDLINE" "$@"
[ -n "$INITRD" ] && set -- "$@" -initrd "$INITRD"
exec qemu-system-x86_64 "$@"
