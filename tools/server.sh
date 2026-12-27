#!/bin/sh
# Boot the server image (tools/mkserver.sh) with SSH forwarded from the host:
#   ssh -p 2222 dev@localhost
# Usage: tools/server.sh [IMG]   Env: PORT (2222), MEM (3G: rustc needs 2.1 to build Lynux), SMP (4)
IMG=${1:-build/server.img}
KERNEL=target/x86_64-unknown-none/release/lynux
export LYNUX_MEM=${MEM:-3G} LYNUX_SMP=${SMP:-4}
export LYNUX_HOSTFWD=tcp:127.0.0.1:${PORT:-2222}-:22
exec tools/qemu.sh $KERNEL "" "root=/dev/vda init=/sbin/lynux-init" \
  -drive file="$IMG",if=none,id=d0,format=raw -device virtio-blk-pci,drive=d0,disable-modern=on
