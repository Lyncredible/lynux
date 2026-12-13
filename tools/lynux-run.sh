#!/bin/sh
# Usage: tools/lynux-run.sh BINARY [ARGS...]
# Boot Lynux with BINARY as /init (over build/rootfs-base.cpio when built)
# and print its output: the Lynux side of tools/linux-ref.sh comparisons.
set -e
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=$(realpath "$1"); shift
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/root"
command cp -f "$BIN" "$TMP/root/init"
python3 "$ROOT/tools/mkcpio.py" "$TMP/root" "$TMP/init.cpio"
INITRD=$TMP/init.cpio
if [ -f "$ROOT/build/rootfs-base.cpio" ]; then
  cat "$ROOT/build/rootfs-base.cpio" "$TMP/init.cpio" > "$TMP/all.cpio"
  INITRD=$TMP/all.cpio
fi
timeout ${LYNUX_TIMEOUT:-60} "$ROOT/tools/qemu.sh" "$ROOT/target/x86_64-unknown-none/release/lynux" \
  "$INITRD" "quiet init=/init $*" </dev/null | tr -d '\r' \
  | grep -av '^\(lynux:\|cmdline:\|memory:\|initramfs:\|net:\|smp:\)'
