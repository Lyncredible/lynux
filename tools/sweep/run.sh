#!/bin/sh
# Run a static sweep program on reference Linux and on Lynux (the last
# release build), and diff the lines that match a pattern. Everything goes
# to build/sweep. The kernel comes from tools/linux-ref.sh's first run.
#   tools/sweep/run.sh tools/sweep/setopt.c '^set '
set -e
[ -n "$2" ] || { echo "usage: $0 <file.c> <line-regex>" >&2; exit 2; }
cd "$(dirname "$0")/../.."
S=build/sweep
n=$(basename "$1" .c)
mkdir -p $S/root/tmp $S/root/dev $S/root/tests
gcc -static -O2 -w -o $S/root/test "$1"
gcc -static -O2 -o $S/root/refinit tools/refinit.c
cp -f $S/root/test $S/root/tests/sweep
python3 tools/mkcpio.py $S/root $S/root.cpio >/dev/null
timeout 60 qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 1G \
    -kernel build/ref/vmlinuz -initrd $S/root.cpio \
    -append "console=ttyS0 rdinit=/refinit quiet panic=-1 loglevel=1 lsm=capability,landlock" \
    -display none -monitor none -serial file:$S/$n-linux.raw -no-reboot || true
timeout 60 tools/qemu.sh target/x86_64-unknown-none/release/lynux $S/root.cpio \
    "init=/tests/sweep" </dev/null >$S/$n-lynux.raw 2>&1 || true
for k in linux lynux; do
    tr -d '\r' <$S/$n-$k.raw | grep -aE "$2" >$S/$n-$k.txt || true
    [ -s $S/$n-$k.txt ] || { echo "no output from $k: see $S/$n-$k.raw" >&2; exit 1; }
done
diff $S/$n-linux.txt $S/$n-lynux.txt >$S/$n.diff || true
wc -l $S/$n-linux.txt $S/$n-lynux.txt $S/$n.diff | head -3
