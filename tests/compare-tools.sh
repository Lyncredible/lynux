#!/bin/sh
# Compare only the deterministic observations, keeping both boot logs.
set -eu
cd "$(dirname "$0")/.."
[ -w /dev/kvm ] || { echo "test-abi requires access to /dev/kvm" >&2; exit 1; }
export LYNUX_ACCEL=kvm
mkdir -p build/abi
# The reference boots with 2 GiB like Lynux, so RAM-sized values match, and
# fails to unpack the whole base image there. Its scripts need no test
# binaries (chsh.sh only checks that /tests/perm exists).
ref=build/abi/ref-rootfs
rm -rf $ref && cp -a build/rootfs-base $ref
find $ref/tests -type f ! -name '*.sh' ! -name '*.py' ! -name perm -delete
python3 tools/mkcpio.py $ref $ref.cpio >/dev/null
# account-tty needs Python and more tools, but not the whole extra image.
cat > build/abi/tty.txt <<'EOF'
include:../../rootfs/base.txt
include:../../rootfs/accounts.txt
cmd:python3
tree:/usr/lib/python$PYVER
EOF
python3 tools/mkrootfs.py build/abi/tty.txt build/abi/tty-rootfs rootfs/overlay
mkdir -p build/abi/tty-rootfs/tests
cp tests/scripts/account-tty.* build/abi/tty-rootfs/tests/
python3 tools/mkcpio.py build/abi/tty-rootfs build/abi/tty.cpio >/dev/null
for name in chsh gnu-tools account-tools account-tty sysctl sys-tools sysnet proc-tools proc-files proc-net ramfs fs-tools; do
    base=build/abi/$name
    image=$ref.cpio
    [ $name = account-tty ] && image=build/abi/tty.cpio
    tools/linux-ref.sh "tests/scripts/$name.sh" $image > "$base.linux.log"
    grep -Fxq "REF EXIT 0" "$base.linux.log" &&
        grep -Fxq "TEST PASS $name" "$base.linux.log" || { cat "$base.linux.log"; exit 1; }
    LYNUX_TAIL=500000 python3 tests/run.py -v -k "$name" > "$base.lynux.log" || { cat "$base.lynux.log"; exit 1; }
    for os in linux lynux; do
        tr -d '\r' < "$base.$os.log" | grep '^ABI ' > "$base.$os"
    done
    diff -u "$base.linux" "$base.lynux"
    echo "[MATCH] $name"
done
