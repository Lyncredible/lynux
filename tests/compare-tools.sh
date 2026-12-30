#!/bin/sh
# Compare only the deterministic observations, keeping both boot logs.
set -eu
cd "$(dirname "$0")/.."
[ -w /dev/kvm ] || { echo "test-abi requires access to /dev/kvm" >&2; exit 1; }
export LYNUX_ACCEL=kvm LYNUX_MEM=2G
mkdir -p build/abi
# The reference boots with 2 GiB like Lynux, so RAM-sized values match, and
# fails to unpack the whole base image there. Its scripts need no test
# binaries (chsh.sh only checks that /tests/perm exists).
ref=build/abi/ref-rootfs
rm -rf $ref && cp -a build/rootfs-base $ref
cp tests/scripts/*.sh tests/scripts/*.py $ref/tests/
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
# The reference launcher appends /refinit and /test to the base archive.
# Boot Lynux with that same combined image, including for account-tty.
combined=build/ref/ref.cpio
metadata=build/abi/inputs.txt
{
    date -u
    qemu-system-x86_64 --version | head -1
    echo "x86_64 KVM cpu=host smp=${LYNUX_SMP:-2} mem=$LYNUX_MEM"
    sha256sum target/x86_64-unknown-none/release/lynux
    if command -v dpkg-query >/dev/null; then
        dpkg-query -W bash coreutils gnu-coreutils passwd zsh 2>/dev/null || :
    fi
} > "$metadata"
for name in chsh gnu-tools gnu-fs account-tools account-tty sysctl sys-tools sysnet proc-tools proc-files proc-net ramfs fs-tools; do
    base=build/abi/$name
    image=$ref.cpio
    [ $name = account-tty ] && image=build/abi/tty.cpio
    tools/linux-ref.sh "tests/scripts/$name.sh" $image > "$base.linux.log"
    grep -Fxq "REF EXIT 0" "$base.linux.log" &&
        grep -Fxq "TEST PASS $name" "$base.linux.log" || { cat "$base.linux.log"; exit 1; }
    if [ "$name" = chsh ]; then
        file build/ref/vmlinuz >> "$metadata"
        sha256sum build/ref/vmlinuz >> "$metadata"
    fi
    echo "$name" >> "$metadata"
    sha256sum "$combined" >> "$metadata"
    LYNUX_TAIL=500000 python3 tests/run.py -v --image "$name" "$combined" > "$base.lynux.log" || { cat "$base.lynux.log"; exit 1; }
    for os in linux lynux; do
        tr -d '\r' < "$base.$os.log" | grep '^ABI ' > "$base.$os"
    done
    diff -u "$base.linux" "$base.lynux"
    echo "[MATCH] $name"
done
