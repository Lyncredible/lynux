#!/bin/sh
# Build test artifacts into build/.
set -e
cd "$(dirname "$0")/.."
mkdir -p build
rm -rf build/vfs && cp -a tests/data/vfs build/vfs && ln -f build/vfs/etc/hello.txt build/vfs/etc/hard
python3 tools/mkcpio.py build/vfs build/vfs.cpio

# Static user test programs -> build/user.cpio
rm -rf build/user && mkdir -p build/user/bin
for src in tests/user/*.c; do
  name=$(basename "$src" .c)
  gcc -static -O2 -Wall -Wno-unused-result -o "build/user/bin/$name" "$src" -lpthread
done
python3 tools/mkcpio.py build/user build/user.cpio

# Rootfs from host distro binaries -> build/rootfs-base.cpio
python3 tools/mkrootfs.py rootfs/base.txt build/rootfs-base rootfs/overlay
mkdir -p build/rootfs-base/tests && cp tests/scripts/*.sh build/user/bin/* build/rootfs-base/tests/
python3 tools/mkcpio.py build/rootfs-base build/rootfs-base.cpio
