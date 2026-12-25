#!/bin/sh
# Build test artifacts into build/.
set -e
cd "$(dirname "$0")/.."
mkdir -p build
rm -rf build/vfs && cp -a tests/data/vfs build/vfs && ln -f build/vfs/etc/hello.txt build/vfs/etc/hard
python3 tools/mkcpio.py build/vfs build/vfs.cpio

# Static user test programs -> build/user.cpio
rm -rf build/user && mkdir -p build/user/bin
# A first line "// cflags: ..." replaces -static (e.g. -static-pie).
printf '%s\n' tests/user/*.c | xargs -P "$(nproc)" -I{} sh -ec '
  link=$(sed -n "1s|^// cflags: ||p" "$1")
  gcc ${link:--static} -O2 -Wall -Wno-unused-result -o "build/user/bin/$(basename "$1" .c)" "$1" -lpthread -lutil
' sh {}
python3 tools/mkcpio.py build/user build/user.cpio

# Rootfs from host distro binaries -> build/rootfs-base.cpio
python3 tools/mkrootfs.py rootfs/base.txt build/rootfs-base rootfs/overlay
mkdir -p build/rootfs-base/tests && cp tests/scripts/*.sh tests/scripts/*.py build/user/bin/* build/rootfs-base/tests/

# HTTPS fixture: private CA + cert for 10.0.2.2, and a git repo served over dumb HTTP.
F=build/fixture
if [ ! -f $F/server.pem ]; then
  rm -rf $F && mkdir -p $F
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=lynux-test-ca \
    -keyout $F/ca.key -out $F/ca.pem 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj /CN=10.0.2.2 -keyout $F/server.key -out $F/server.csr 2>/dev/null
  printf 'subjectAltName=IP:10.0.2.2\n' > $F/ext.cnf
  openssl x509 -req -in $F/server.csr -CA $F/ca.pem -CAkey $F/ca.key -CAcreateserial -days 3650 \
    -extfile $F/ext.cnf -out $F/server.pem 2>/dev/null
fi
rm -rf $F/www && mkdir -p $F/www && echo "fixture-ok" > $F/www/hello.txt
git init -q -b main $F/src && printf 'hello from fixture\n' > $F/src/README && \
  git -C $F/src add README && \
  git -C $F/src -c user.name=t -c user.email=t@t commit -qm init && \
  git clone -q --bare $F/src $F/www/repo.git && git -C $F/www/repo.git update-server-info && rm -rf $F/src
rm -rf $F/src && git init -q -b main $F/src && cp tests/data/zsh-plugin/plugin.zsh $F/src/ && \
  git -C $F/src add plugin.zsh && \
  git -C $F/src -c user.name=t -c user.email=t@t commit -qm plugin && \
  git clone -q --bare $F/src $F/www/plugin.git && git -C $F/www/plugin.git update-server-info && rm -rf $F/src
cp $F/ca.pem build/rootfs-base/tests/fixture-ca.pem
python3 tools/mkcpio.py build/rootfs-base build/rootfs-base.cpio
# The same without the test programs (tests/run.py adds those a test uses),
# and without the distro's files either.
python3 tools/mkcpio.py build/rootfs-base build/rootfs-base-sys.cpio 'tests/[^.]*$'
python3 tools/mkcpio.py build/rootfs-base build/rootfs-base-bare.cpio 'tests/[^.]*$|usr/.*/'

# Extra workloads rootfs (large): reused only if a previous build completed
# with the same manifests, overlay and builder (stamp: contents, modes, symlink targets).
X=build/rootfs-extra
stamp=$(python3 tools/fingerprint.py rootfs/extra.txt rootfs/base.txt rootfs/overlay tools/mkrootfs.py)
if [ -n "$LYNUX_EXTRA" ] || [ "$(cat $X.stamp 2>/dev/null)" != "$stamp" ] || [ ! -d $X ]; then
  rm -f $X.stamp
  python3 tools/mkrootfs.py rootfs/extra.txt $X rootfs/overlay
  echo "$stamp" > $X.stamp
fi
rm -rf build/rootfs-extra/tests && mkdir -p build/rootfs-extra/tests
cp tests/scripts/*.sh tests/scripts/*.py build/user/bin/* build/fixture/ca.pem build/rootfs-extra/tests/
mv build/rootfs-extra/tests/ca.pem build/rootfs-extra/tests/fixture-ca.pem
python3 tools/mkcpio.py build/rootfs-extra build/rootfs-extra.cpio
python3 tools/mkcpio.py build/rootfs-extra build/rootfs-extra-sys.cpio 'tests/[^.]*$'
