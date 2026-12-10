#!/bin/sh
# Build a bootable ext4 server image from build/rootfs-extra (tests/build.sh):
# sshd, a `dev` user, node and npm, Claude Code. Boot it with tools/server.sh.
# Usage: tools/mkserver.sh [IMG]   (default build/server.img)
# Env: SIZE   image size when IMG doesn't exist (default 8G)
#      KEYS   file with SSH public keys for root and dev (default: ~/.ssh/*.pub)
#      NODE   node binary (default: node on PATH; "none" to skip)
#      CLAUDE claude binary (default: claude on PATH; "none" to skip)
#      HOOKS  directory of extra startup scripts for /etc/lynux/rc.d
set -e
IMG=${1:-build/server.img}
R=build/rootfs-server
A=build/rootfs-server-add
[ -d build/rootfs-extra ] || { echo "build/rootfs-extra missing: run tests/build.sh" >&2; exit 1; }
rm -rf $R $A
cp -a build/rootfs-extra $R
rm -rf $R/tests
cp -a rootfs/server/. $R/
mkdir -p $R/usr/local/bin $R/usr/local/lib $R/var/log $R/var/empty $R/etc/lynux/rc.d
gcc -static -O2 -o $R/usr/sbin/lynux-init tools/server-init.c
for n in init poweroff reboot halt; do ln -sf lynux-init $R/usr/sbin/$n; done

# node and npm, Claude Code (the native binary), and their shared libraries.
[ -n "$NODE" ] || NODE=$(node -p process.execPath 2>/dev/null || true)
[ "$NODE" = none ] && NODE=
[ -n "$CLAUDE" ] || CLAUDE=$(command -v claude 2>/dev/null || true)
[ "$CLAUDE" = none ] && CLAUDE=
[ -n "$NODE" ] && NODE=$(readlink -f "$NODE")
[ -n "$CLAUDE" ] && CLAUDE=$(readlink -f "$CLAUDE")
if [ -n "$NODE$CLAUDE" ]; then
  printf '%s\n' $NODE $CLAUDE > build/server-add.txt
  python3 tools/mkrootfs.py build/server-add.txt $A
  [ -d $A/usr/lib ] && cp -a $A/usr/lib/. $R/usr/lib/
  [ -d $A/lib ] && [ ! -L $A/lib ] && cp -a $A/lib/. $R/usr/lib/
  rm -rf $A build/server-add.txt
fi
if [ -n "$NODE" ]; then
  cp "$NODE" $R/usr/local/bin/node
  npm=$(dirname "$(dirname "$NODE")")/lib/node_modules/npm
  if [ -d "$npm" ]; then
    mkdir -p $R/usr/local/lib/node_modules
    cp -a "$npm" $R/usr/local/lib/node_modules/
    ln -sf ../lib/node_modules/npm/bin/npm-cli.js $R/usr/local/bin/npm
    ln -sf ../lib/node_modules/npm/bin/npx-cli.js $R/usr/local/bin/npx
  fi
fi
[ -n "$CLAUDE" ] && cp "$CLAUDE" $R/usr/local/bin/claude

# Users: root and dev (uid 1000), keyed by $KEYS.
cat >> $R/etc/passwd <<P
sshd:x:100:65534::/run/sshd:/usr/sbin/nologin
dev:x:1000:1000:dev:/home/dev:/bin/bash
P
echo "dev:x:1000:" >> $R/etc/group
mkdir -p $R/root/.ssh $R/home/dev/.ssh
if [ -n "$KEYS" ]; then cat "$KEYS"; else cat ~/.ssh/*.pub 2>/dev/null || true; fi > $R/root/.ssh/authorized_keys
cp $R/root/.ssh/authorized_keys $R/home/dev/.ssh/authorized_keys
cp $R/etc/profile $R/home/dev/.profile
chmod 700 $R/root/.ssh $R/home/dev/.ssh
chmod 600 $R/root/.ssh/authorized_keys $R/home/dev/.ssh/authorized_keys
if [ -n "$HOOKS" ]; then cp "$HOOKS"/* $R/etc/lynux/rc.d/ && chmod +x $R/etc/lynux/rc.d/*; fi

[ -e "$IMG" ] || truncate -s "${SIZE:-8G}" "$IMG"
mke2fs -q -F -t ext4 -L lynux -d $R "$IMG"
# mke2fs -d keeps the builder's ownership: everything is root's but ~dev.
(cd $R && find . -mindepth 1) | python3 -c '
import sys
for p in sys.stdin:
    p = p.rstrip("\n")[1:]
    i = 1000 if p == "/home/dev" or p.startswith("/home/dev/") else 0
    print("sif \"%s\" uid %d\nsif \"%s\" gid %d" % (p, i, p, i))
print("sif / uid 0\nsif / gid 0")
' > build/server-owners.cmd
debugfs -w -f build/server-owners.cmd "$IMG" >/dev/null 2>&1
rm -f build/server-owners.cmd
echo "built $IMG"
