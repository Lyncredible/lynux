#!/bin/sh
# Build a bootable ext4 server image from build/rootfs-extra (tests/build.sh):
# sshd, a `dev` user, node and npm, Claude Code. Boot it with tools/server.sh.
# Usage: tools/mkserver.sh [IMG]   (default build/server.img)
# Env: SIZE   image size when IMG doesn't exist (default 8G)
#      KEYS   file with SSH public keys for root and dev (default: ~/.ssh/*.pub)
#      NODE   node binary (default: node on PATH; "none" to skip)
#      CLAUDE claude binary (default: claude on PATH; "none" to skip)
#      RUST   rustup on PATH (default: rustup on PATH; "none" to skip). With a
#             toolchain: the host's rust-toolchain.toml toolchain (minus docs)
#             goes to /usr/local/rustup, /usr/local/bin wraps the proxies, and
#             the source (tracked files) with vendored crates lands in
#             /home/dev/lynux, so Lynux builds in the VM without a network.
#      HOOKS  directory of extra startup scripts for /etc/lynux/rc.d
set -e
IMG=${1:-build/server.img}
R=build/rootfs-server-$(basename "$IMG" .img)  # its own: images are made in parallel
A=$R-add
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
  printf '%s\n' $NODE $CLAUDE > $A.txt
  python3 tools/mkrootfs.py $A.txt $A
  [ -d $A/usr/lib ] && cp -a $A/usr/lib/. $R/usr/lib/
  [ -d $A/lib ] && [ ! -L $A/lib ] && cp -a $A/lib/. $R/usr/lib/
  rm -rf $A $A.txt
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

# The Rust toolchain and the Lynux source, so Lynux builds inside the VM.
[ -n "$RUST" ] || RUST=$(command -v rustup 2>/dev/null || true)
[ "$RUST" = none ] && RUST=
REPO=$(cd "$(dirname "$0")/.." && pwd)
if [ -n "$RUST" ]; then
  CH=$(sed -n 's/^channel = "\([^"]*\)".*/\1/p' "$REPO/rust-toolchain.toml")
  TC=$(cd "$REPO" && rustup show active-toolchain 2>/dev/null | awk '{print $1}')
  RH=${RUSTUP_HOME:-$HOME/.rustup}
  if [ -z "$TC" ] || [ ! -d "$RH/toolchains/$TC/lib/rustlib/x86_64-unknown-none" ]; then
    echo "mkserver: no $CH toolchain with x86_64-unknown-none in $RH; skipping Rust" >&2
    RUST=
  fi
fi
if [ -n "$RUST" ]; then
  # The toolchain without its docs, as a system-wide rustup home.
  mkdir -p $R/usr/local/rustup/toolchains
  tar -cf - -C "$RH/toolchains" --exclude="$TC/share/doc" "$TC" |
    tar -xf - -C $R/usr/local/rustup/toolchains
  {
    echo 'version = "12"'
    echo "default_toolchain = \"$TC\""
    echo 'profile = "default"'
    echo 'enable_update_check = false'
    echo
    echo '[overrides]'
  } > $R/usr/local/rustup/settings.toml
  # rustup and its proxies, with wrappers on the default PATH: a plain
  # `ssh dev@vm 'cargo ...'` is a non-login shell, so it gets neither the
  # profile nor RUSTUP_HOME/CARGO_HOME from it.
  mkdir -p $R/usr/local/cargo/bin
  cp -a "${CARGO_HOME:-$HOME/.cargo}/bin/." $R/usr/local/cargo/bin/
  # rustup and cargo write small state files to their homes as the building
  # user (update-hashes/, .package-cache, .rustc_info.json); the trees below
  # stay root-owned, the top levels are sticky-writable like /tmp.
  chmod 1777 $R/usr/local/rustup $R/usr/local/cargo
  # The toolchain binaries are dynamically linked, and the base rootfs only
  # follows the dependencies of its own binaries: copy whatever ldd resolves
  # from them that the staging lacks (librt.so.1, say, arrives only with
  # Claude Code's deps). And rustc's host-target links (build scripts, proc
  # macros) ask for -lrt -ldl -lutil -lpthread: glibc 2.34 merged those into
  # libc, where they resolve to empty libc6-dev archives -- copy the stubs
  # the staging lacks from the host's multiarch dir.
  DL=$R/usr/lib/x86_64-linux-gnu
  {
    ldd "${CARGO_HOME:-$HOME/.cargo}/bin/rustup" 2>/dev/null
    for b in rustc cargo rustfmt rustdoc clippy-driver; do
      ldd "$RH/toolchains/$TC/bin/$b" 2>/dev/null
    done
  } | sed -n 's@.*=> \(\/[^ ]*\) (0x.*@\1@p' | sort -u |
    while read -r lib; do
      case $lib in "$RH"/*) continue ;; esac # the toolchain's own libs travel with it
      [ -e "$DL/$(basename "$lib")" ] || cp "$lib" "$DL/"
    done
  for f in librt.a libdl.a libutil.a libpthread.a; do
    [ -e "$DL/$f" ] || cp "/usr/lib/x86_64-linux-gnu/$f" "$DL/" 2>/dev/null || true
  done
  for p in cargo rustc rustfmt cargo-clippy cargo-fmt clippy-driver rustdoc rustup; do
    [ -e $R/usr/local/cargo/bin/$p ] || continue
    printf '#!/bin/sh\nexport RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo\nexec /usr/local/cargo/bin/%s "$@"\n' "$p" \
      > $R/usr/local/bin/$p
    chmod 755 $R/usr/local/bin/$p
  done
  # The source to build, with its crates vendored: no network in the VM.
  mkdir -p $R/home/dev/lynux
  (cd "$REPO" && git ls-files -z) | tar --null -C "$REPO" -cf - -T - |
    tar -xf - -C $R/home/dev/lynux
  (cd $R/home/dev/lynux && cargo vendor --quiet vendor >/dev/null)
  # cargo resolves the vendor directory relative to the .cargo directory's
  # parent, i.e. the project root.
  cat >> $R/home/dev/lynux/.cargo/config.toml <<EOF

[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor"
EOF
fi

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
