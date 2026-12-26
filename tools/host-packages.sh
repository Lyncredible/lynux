#!/bin/sh
# Install the Ubuntu packages the tests copy into their root filesystems
# (rootfs/*.txt) plus QEMU. Used by CI and for local setup.
# Archive mirrors briefly serve an index whose .debs aren't in the pool
# yet (404 on fetch); refresh the index and retry rather than fail.
set -u
PKGS="qemu-system-x86 cpio zsh bash gawk git curl ncurses-bin ca-certificates jq fzf
less wget e2fsprogs util-linux util-linux-extra python3 gcc make vim nano tmux strace
sqlite3 perl procps htop file openssh-client openssh-server bsdutils xxd lsof
netcat-openbsd xz-utils bzip2 zstd rsync bc bsdextrautils unzip zip psmisc
bind9-dnsutils socat patch gdb tcpdump libcap2-bin acl iproute2 iputils-ping net-tools"
APT="sudo DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5"
for try in 1 2 3 4; do
    # shellcheck disable=SC2086
    $APT update && $APT install -y -o Dpkg::Options::=--force-confold $PKGS && exit 0
    echo "host-packages: attempt $try failed; retrying" >&2
    sleep $((try * 30))
done
exit 1
