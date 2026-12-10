# 41 Server image

Goal: a headless server to SSH into for software development (git, compilers, node, Claude Code).

- `tools/mkserver.sh` builds an ext4 image from `build/rootfs-extra` plus the host's node/npm and
  Claude Code (with their libraries), a `dev` user (uid 1000) and `root`, both authorized with
  `$KEYS` (default `~/.ssh/*.pub`). `mke2fs -d` keeps the builder's ownership, so `debugfs`
  resets it (root's, except `/home/dev`).
- `tools/server-init.c` is PID 1: mounts proc/sys/devpts/run/tmp/cgroup2, sets the hostname, runs
  `/etc/lynux/rc` (host key, sshd, `/etc/lynux/rc.d/*` hooks), keeps root shells on the console
  and tty1 (keyboard and screen, [44](44-vt.md)) and reaps orphans. As `poweroff`/`reboot`, or on SIGTERM to PID 1, it syncs and powers off.
- `tools/server.sh` boots it: `LYNUX_HOSTFWD` in `tools/qemu.sh` forwards host port 2222 to 22.

Kernel fixes found on the way:
- `/proc/self/exe` after a `#!` exec names the interpreter (uutils `env` refused to run
  `#!/usr/bin/env node` scripts such as npm).
- lseek on `/dev/null`, `/dev/zero`, `/dev/random`... succeeds at 0 (appending to `/dev/null`).
- io_uring_setup/enter/register: ENOSYS without the "unimplemented" log (libuv probes it).

Tests: `server` boots the image (without Claude Code), logs in as dev over SSH, runs node and
npm, commits with git, powers off. `server-claude` (needs `claude` on the host) adds Claude Code
and runs it against `tests/fixture_anthropic.py`, a scripted Messages API: a reply, then a Bash
tool call it runs and reports back.

The image also carries a Rust toolchain and the Lynux source ([45](45-rust-vm.md)): as dev over
SSH, `cd lynux && cargo build --release` builds the kernel offline (vendored crates). The
`server` suite checks it (`rust build ok`).
