# Lynux

A Linux-ABI-compatible x86_64 kernel written in Rust. Runs unmodified distro binaries.

Status: boots under QEMU/KVM, runs Ubuntu's zsh/bash/coreutils/git/curl, clones over HTTPS and
runs the [dotfiles](https://github.com/Lyncredible/dotfiles) end to end (`make test-live K=dotfiles`).
Mounts and boots from ext2/ext3/ext4 on virtio-blk, whole disk or an MBR/GPT partition (`root=/dev/vda`, `root=/dev/vda2`). SMP (`LYNUX_SMP=N`, default 2).

## Quick start
```
make build          # kernel: target/x86_64-unknown-none/release/lynux
make test           # boot tests in QEMU (KVM if available), in parallel
tests/run.py --changed   # after make: only the tests for what differs from main
make test-abi       # compare chsh and GNU coreutils on Linux and Lynux (KVM)
make run CMDLINE=…  # boot interactively
```
Needs: Rust (see `rust-toolchain.toml`), `qemu-system-x86_64`, Python 3, e2fsprogs; on Ubuntu 24.04,
`tools/host-packages.sh` installs these and the programs the tests copy into their root filesystems.

Reference behavior: `tools/linux-ref.sh build/user/bin/<test> [rootfs.cpio]` runs a test as root on
the host's (downloaded) Linux kernel under QEMU (KVM, else emulation; set
`LYNUX_REF_KERNEL=7.0.0-44-generic` or another Ubuntu version on a host whose own kernel
isn't Ubuntu's). `make test-abi` uses the same
initramfs for both guests and saves logs and comparable observations in `build/abi/`.
The run settings, versions and image digests are in `build/abi/inputs.txt`.
On Ubuntu hosts with uutils as the default, install `gnu-coreutils` for the GNU binaries.
The normal `make test` CI run checks the reference results without downloading Linux.

Server: `make server-image` builds `build/server.img` (ext4: sshd, git, gcc, python, node/npm and
Claude Code from the host, the host's Rust toolchain and the Lynux source in `/home/dev/lynux` so
Lynux builds inside the VM, your `~/.ssh/*.pub` authorized for `root` and `dev`); `make server` boots
it with SSH forwarded: `ssh -p 2222 dev@localhost`. Options in `tools/mkserver.sh`.

Screen and keyboard: `LYNUX_DISPLAY=gtk` (or `vnc=:1`) with `make run`/`make server` shows the VGA
console (tty1-tty6, Alt+F1..F6); `console=tty0` puts kernel messages there.

Disk boot: `tools/qemu.sh KERNEL "" "root=/dev/vda init=/bin/sh" -drive file=disk.img,if=none,id=d0,format=raw -device virtio-blk-pci,drive=d0,disable-modern=on`.

## Layout
- `kernel/` kernel crate (PVH boot, x86_64)
- `tools/` QEMU and rootfs scripts
- `tests/` integration tests (`tests/run.py`)
- `docs/TODO.md` roadmap; `docs/tasks/` per-task notes

## Workflow
Small PRs against `main`; each is reviewed (verdict comment) and squash-merged after CI passes.
