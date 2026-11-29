# Lynux

A Linux-ABI-compatible x86_64 kernel written in Rust. Runs unmodified distro binaries.

Status: boots under QEMU/KVM, runs Ubuntu's zsh/bash/coreutils/git/curl, clones over HTTPS and
runs the [dotfiles](https://github.com/Lyncredible/dotfiles) end to end (`make test-live K=dotfiles`).

## Quick start
```
make build          # kernel: target/x86_64-unknown-none/release/lynux
make test           # boot tests in QEMU (KVM if available)
make run CMDLINE=…  # boot interactively
```
Needs: Rust (see `rust-toolchain.toml`), `qemu-system-x86_64`, Python 3.

## Layout
- `kernel/` kernel crate (PVH boot, x86_64)
- `tools/` QEMU and rootfs scripts
- `tests/` integration tests (`tests/run.py`)
- `docs/TODO.md` roadmap; `docs/tasks/` per-task notes

## Workflow
Small PRs against `main`; each is reviewed (verdict comment) and squash-merged after CI passes.
