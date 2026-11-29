# Lynux roadmap

Goal: unmodified distro `zsh` runs the [dotfiles](https://github.com/Lyncredible/dotfiles)
(including `git clone` over HTTPS) on Lynux under QEMU/KVM.

Status: `[ ]` todo, `[~]` in progress, `[x]` done. Details live in `docs/tasks/`.

| # | Task | Status |
|---|------|--------|
| 01 | [Boot & serial](tasks/01-boot.md) | [x] |
| 02 | [Memory management](tasks/02-memory.md) | [~] |
| 03 | [Interrupts & timer](tasks/03-interrupts.md) | [x] |
| 04 | [User mode & syscalls](tasks/04-usermode.md) | [ ] |
| 05 | [VFS, tmpfs, initramfs](tasks/05-vfs.md) | [~] |
| 06 | [Processes: fork/exec/wait, signals, pipes](tasks/06-processes.md) | [ ] |
| 07 | [Dynamic linking (glibc)](tasks/07-dynamic.md) | [ ] |
| 08 | [TTY & job control](tasks/08-tty.md) | [ ] |
| 09 | [Threads & futex](tasks/09-threads.md) | [ ] |
| 10 | [Networking: virtio-net, TCP/UDP, DNS](tasks/10-network.md) | [ ] |
| 11 | [HTTPS: git clone, curl](tasks/11-https.md) | [ ] |
| 12 | [Dotfiles end-to-end](tasks/12-dotfiles.md) | [ ] |
