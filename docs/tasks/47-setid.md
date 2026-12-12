# 47 Set-ID exec and chsh

- [x] Stage credentials for the ELF auxiliary vector and publish after sibling exit.
- [x] Suppress elevation for unprivileged tracing, external CLONE_FS sharing and nosuid.
- [x] Run perm, exec, ptrace and mount tests on QEMU/KVM.
- [ ] Resolve reviewer feedback on #69 before shipping the chsh and PAM image in #70.
- [ ] Verify a non-root shell change with the distro chsh binary and a new SSH login.
