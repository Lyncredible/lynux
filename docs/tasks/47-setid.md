# 47 Set-ID exec and chsh

- [x] Stage credentials for the ELF auxiliary vector and publish after sibling exit.
- [x] Suppress elevation for unprivileged tracing, external CLONE_FS sharing and nosuid.
- [x] Run perm, exec, ptrace and mount tests on QEMU/KVM.
- [ ] Resolve reviewer feedback on #69 before shipping the chsh and PAM image in #70.
- [ ] Verify a non-root shell change with the distro chsh binary and a new SSH login.

The same static tests/user/perm.c binary passed under x86-64 Ubuntu Linux
7.0.0-48-generic (tools/linux-ref.sh, capability LSM) and Lynux on local
QEMU/KVM. The comparison caught AT_SECURE differences on traced and
shared-fs exec and dumpability of execute-only files. The race check
requires coherent real, effective, saved and auxiliary-vector IDs even
when a sibling drops credentials during plain exec.
