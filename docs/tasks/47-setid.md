# 47 Set-ID exec and chsh

- [x] Stage credentials for the ELF auxiliary vector and publish after sibling exit.
- [x] Suppress elevation for unprivileged tracing, external CLONE_FS sharing and nosuid.
- [x] Run perm, exec, ptrace and mount tests on QEMU/KVM.
- [x] Resolve reviewer feedback on #69 before shipping the chsh and PAM image in #70.
- [x] Verify a non-root shell change with the distro chsh binary and a new SSH login.

The same static tests/user/perm.c binary passed under x86-64 Ubuntu Linux
7.0.0-48-generic (tools/linux-ref.sh, capability LSM) and Lynux on local
QEMU/KVM. The comparison caught AT_SECURE differences on traced and
shared-fs exec and dumpability of execute-only files. The race check
requires coherent real, effective, saved and auxiliary-vector IDs even
when a sibling drops credentials during plain exec.

The server regression logs in over SSH as dev. It requires chsh to reject
a change to root's shell, then switches dev to zsh and back to bash. Each
change is verified by opening a new SSH session and checking both SHELL
and the shell's version variable. The image uses its documented PAM
configuration for key-only accounts. It does not test password prompts.

The smaller `chsh` test also runs under Linux with `make test-abi`.
It creates a temporary uid 1000 account in the guest, switches its
shell from bash to zsh and back, and checks that changing root's shell,
selecting an unlisted executable and running with no_new_privs each
exit 1 and leave both shells unchanged. The root-only shell changes
are tested separately in the same script.
