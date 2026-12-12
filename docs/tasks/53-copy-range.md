# 53 Regular file range copies

The x86-64 copy_file_range syscall copies up to 64 KiB per call through
a kernel buffer. Callers should loop on short transfers. The overlap
check covers the full effective range even when a call returns early.

The copyrange regression runs the same static executable under Lynux
and reference Linux in QEMU with KVM. It checks data across multiple
calls, duplicated descriptors, explicit offsets, hard links, EOF,
invalid arguments, separate tmpfs mounts and SIGXFSZ at RLIMIT_FSIZE.

Run `python3 tests/run.py -k copyrange` after building the test image.
For comparison run `tools/linux-ref.sh build/user/bin/copyrange build/rootfs-base.cpio`.

Cross-device copies return EXDEV. Filesystem-specific acceleration
and sparse extent preservation remain outside this implementation.
