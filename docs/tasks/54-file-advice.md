# 54 File advice and filesystem synchronization

The fileadvice test compares libc calls on an identical static binary
in Linux and Lynux KVM guests. Linux accepts all six standard advice
values on readable and write-only tmpfs files and on directories. A
negative length fails with EINVAL. Negative offsets and ranges ending
past the largest signed offset are accepted. A pipe returns ESPIPE even
with invalid advice. A socket accepts normal advice.

Lynux validates these hints without changing its cache policy. The test
checks that the calls leave file contents and position intact.

An O_PATH descriptor fails with EBADF for advice, syncfs, fsync,
fdatasync and sync_file_range. Pipes and sockets support syncfs but
reject fsync and fdatasync with EINVAL. The ext filesystem implements
syncfs by flushing the selected volume and propagating writeback errors.
The ext2 and ext3 model tests call syncfs after randomized file updates.
Their second boot and host e2fsck checks cover persistence and consistency.

Run `python3 tests/run.py -k fileadvice` after building the test image.
Compare with `tools/linux-ref.sh build/user/bin/fileadvice build/rootfs-base.cpio`.

## Node-specific fsync support

The reference kernel returned EINVAL for fsync and fdatasync on a
character device with major 1 and minor 3 (/dev/null), the console,
eventfd, epoll and /proc/self/status. The expanded fileadvice test
failed on Lynux at 69fafd9. Unsupported node types now default to EINVAL.
Ordinary tmpfs files and directories succeed without disk I/O. The ext
implementation flushes inode state and metadata. Block device descriptors
flush the underlying disk, including when opened read-only. The basic
ext guest tests exercise this path on /dev/vda.

## Pseudo-filesystems

The pseudofsync regression mounts fresh devpts, mqueue and sysfs trees.
The same binary on Linux 7.0.0-48 returned the following results for
both fsync and fdatasync. All descriptors accepted syncfs.

| Descriptor | Result |
| --- | --- |
| devpts root | Success |
| mqueue root | Success |
| POSIX message queue | EINVAL |
| sysfs root and CPU directory | EINVAL |
| CPU online attribute | Success |

Lynux d6208c9 failed on the first devpts check. Sysfs nodes now retain
their filesystem identity while the tree is unsealed for disk updates.
Run `python3 tests/run.py -k pseudofsync` and compare with
`tools/linux-ref.sh build/user/bin/pseudofsync build/rootfs-base.cpio`.
