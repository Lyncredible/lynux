# 49 Directory enumeration

Compare native x86-64 getdents (78) and getdents64 (217) using the same
static tests/user/dirents.c binary on tmpfs. The legacy layout stores
d_type at the end of the record. Both APIs share a file position.

The test checks alignment, lengths, names, inode numbers, file types,
saved offsets, switching APIs, invalid descriptors, insufficient space
and faults before and after a complete record. Run with make test K=dirents
and tools/linux-ref.sh build/user/bin/dirents build/rootfs-base.cpio.
This covers a stable directory. Mutation and other filesystems need
separate comparisons.
