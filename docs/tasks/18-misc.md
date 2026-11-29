# 18 Misc

- [x] xattr syscalls (188-199): user/trusted/security namespaces on tmpfs and
  ext2/3 (external block, copy-on-write when shared; in-inode attributes read
  and migrated on write). Checked against host debugfs/e2fsck both ways.
- [x] AF_INET6 sockets: ::1 TCP/UDP, dual-stack `[::]` listeners, v4-mapped
  addresses. NDP for ::1 is looped back by the virtio driver.
  `IPV6_V6ONLY` is stored but not enforced.

Tests: `xattr`, `ext*` (xattr checks), `inet6`, `loopback` (http.server on `[::]` + curl).
