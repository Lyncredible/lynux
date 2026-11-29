# 05 VFS, tmpfs, initramfs

- [x] `Node` trait (files, dirs, devices, streams); errno values.
- [x] Path resolution: mounts, `..` across mounts, symlinks (ELOOP at 40), canonical paths.
- [x] tmpfs with page-frame file data (mmap-ready), hard links, rename, unlink.
- [x] cpio newc unpack (hard links via ino); `tools/mkcpio.py`.
- [x] /dev null, zero, full, random, urandom; console stub.
- [ ] /proc, /dev/pts, file syscalls (with task 04/06).
