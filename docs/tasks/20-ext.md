# 20 Block devices + ext2/ext3

- [x] virtio-blk (legacy PCI, polled): `/dev/vdX` (major 254), BLKGETSIZE64 etc., SEEK_END = device size.
- [x] mount(2) (ext2/3/4, tmpfs, proc, bind, remount ro/rw), umount2(2), /proc/mounts + mountinfo, statfs/fstatfs, sync/syncfs/fsync/msync, reboot(2).
- [x] ext2/ext3 read-write (`kernel/src/fs/ext2.rs`): 1K–4K blocks, direct/indirect blocks, sparse files, fast/slow symlinks, device nodes, FIFOs, hard links, rename (incl. directories), unlink-while-open, page cache shared with mmap.
- [x] Writes are synchronous (write-through), so the ext3 journal stays empty; a journal needing recovery is replayed on mount (JBD/JBD2, revoke, 64bit/csum tag formats). Orphan list processed. htree dirs read linearly; index flag cleared on modification.
- [x] ext4 read-write with mkfs.ext4's default features: extents (new files and directories use them; trees rebuilt on change, appends extend in place; unwritten extents converted), 64bit descriptors (volumes below 2^32 blocks), flex_bg, BLOCK_UNINIT/INODE_UNINIT groups and itable_unused, metadata_csum (crc32c: superblock, descriptors, bitmaps, inodes, extent blocks, directory tails, xattr blocks; csum_seed). Modified htree directories become linear with checksummed blocks. Unsupported ro_compat features (bigalloc, quota, ...) mount read-only.
- [x] Volume marked not-clean while mounted rw, clean on umount / shutdown.
- [x] `root=/dev/vdX [ro]`: ext root filesystem, tmpfs on /dev and /run.
- [x] Tests (host `e2fsck -fn` after every run): `ext3` and `ext2-1k` (fstest model-based I/O, 2 boots), `ext3-host` (host-populated htree dir), `ext3-journal` (debugfs-made pending transaction), `ext3-mkfs` (mkfs/e2fsck inside Lynux), `ext4` and `ext4-1k` (default features, fragmented multi-level extent tree, 2 boots), `ext4-host` (host-populated htree dir), `ext4-ro` (bigalloc), `ext4-fail` (a transient write error at each step of tree growth, via the `lynux_fail_after` sysfs test hook; FIBMAP shows no mapped block is reallocated), `diskroot` (boot from ext3 twice, git).

Not yet: journaled writes, quotas, bigalloc, inline data, volumes of 2^32 blocks or more.
