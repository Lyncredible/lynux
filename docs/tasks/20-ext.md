# 20 Block devices + ext2/ext3

- [x] virtio-blk (legacy PCI, polled): `/dev/vdX` (major 254), BLKGETSIZE64 etc., SEEK_END = device size.
- [x] mount(2) (ext2/3/4, tmpfs, proc, bind, remount ro/rw), umount2(2), /proc/mounts + mountinfo, statfs/fstatfs, sync/syncfs/fsync/msync, reboot(2).
- [x] ext2/ext3 read-write (`kernel/src/fs/ext2.rs`): 1K–4K blocks, direct/indirect blocks, sparse files, fast/slow symlinks, device nodes, FIFOs, hard links, rename (incl. directories), unlink-while-open, page cache shared with mmap.
- [x] Writes are synchronous (write-through), so the ext3 journal stays empty; a journal needing recovery is replayed on mount (JBD/JBD2, revoke, 64bit/csum tag formats). Orphan list processed. htree dirs read linearly; index flag cleared on modification.
- [x] ext4 with extents mounts read-only; volume marked not-clean while mounted rw, clean on umount / shutdown.
- [x] `root=/dev/vdX [ro]`: ext root filesystem, tmpfs on /dev and /run.
- [x] Tests (host `e2fsck -fn` after every run): `ext3` and `ext2-1k` (fstest model-based I/O, 2 boots), `ext3-host` (host-populated htree dir), `ext3-journal` (debugfs-made pending transaction), `ext3-mkfs` (mkfs/e2fsck inside Lynux), `ext4-ro`, `diskroot` (boot from ext3 twice, git).

Not yet: xattrs/ACLs, ext4 writes (extents, metadata_csum, 64bit), journaled writes, quotas.
