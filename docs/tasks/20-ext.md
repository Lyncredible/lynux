# 20 Block devices + ext2/ext3

- [ ] virtio-blk driver (legacy PCI), /dev/vda block device, buffer cache.
- [ ] mount(2)/umount2(2), mount table, /proc/mounts.
- [ ] ext2/ext3 read: superblock, group descriptors, inodes, direct/indirect blocks, directories, symlinks.
- [ ] ext2/ext3 write: allocate/free blocks and inodes, create/unlink/rename/truncate, sync.
- [ ] ext3 journal: replay on mount if needs_recovery; writes in ordered mode without journaling (journal left clean), or full JBD transactions.
- [ ] Verify: image made by host `mkfs.ext3`, mounted in Lynux, files written in Lynux pass host `e2fsck -f`; persistence across reboots.
