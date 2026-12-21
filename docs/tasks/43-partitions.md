# 43 Disk partitions

- [x] MBR (primaries 1-4, logical partitions from 5 in an extended
  chain) and GPT (behind a protective MBR) read at boot; partitions are
  /dev/vdXN, minor 16 * disk + N (N <= 15), I/O forwarded to the disk.
- [x] `root=/dev/vdXN`; mount a partition; a disk and its partitions
  cannot be mounted at once (EBUSY).
- [x] BLKRRPART (CAP_SYS_ADMIN; EBUSY while a partition is mounted)
  rereads the table and updates /dev and every mounted sysfs, so
  sfdisk/fdisk work in the guest.
- [x] sysfs partition entries ([25](25-sysfs.md)).

Tests: `parts` (GPT from the host; MBR with logical partitions made by
sfdisk in the guest; mkfs, mount, lsblk, blkid, reread), `partroot` (root
on a GPT partition).
- [x] /proc/partitions and /proc/diskstats in Linux's layouts; per-disk
  I/O counts (reads, writes, sectors, flushes; a partition's I/O counts on
  its disk too). Times, merges and discards read 0.
- [x] /sys/block/*/stat (and partitions') live from the same counters.
