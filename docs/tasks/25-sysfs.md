# 25 sysfs

- [x] `/sys` (sysfs) mounted at boot; `mount -t sysfs`
  gives the network namespace's, as Linux.
  A snapshot built at mount from tmpfs nodes, then sealed (`tmpfs::seal`):
  as Linux sysfs for root, write opens and file creation give EACCES, other
  namespace changes EPERM, truncation is a no-op, chmod/chown/utimes work.
  statfs reports SYSFS_MAGIC; attributes are 0444 with size 4096.
- [x] CPU and NUMA topology: one CPU, node 0 (`devices/system/{cpu,node}`,
  `bus/cpu`).
- [x] Block devices under `devices/virtual/block/` with `block/`,
  `class/block/`, `dev/block/MAJ:MIN` links; `size`, `ro`, `dev`, `uevent`,
  `queue/*`.
- [x] name_to_handle_at (303): EOPNOTSUPP on sysfs. cpuinfo flags include `lm`.
- [x] Partitions: `devices/virtual/block/<disk>/<part>` (`partition`,
  `start`, `size`, ...) and their links; updated on BLKRRPART
  ([43](43-partitions.md)).
- [x] `class/net`: the mounting process's network namespace (lo under
  `devices/virtual/net`, eth0 under its PCI device); `address`, `mtu`,
  `type`, `ifindex`...; `flags`, `operstate`, `carrier` and `statistics/*`
  are live (read hook: `TmpNode::show`).

Tests: `sysfs` (lscpu, lsblk, blkid, nproc, class/net with live state and
counters, a new netns's sysfs, sysfs mount), `sysfs-ro`
(also passes on reference Linux).
