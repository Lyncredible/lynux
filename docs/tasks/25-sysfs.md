# 25 sysfs

- [x] `/sys` (sysfs) mounted at boot; `mount -t sysfs` gives a fresh one.
  A snapshot built at mount from tmpfs nodes, then sealed (`tmpfs::seal`):
  as Linux sysfs for root, write opens and file creation give EACCES, other
  namespace changes EPERM, truncation is a no-op, chmod/chown/utimes work.
  statfs reports SYSFS_MAGIC; attributes are 0444 with size 4096.
- [x] CPU and NUMA topology: one CPU, node 0 (`devices/system/{cpu,node}`,
  `bus/cpu`).
- [x] Block devices under `devices/virtual/block/` with `block/`,
  `class/block/`, `dev/block/MAJ:MIN` links; `size`, `ro`, `dev`, `uevent`,
  `queue/*`.
- [x] name_to_handle_at (303): EOPNOTSUPP. cpuinfo flags include `lm`.
- [ ] `class/net` (per network namespace), writable attributes, partitions.

Tests: `sysfs` (lscpu, lsblk with FSTYPE, nproc, sysfs mount), `sysfs-ro`
(also passes on reference Linux).
