# 25 sysfs

- [x] `/sys` (sysfs) mounted at boot; `mount -t sysfs` gives a fresh one.
  A snapshot built at mount: tmpfs nodes, mode 0444/0555.
- [x] CPU and NUMA topology: one CPU, node 0 (`devices/system/{cpu,node}`,
  `bus/cpu`).
- [x] Block devices under `devices/virtual/block/` with `block/`,
  `class/block/`, `dev/block/MAJ:MIN` links; `size`, `ro`, `dev`, `uevent`,
  `queue/*`.
- [x] name_to_handle_at (303): EOPNOTSUPP. cpuinfo flags include `lm`.
- [ ] `class/net` (per network namespace), writable attributes, partitions.

Tests: `sysfs` (lscpu, lsblk with FSTYPE, nproc, sysfs mount).
