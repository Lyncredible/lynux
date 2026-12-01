# 24 Everyday tools

Tools added to `rootfs/extra.txt`: lsof, nc, socat, xz, bzip2, zstd, zip,
unzip, cpio, rsync, bc, column, patch, w, who, fuser, pstree, dig, vmstat,
dmesg, sysctl.

- [x] Kernel log ring (64 KiB) with Linux's `<6>[secs.usecs] ` prefix;
  syslog(2) actions 0-10, needing CAP_SYSLOG (dmesg_restrict semantics).
- [x] `/proc/vmstat` (nr_free_pages; other counters 0).
- [x] membarrier: QUERY and the barrier commands (single CPU: no-ops).
- [x] landlock (444-446): EOPNOTSUPP, as a kernel without it.
- [x] Minimal sysfs (lscpu, lsblk, nproc files): see [25](25-sysfs.md).
- [x] /dev/kmsg: one "PRI,SEQ,USEC,-;TEXT" record per read, cursor per
  open file (EPIPE once when overtaken; EINVAL, consuming the record, when
  the buffer is too small), poll, SEEK_SET/SEEK_DATA/SEEK_END. Writes add
  a record ("<N>" level, user facility). Reading needs CAP_SYSLOG.

Tests: `klog` (also passes on reference Linux), `klog-ring`, `tools`
(dmesg via /dev/kmsg, `dmesg -w`).
