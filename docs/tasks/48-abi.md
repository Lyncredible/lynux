# 48 Linux ABI comparison

Record the architecture, kernel version, userspace, configuration and test inputs for each
Linux reference run. Compare the same binaries under Lynux on QEMU/KVM. Retain failures
and untested cases separately from verified matches.

- [ ] Inventory syscall numbers, unsupported flags and placeholder success paths.
  Every x86-64 number through 470 is dispatched; the rest (removed
  calls, rseq_slice_yield without CONFIG_RSEQ_SLICE_EXTENSION, x32)
  are silent ENOSYS as on the reference kernel.
- [ ] Compare return values, errno, output structures and observable side effects.
- [ ] Cover ELF loading, signals, threads, credentials, namespaces and process lifetime.
- [ ] Cover memory, filesystems, devices, ioctl, procfs, sysfs, sockets and netlink.
- [x] Compare distro chsh and a first GNU coreutils workload (below).
- [ ] Extend command-line comparisons beyond this initial set, including other
  account tools and their failure paths.
- [ ] Track architecture-specific ABIs and compatibility modes beyond native x86-64.
- [ ] Resolve observed netstat packet-count and AVX core inspection CI failures.
- [ ] Audit outstanding gaps and open pull requests before completion.

## Repeating the command-line comparison

Run `make test-abi` on a KVM host. It boots each script twice using the
same base initramfs. `tests/compare-tools.sh` requires success from both
guests, compares the ordered `ABI` lines, and keeps both logs under
`build/abi/`. The ordinary CI suite checks Lynux against the expected
results. These scripts modify disposable guest filesystems.

Reference run on x86-64 QEMU/KVM (2 CPUs, 2 GiB, as Lynux) with Ubuntu 7.0.0-48-generic
(`lsm=capability,landlock`), Ubuntu 26.04.1 userspace, GNU coreutils
9.7 and the passwd package's chsh 4.17.4:

- `gnu-tools` checks the GNU build of 16 tools, even when unprefixed
  names select uutils. Copying a directory preserved hard links,
  symlinks, mode 0640 and mtime 1700000001. Changing ownership via a
  hard link, resizing the file, its SHA-256 and the unprivileged uid
  matched. The script also compares the restored bytes.
- `proc-tools` covers process tools; see [110](110-proc-tools.md).
- `proc-files` covers /proc file layouts; see [112](112-proc-files.md).
- `chsh` checks root and uid 1000 changes and the exit status and
  unchanged accounts on denial. See [47](47-setid.md) for PAM limits.
- `fs-tools` runs e2fsprogs on a sparse ext4 image file in tmpfs (fixed
  time and UUIDs): mke2fs, dumpe2fs, tune2fs (labels, intervals, the
  journal removed and re-added), debugfs writes and dumps, e2fsck
  repairs and recovery from a backup superblock after the primary's
  magic is zeroed; also gzip's bytes and errors, iconv and locale.
