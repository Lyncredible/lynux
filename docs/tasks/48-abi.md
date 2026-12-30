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
- [x] Compare distro chsh and the GNU coreutils workloads below.
- [x] Check sparse copies, disk usage, metadata and full-filesystem
  behavior with the distro GNU binaries on a size-limited tmpfs.
- [x] Extend the comparison to account creation and removal, passwords,
  terminal prompts, and failures including a full or read-only /etc.
  See [105](105-account-tools.md).
- [x] Compare the same initramfs on both kernels and retain the inputs
  and versions for a reference run.
- [ ] Track architecture-specific ABIs and compatibility modes beyond native x86-64.
- [ ] Resolve observed netstat packet-count and AVX core inspection CI failures.
- [ ] Audit outstanding gaps and open pull requests before completion.

## Repeating the command-line comparison

Run `make test-abi` on a KVM host. For each group, `tools/linux-ref.sh`
adds the reference init and script to the group image and boots Linux.
`tests/compare-tools.sh` boots Lynux with that exact archive via
`tests/run.py --image TEST INITRD`. It requires both guests to pass and
compares the ordered `ABI` lines. The two kernels use different init
programs. Linux starts the script through refinit and Lynux starts it
through /bin/sh as PID 1. The scripts modify disposable guest filesystems.

`build/abi/` holds both logs and the extracted observations. `inputs.txt`
records the run time, VM settings, QEMU and Linux versions, distro package
versions when available, and SHA-256 digests of both kernels and each
combined image. The launcher reuses the image path for the next group.
CI checks the Lynux results against the recorded expectations.

Reference run on x86-64 QEMU/KVM (2 CPUs, 2 GiB, as Lynux) with Ubuntu 7.0.0-48-generic
(`lsm=capability,landlock`), Ubuntu 26.04.1 userspace, GNU coreutils
9.7 and the passwd package's chsh 4.17.4:

- `gnu-tools` checks the GNU build of 16 tools, even when unprefixed
  names select uutils. Copying a directory preserved hard links,
  symlinks, mode 0640 and mtime 1700000001. Changing ownership via a
  hard link, resizing the file, its SHA-256 and the unprivileged uid
  matched. The script also compares the restored bytes.
- `gnu-fs` checks a 2 MiB sparse file that occupies 8192 bytes, hard links,
  ACL and group preservation, timestamps, symlinks and FIFO copies. Failed
  operations leave the originals intact. GNU dd runs out of space at 4 MiB,
  and truncating the partial output returns the space reported by df.
- `proc-tools` covers process tools; see [110](110-proc-tools.md).
- `proc-files` covers /proc file layouts; see [112](112-proc-files.md).
- `chsh` checks root and uid 1000 changes and the exit status and
  unchanged accounts on denial. See [47](47-setid.md) for PAM limits.
- `fs-tools` runs e2fsprogs on a sparse ext4 image file in tmpfs (fixed
  time and UUIDs): mke2fs, dumpe2fs, tune2fs (labels, intervals, the
  journal removed and re-added), debugfs writes and dumps, e2fsck
  repairs and recovery from a backup superblock after the primary's
  magic is zeroed; also gzip's bytes and errors, iconv and locale.
