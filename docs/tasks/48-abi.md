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
- [ ] Exercise standard command-line tools and record Linux differences, including chsh.
- [ ] Track architecture-specific ABIs and compatibility modes beyond native x86-64.
- [ ] Resolve observed netstat packet-count and AVX core inspection CI failures.
- [ ] Audit outstanding gaps and open pull requests before completion.
