# 48 Linux ABI comparison

Record the architecture, kernel version, userspace, configuration and test inputs for each
Linux reference run. Compare the same binaries under Lynux on QEMU/KVM. Retain failures
and untested cases separately from verified matches.

- [ ] Inventory syscall numbers, unsupported flags and placeholder success paths.
- [ ] Compare return values, errno, output structures and observable side effects.
- [ ] Cover ELF loading, signals, threads, credentials, namespaces and process lifetime.
- [ ] Cover memory, filesystems, devices, ioctl, procfs, sysfs, sockets and netlink.
- [ ] Exercise standard command-line tools and record Linux differences, including chsh.
- [ ] Track architecture-specific ABIs and compatibility modes beyond native x86-64.
- [ ] Resolve observed netstat packet-count and AVX core inspection CI failures.
- [ ] Audit outstanding gaps and open pull requests before completion.
