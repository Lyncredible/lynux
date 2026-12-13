# 58 Remaining small syscalls

- [x] lsm_list_modules, lsm_get_self_attr, lsm_set_self_attr: only the
  capability LSM (id 100), which has no attributes (EOPNOTSUPP).
- [x] cachestat: resident pages in a range (tmpfs holes excluded); nothing
  is dirty, under writeback or evicted.
- [x] process_mrelease: EINVAL for live processes, ESRCH once exited.
- [x] ustat (by the mount's st_dev) and sysfs(2) (the /proc/filesystems
  order).
- [ ] mseal.
- [ ] Keyrings: add_key, request_key, keyctl.
- [ ] userfaultfd, fanotify, memfd_secret, AIO (io_setup family).
- [ ] iopl, ioperm, modify_ldt, vhangup, acct, swapon/swapoff, module and
  kexec calls.

The reference kernel also lists lockdown, IMA and EVM in lsm_list_modules;
Lynux implements none of them.

Compare `tools/linux-ref.sh build/user/bin/miscsys build/rootfs-base.cpio`
with `python3 tests/run.py -k miscsys`.
