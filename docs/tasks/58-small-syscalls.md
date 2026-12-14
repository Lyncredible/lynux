# 58 Remaining small syscalls

- [x] lsm_list_modules, lsm_get_self_attr, lsm_set_self_attr: only the
  capability LSM (id 100), which has no attributes (EOPNOTSUPP).
- [x] cachestat: resident pages in a range (tmpfs holes excluded); nothing
  is dirty, under writeback or evicted.
- [x] process_mrelease: EINVAL for live processes, ESRCH once exited.
- [x] ustat (by the mount's st_dev) and sysfs(2) (the /proc/filesystems
  order).
- [x] mseal (60), keyrings (67), userfaultfd (68), fanotify (70),
  memfd_secret (64), AIO (63), iopl/ioperm (62), modify_ldt (72),
  vhangup, acct, swapon/swapoff, module and kexec calls (65).

The reference kernel also lists lockdown, IMA and EVM in lsm_list_modules;
Lynux implements none of them.

Compare `tools/linux-ref.sh build/user/bin/miscsys build/rootfs-base.cpio`
with `python3 tests/run.py -k miscsys`.
