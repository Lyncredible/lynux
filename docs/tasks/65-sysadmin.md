# 65 System administration syscalls and /proc entries

- [x] `vhangup(2)` (153): requires `CAP_SYS_TTY_CONFIG`, hangs up the
  current session's controlling terminal via `tty::hangup()`.
- [x] `acct(2)` (163): requires `CAP_SYS_PACCT`, validates paths (`ENOENT`,
  `EISDIR`, `EACCES`, `EFAULT`), accepts `NULL` and regular files; exposes
  `/proc/sys/kernel/acct`.
- [x] `swapon(2)` (167) and `swapoff(2)` (168): validates `swapon` flags
  before `CAP_SYS_ADMIN`, checks path (`ENOENT`, `EISDIR`), returns `EINVAL`
  (no swap); exposes `/proc/swaps`.
- [x] `init_module(2)` (175), `finit_module(2)` (313), `delete_module(2)` (176):
  requires `CAP_SYS_MODULE`, validates flags/fd/writable (`ETXTBSY`), returns
  `ENOEXEC`/`ENOENT`; exposes empty `/proc/modules`.
- [x] `kexec_load(2)` (246) and `kexec_file_load(2)` (320): requires
  `CAP_SYS_BOOT`, validates flags and fd (`EBADF`, `ETXTBSY`), accepts
  unload (`nr_segments == 0` / `KEXEC_FILE_UNLOAD`).
- [x] `open_by_handle_at(2)` (304): validates handle header (`EFAULT`,
  `EINVAL`) and `CAP_DAC_READ_SEARCH` (`EPERM`), returns `EOPNOTSUPP`
  matching `name_to_handle_at(2)`.

Compare `tools/linux-ref.sh build/user/bin/sysadmin build/rootfs-base.cpio`
with `python3 tests/run.py -k sysadmin`.
