# 19 Workload suite

- [x] `rootfs/extra.txt` (manifest `include:` / `glob:`): python3, gcc 15 + binutils + headers, make, vim, nano, tmux, strace, sqlite3, perl, procps, ssh.
- [x] Tests on `build/rootfs-extra.cpio`:
  - `workloads`: python, gcc/make, vim -es, sqlite3, perl, file, ssh-keygen.
  - `loopback`, `unix-py`, `pty-tools`, `strace`, `proctools`: see tasks 13-17.
  - `fullscreen`: vim, nano, less, htop driven through tmux (keys in, `capture-pane` out).
  - `devflow`: git branch/merge/rebase/gc/fsck, `make -j4`, python unittest, on an ext3 disk.

Kernel fixes found by these:
- POSIX timers (`timer_create` .. `timer_delete`, SIGEV_SIGNAL/THREAD_ID/NONE, SI_TIMER siginfo, overruns). vim's exit hung on glibc's timer helper thread.
- `rt_sigtimedwait`/signalfd sleeps are interruptible (exit_group/SIGKILL could not reach them); a signal blocked in all threads wakes every thread.
- ext2/3 nanosecond timestamps on large inodes (make missed same-second edits).
