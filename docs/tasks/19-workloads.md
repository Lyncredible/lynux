# 19 Workload suite

- [x] `rootfs/extra.txt` (manifest `include:` / `glob:`): python3, gcc 15 + binutils + headers, make, vim, nano, tmux, strace, sqlite3, perl, procps, ssh.
- [ ] Tests (one per workload) in `tests/suites.py` using `build/rootfs-extra.cpio`.

Initial survey: python3, gcc/make, vim -es, sqlite3, perl, top -b, free, file, ssh-keygen work;
strace (ptrace), script/tmux (pty, AF_UNIX bind), python multiprocessing (AF_UNIX bind), loopback TCP fail.
