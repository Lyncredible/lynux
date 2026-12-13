# 75 Landlock

- [x] landlock_create_ruleset (ABI 8, errata 0xf), landlock_add_rule
  (path beneath, TCP port), landlock_restrict_self (no_new_privs or
  CAP_SYS_ADMIN, 16 layers, TSYNC, log flags): argument checks as Linux.
- [x] Filesystem rights: open (read/write/read_dir), create by kind, remove,
  rename/link (REFER: EXDEV between directories), truncate (also kept by
  the open file for ftruncate), execute (binary and `#!` interpreters),
  device ioctls, UNIX socket bind.
- [x] Network: TCP bind/connect ports.
- [x] Scopes: signals and abstract UNIX sockets; ptrace and /proc access
  need the target in the same or a nested domain.
- [ ] Rules on a mount point's covered directory; the ELF interpreter.
- [ ] Audit logging.

`tools/linux-ref.sh` boots Linux with `lsm=capability,landlock` (Ubuntu's
default LSM list includes landlock). Compare its output for
`build/user/bin/landlock` with `LYNUX_TAIL=100000 python3 tests/run.py -k
landlock -v` (LYNUX_TAIL: bytes of guest output shown).
