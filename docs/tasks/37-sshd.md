# 37 — OpenSSH server

- [x] `sshd` over loopback: privilege separation (its user, `/run/sshd`
  chroot, re-exec of `sshd-session`/`sshd-auth`), key login, a command, a
  pty session with the exit status back, `scp` and `sftp` (internal-sftp).
- [x] Fix: getsockopt(IP_OPTIONS) is empty (it returned 4 zero bytes, which
  sshd treats as source-routing options and drops the connection).
- Tests: `sshd` (skipped where the host has no sshd); `loopback` checks
  IP_OPTIONS directly.
