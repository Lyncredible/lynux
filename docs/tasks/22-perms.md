# 22: File permissions and capabilities

Goal: unprivileged users work as on Linux. `setpriv` drops to uid 1000, and
shell, git, gcc and python3 run under real permission checks.

- [x] DAC (`fs/perm.rs`): mode bits against fsuid/fsgid and supplementary
  groups. Checked on the search of every path component, open (and
  O_TRUNC), create/mkdir/mknod/symlink/link, unlink/rmdir/rename (sticky
  directories; a moved directory needs write), truncate, exec, chdir.
  access(2) uses the real ids; with AT_EACCESS, the effective ones.
- [x] Ownership: new nodes get the caller's fs ids. In a setgid directory
  they get its group, and new subdirectories inherit the setgid bit.
  chmod needs the owner (setgid is dropped outside the group), and chown
  follows the chown_ok/chgrp_ok rules. chown clears setuid/setgid. utimes
  needs the owner for explicit times, or write permission for "now".
- [x] Supplementary groups: setgroups/getgroups, shown in `/proc/<pid>/status`.
- [x] Capabilities: effective/permitted/inheritable/bounding sets.
  - uid changes follow cap_emulate_setxuid, with the fsuid fixup and
    KEEPCAPS. exec: file capabilities, ambient, root rules (task 82).
  - capget/capset with version probing. prctl supports KEEPCAPS,
    CAPBSET_READ/DROP, CAP_AMBIENT, SECUREBITS and NO_NEW_PRIVS.
  - `/proc/sys/kernel/cap_last_cap` and the `Cap*` status lines.
- [x] Privilege checks are per capability: DAC_OVERRIDE/READ_SEARCH, FOWNER,
  CHOWN, FSETID, SETUID/SETGID, KILL, SYS_PTRACE, SYS_CHROOT, MKNOD.
- [x] Link protections, on as in distributions (`/proc/sys/fs/protected_*`):
  hard links to another user's file need CAP_FOWNER or a safe source
  (regular, not set-id, readable and writable), else EPERM; a trailing
  symlink in a sticky world-writable directory is followed only by its owner
  or if the directory's owner owns it (EACCES, even for root).
- [x] AF_UNIX socket paths: connect/sendto need write on the socket file;
  bind needs write+search on the directory, owns the file like mknod
  (setgid directories), IN_CREATE. Test `unixperm`.
- [x] POSIX ACLs (tmpfs, ext2/3/4): task 83. (Set-id exec: task 47; file
  capabilities, clearing setuid on write: task 82.)

Tests: `perm` (C, rules plus capability transitions; passes on real Linux
via `tools/linux-ref.sh`) and `users` (setpriv
workload: denied access, git, gcc, python3).
