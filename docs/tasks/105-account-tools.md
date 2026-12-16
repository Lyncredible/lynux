# 105. Account tools (shadow-utils, PAM)

- [x] Ship the shadow-utils account tools in the rootfs: useradd,
  usermod, userdel, groupadd, groupmod, groupdel, gpasswd, passwd,
  chpasswd, chage, chfn, su, newgrp, pwck and grpck, with
  /etc/login.defs, unix_chkpwd and pam_unix/pam_deny, and a small
  /etc/skel of our own (a CI runner's skel holds whole toolchains).
- [x] Add /etc/shadow and /etc/gshadow (mode 600; mkrootfs sets the mode
  because git keeps only 644 and 755) and Debian-style
  common-{auth,account,password,session} PAM stacks for su, su-l,
  passwd, chpasswd, chfn and other.
- [x] Compare a full account life cycle: create with a home from skel,
  set a yescrypt password, show and age it, lock and unlock, change
  supplementary groups and GECOS, su and su - as the user, newgrp,
  refusals for an unprivileged caller, duplicate and bad-argument exit
  codes, pwck/grpck, rename a group, then delete user and groups.
- [ ] pid 1 differs from Linux at boot. Linux starts init in session 0
  with process group 0, and opening /dev/console never makes it a
  controlling terminal, so /dev/tty gives ENXIO. Lynux puts init in
  session 1 with the console as its controlling terminal. The test runs
  newgrp's password prompt under `setsid` so both kernels read stdin.

`tests/scripts/account-tools.sh` gave the same 32 lines on x86-64
QEMU with Ubuntu 7.0.0-44-generic (`tools/linux-ref.sh`) and on Lynux.
Run `make test K=account-tools`; `tests/compare-tools.sh` also runs it.
