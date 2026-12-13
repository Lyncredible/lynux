# 82: File capabilities, ambient capabilities, securebits

`kernel/src/task/cred.rs` (`bprm_creds`, Linux's
cap_bprm_creds_from_file). Tests: `fcaps` (C, identical to Linux 7.0),
`captools` (libcap's setcap/getcap/capsh).

- [x] exec: security.capability (v1/v2/v3; v3 root must own the caller's
  namespace or an ancestor) gives pP' = (bset & fP) | (pI & fI) | pA;
  fE makes it effective; forced caps missing with fE: EPERM; ignored on
  nosuid mounts. Root rules unless SECBIT_NOROOT; set-uid-root with file
  caps run by non-root gets none. Traced/shared-fs/no_new_privs execs
  can't gain. AT_SECURE for non-root gains.
- [x] Ambient set: PR_CAP_AMBIENT raise (needs permitted+inheritable, not
  NO_CAP_AMBIENT_RAISE), lower, is_set, clear_all; capset keeps it
  within permitted and inheritable; cleared by file caps, set-id exec and
  leaving root; CapAmb in status.
- [x] Securebits: PR_SET/GET_SECUREBITS with locks (all errors EPERM),
  KEEP_CAPS is PR_SET_KEEPCAPS (EPERM when locked), cleared at exec;
  NO_SETUID_FIXUP; NOROOT. Reset on entering a user namespace.
- [x] setxattr security.capability: v2/v3 only (EINVAL), CAP_SETFCAP over
  the file; other security.* need CAP_SYS_ADMIN; v3 owned by the
  reader's root reads back as v2.
- [x] write/truncate/O_TRUNC remove file capabilities and clear setuid
  (and setgid with group exec) without CAP_FSETID; any chown of a
  non-directory removes file capabilities.
