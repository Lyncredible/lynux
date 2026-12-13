# 67 Linux key retention service (keyrings)

- [x] `add_key(2)` (248): `"user"`, `"logon"` (write-only, requires `:` in
  description), and `"keyring"` key types; in-place update on matching
  `(type, description)` in target keyring; payload/type validation (`ENODEV`,
  `EINVAL`, `ENOTDIR`).
- [x] `request_key(2)` (249): recursive search across thread, process, and
  session keyrings (depth-limited) with optional destination linking.
- [x] `keyctl(2)` (250): `GET_KEYRING_ID` (lazy thread/process/user/user-session
  keyrings), `JOIN_SESSION_KEYRING` (anonymous and named), `UPDATE`, `REVOKE`,
  `CHOWN`, `SETPERM`, `DESCRIBE`, `CLEAR`, `LINK` (with cycle detection
  `EDEADLK`), `UNLINK`, `SEARCH`, `READ`, `SET_REQKEY_KEYRING`, `SET_TIMEOUT`
  (`EKEYEXPIRED`), `SESSION_TO_PARENT`, `INVALIDATE`, `MOVE` (`KEYCTL_MOVE_EXCL`),
  and `CAPABILITIES`.
- [x] Permission model (`key_task_permission`): possessor/user/group/other
  masks with per-operation needs and lookup flags as in `keyctl.c`;
  possession by search (SEARCH-gated, 6 levels deep) from the thread,
  process and session keyrings; possessed keys readable without READ;
  `SETPERM` by owner or `CAP_SYS_ADMIN`, `CHOWN` to another uid/foreign
  group needs `CAP_SYS_ADMIN`; Linux default masks per keyring kind (user
  keyrings `1f3f0000` with no group); random serials; named session
  keyrings shared by name, gated by SEARCH; `ELOOP` for too-deep links;
  `CAPABILITIES` = `ff 07`.
- [ ] No `/sbin/request-key` upcall: `request_key` with callout info returns
  `ENOKEY` without creating a negative key in the default reqkey keyring.
- [x] `fork` inherits session keyring and default reqkey keyring, not
  process/thread keyrings; `execve` clears thread keyring.

Compare `tools/linux-ref.sh build/user/bin/keyrings build/rootfs-base.cpio`
with `python3 tests/run.py -k keyrings`.
