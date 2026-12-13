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
- [x] `fork` inherits session keyring and default reqkey keyring, not
  process/thread keyrings; `execve` clears thread keyring.

Compare `tools/linux-ref.sh build/user/bin/keyrings build/rootfs-base.cpio`
with `python3 tests/run.py -k keyrings`.
