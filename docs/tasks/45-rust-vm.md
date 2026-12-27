# 45 Build Lynux in the VM

Goal: the stop condition — SSH into the server image as a dev server and,
with Claude Code (or opencode) for development, build Lynux itself inside
the VM. Tasks 37/41 got sshd, the `dev` user, node/npm and Claude Code in;
this adds the Rust toolchain and the source so `cargo build` works in there.

- `tools/mkserver.sh` (env `RUST`, `none` to skip): the host's rustup
  toolchain for `rust-toolchain.toml`'s channel, minus its docs, is copied
  to `/usr/local/rustup` (system-wide `RUSTUP_HOME`; `settings.toml` pins it
  as the default and disables update checks; the top levels are
  sticky-writable, as rustup and cargo write small state files to their
  homes as the building user). `rustup` and its proxies are copied to
  `/usr/local/cargo/bin` (`CARGO_HOME`), and `/usr/local/bin` gets wrappers
  that set `RUSTUP_HOME`/`CARGO_HOME` and exec them: a plain
  `ssh dev@vm 'cargo ...'` is a non-login shell, so it sees neither a
  profile nor those variables — only the default PATH. The toolchain
  binaries are dynamically linked and the base rootfs only follows the
  dependencies of its own binaries, so mkserver also copies whatever `ldd`
  resolves from rustup/rustc/cargo/rustfmt/rustdoc/clippy-driver that the
  image lacks (`librt.so.1`, say, otherwise arrives only with Claude Code's
  deps), plus the empty libc6-dev archives glibc ≥ 2.34's host-target
  linking resolves `-lrt -ldl -lutil -lpthread` to.
- The source (tracked files, `git ls-files`) lands in `/home/dev/lynux`
  with its crates vendored (`cargo vendor`, 8.7 MiB) and the source
  replacement appended to the copy's `.cargo/config.toml`: cargo resolves
  `directory` relative to the `.cargo` directory's parent, so the build is
  fully offline. No `.git` in the image; the repo is public, so cloning it
  over HTTPS inside the VM works too (task 11/12 prove that path).
- The kernel fix this uncovered: `cargo` in the image is a rustup proxy,
  which execs the toolchain cargo from a **multithreaded** process — and
  exec from a multithreaded process used to kill the process. `exec_commit`
  SIGKILLs the sibling threads, but their signal handling ran `exit_group`,
  tearing down the whole thread group including the execing thread. It now
  follows Linux's `de_thread()`: the process carries an `exec_task` marker
  (the execing thread's tid), siblings get a thread-only SIGKILL (their
  next signal check exits them as threads, `handle_signals` consults the
  marker), and the execing thread waits on `GROUP_EXEC_WAIT` until they are
  all gone; a second concurrent exec fails with EAGAIN, like Linux.
  Regression test: `tests/user/execmt.c` (suite `execmt`) — spawn a sleeper
  and a spinner, exec ourselves; the child verifies the same pid and a
  single thread left.
  The execing thread takes the process's number (test `execthr`).
- `tests/server/90-test`: as dev over SSH — `cargo build --release
  --offline` in `~/lynux`, then the kernel binary must be an ELF. The
  `server`/`server-claude` suites expect `rust build ok` where the host has
  rustup (as in CI); their disks grow 2 GiB → 6 GiB and timeouts to 600 s
  for the in-VM build.

Verified: `make test K=server` — image builds with the toolchain, boots,
and the hook reports the cargo/rustc versions, a clean `Finished` build
and an ELF kernel binary (`rust build ok`); `execmt` passes; full
`make test` green with the exec fix.