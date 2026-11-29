# 16 ptrace

- [x] `task/ptrace.rs`: TRACEME/ATTACH/SEIZE/INTERRUPT/LISTEN/DETACH/KILL, CONT/SYSCALL, PEEK/POKE (data, user), GETREGS/SETREGS, GETREGSET/SETREGSET (NT_PRSTATUS), GETSIGINFO, GETEVENTMSG, SETOPTIONS (TRACESYSGOOD, TRACEFORK/VFORK/CLONE, TRACEEXEC, TRACEEXIT, EXITKILL).
- [x] Stops: syscall entry/exit (tracer may rewrite number, args, result; orig_rax=-1 skips), signal-delivery (suppress/replace), group-stop, PTRACE_EVENT_* (auto-attached children start stopped).
- [x] wait4 reports ptrace stops and non-child tracee exits by tid (__WALL); tracer exit detaches or kills.
- [x] process_vm_readv/writev (any tid).
- [x] Tests: `ptrace` (C; also passes on host Linux), `strace` (plain, -f with pipes/exec, -e, signals, -c, threads, -p).
- [ ] Not done: PTRACE_GET_SYSCALL_INFO (strace falls back to GETREGSET), FP register contents, single-step.
