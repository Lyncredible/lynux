# 06 Processes

- [x] Round-robin scheduler, 10ms timeslice, idle task, wait queues with timeouts.
- [x] clone3's checks, set_tid, CLONE_CLEAR_SIGHAND, CLONE_INTO_CGROUP (test `clone3x`).
- [x] clone/fork/vfork/clone3, execve/execveat, exit/exit_group, wait4 (WNOHANG/WUNTRACED/WCONTINUED).
- [x] execve argv/envp are bytes (no UTF-8 needed); empty argv gets one empty arg; MAX_ARG_STRLEN and the RLIMIT_STACK/4 budget (128 KiB-6 MiB) give E2BIG as Linux.
- [x] A reaped process is freed: nothing is held across the exit paths, which never return.
- [x] Signals: rt_sigaction/procmask/sigreturn (Linux rt_sigframe), SA_RESTART, altstack, stop/cont.
- [x] Pipes, FIFOs, poll/ppoll/select/pselect6, POSIX record locks (whole-file).
- [x] alarm/setitimer(ITIMER_REAL).
- [x] PT_GNU_STACK's executable stacks, READ_IMPLIES_EXEC, and the personality(2)
  flags that a program which gains privileges doesn't keep (test `execstack`,
  output as Linux 7.0's).
- [ ] Ptrace, process accounting (not needed).
