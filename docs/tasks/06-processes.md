# 06 Processes

- [x] Round-robin scheduler, 10ms timeslice, idle task, wait queues with timeouts.
- [x] clone/fork/vfork/clone3, execve/execveat, exit/exit_group, wait4 (WNOHANG/WUNTRACED/WCONTINUED).
- [x] execve argv/envp are bytes (no UTF-8 needed); empty argv gets one empty arg; MAX_ARG_STRLEN and the RLIMIT_STACK/4 budget (128 KiB-6 MiB) give E2BIG as Linux.
- [x] A reaped process is freed: nothing is held across the exit paths, which never return.
- [x] Signals: rt_sigaction/procmask/sigreturn (Linux rt_sigframe), SA_RESTART, altstack, stop/cont.
- [x] Pipes, FIFOs, poll/ppoll/select/pselect6, POSIX record locks (whole-file).
- [x] alarm/setitimer(ITIMER_REAL).
- [ ] PT_GNU_STACK is ignored: a program that needs an executable stack (GCC's
  nested functions) gets SIGSEGV.
- [ ] Ptrace, process accounting (not needed).
