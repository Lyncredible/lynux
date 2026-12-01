#!/bin/sh
# strace(1) over ptrace: plain, -f across fork/exec/pipes, -c summary, -e filters, -p attach.
export HOME=/root LANG=C
fail() { echo "STRACE-FAIL $*"; exit 1; }
cd /tmp
strace -o st.txt true || fail true
grep -q '^execve("/usr/bin/true", \["true"\]' st.txt || fail execve "$(head -3 st.txt)"
grep -q '^exit_group(0) *= ?' st.txt || fail exit_group "$(tail -3 st.txt)"
grep -q '^+++ exited with 0 +++' st.txt || fail exited
# -f: children, exec, pipes; exit status passes through.
strace -f -o f.txt sh -c 'echo hi | tr a-z A-Z > out.txt; exit 3'
[ $? = 3 ] || fail exit-status
[ "$(cat out.txt)" = HI ] || fail output
grep -q 'execve("/usr/bin/tr"' f.txt || fail f-exec
[ "$(grep -c '+++ exited with' f.txt)" -ge 3 ] || fail f-exits "$(grep exited f.txt)"
grep -q "write(1, \"hi\\\\n\", 3" f.txt || fail f-write
# Errors are decoded.
strace -o e.txt -e trace=openat sh -c ': < /nonexistent' 2>/dev/null
grep -q 'openat(AT_FDCWD, "/nonexistent", O_RDONLY) = -1 ENOENT (No such file or directory)' e.txt || fail errno "$(cat e.txt)"
grep -q 'mmap' e.txt && fail filter
# Signals are shown and delivered.
strace -o s.txt sh -c 'trap "echo got" USR1; kill -USR1 $$' > sig.out
grep -q 'SIGUSR1 {si_signo=SIGUSR1, si_code=SI_USER, si_pid=[1-9][0-9]*, si_uid=0}' s.txt || fail signal "$(grep -- --- s.txt)"
# sigqueue's value reaches the handler (python's signal.sigwaitinfo too).
python3 -c '
import os, signal, ctypes
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGRTMIN})
libc = ctypes.CDLL(None)
for v in (5, 6):
    assert libc.sigqueue(os.getpid(), signal.SIGRTMIN, ctypes.c_void_p(v)) == 0
a = signal.sigwaitinfo({signal.SIGRTMIN}); b = signal.sigwaitinfo({signal.SIGRTMIN})
assert (a.si_code, a.si_pid, a.si_status, b.si_status) == (-1, os.getpid(), 5, 6), (a, b)
print("sigqueue ok")' > q.out 2>&1
grep -q "sigqueue ok" q.out || fail sigqueue "$(cat q.out)"
[ "$(cat sig.out)" = got ] || fail signal-delivery
# -c summary.
strace -c -o c.txt ls / > /dev/null || fail summary-run
grep -q 'total' c.txt && grep -q ' openat$' c.txt || fail summary "$(cat c.txt)"
# Threads: -f follows clone(CLONE_THREAD).
python3 -c 'import threading; t = threading.Thread(target=lambda: open("/dev/null").close()); t.start(); t.join()' &&
strace -f -o t.txt python3 -c 'import threading; t = threading.Thread(target=lambda: open("/etc/passwd").close()); t.start(); t.join()' || fail threads-run
grep -q 'clone3\|clone(' t.txt && grep -q 'openat(AT_FDCWD, "/etc/passwd"' t.txt || fail threads "$(grep -E 'clone|passwd' t.txt)"
# -p: attach to a running process, then detach on its exit.
sh -c 'sleep 0.5; echo attached-ok > p.out' &
bg=$!
strace -o p.txt -p $bg &
sp=$!
wait $bg
wait $sp
[ "$(cat p.out)" = attached-ok ] || fail attach-run
grep -q 'wait4\|+++ exited with 0 +++' p.txt || fail attach "$(cat p.txt)"
# --seccomp-bpf: a BPF filter stops only the traced syscalls (via
# PTRACE_EVENT_SECCOMP), across fork and exec.
strace -f --seccomp-bpf -e trace=openat,execve -o b.txt sh -c 'cat /etc/passwd | head -1 > b.out; exit 4'
[ $? = 4 ] || fail bpf-status
[ "$(cat b.out)" = "$(head -1 /etc/passwd)" ] || fail bpf-output
grep -q 'openat(AT_FDCWD, "/etc/passwd", O_RDONLY' b.txt || fail bpf-openat "$(cat b.txt)"
grep -q 'execve("/usr/bin/cat"' b.txt || fail bpf-exec "$(cat b.txt)"
grep -Ev 'openat|execve|\+\+\+|---|resumed' b.txt && fail bpf-filter
grep -q 'Seccomp:.2' /proc/self/status && fail bpf-leak
# The tracee really ran under the filter (no silent fallback).
strace -f --seccomp-bpf -e trace=openat -o /dev/null grep Seccomp: /proc/self/status > bpf.st
grep -q '^Seccomp:.2' bpf.st || fail bpf-mode "$(cat bpf.st)"
echo "TEST PASS strace"
