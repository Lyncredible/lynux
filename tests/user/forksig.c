// fork, vfork and clone with a signal pending: its handler runs first, and the call starts over.
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
static volatile int handled;
static void h(int s) { handled++; }
static long call(int k) {
    switch (k) {
    case 0: return syscall(SYS_fork);
    case 1: return syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);
    default: { static struct { unsigned long v[11]; } a = {{[4] = SIGCHLD}}; return syscall(SYS_clone3, &a, 88); }
    }
}
static const long nr[] = {SYS_fork, SYS_clone, SYS_clone3};
static const char *name[] = {"fork", "clone", "clone3"};
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0), alarm(40);
    for (int k = 0; k < 3; k++)
        for (int how = 0; how < 4; how++) {
            printf("case: %s, a signal %s\n", name[k], (char *[]){"with a handler", "with SA_RESTART", "that is ignored", "that is blocked"}[how]);
            pid_t p = fork();
            if (!p) {
                struct sigaction a = {.sa_handler = how == 2 ? SIG_IGN : h, .sa_flags = how == 1 ? SA_RESTART : 0};
                sigaction(SIGUSR1, &a, 0), alarm(20);
                sigset_t s;
                sigemptyset(&s), sigaddset(&s, SIGUSR1);
                if (how == 3) sigprocmask(SIG_BLOCK, &s, 0);
                ptrace(PTRACE_TRACEME, 0, 0, 0), raise(SIGSTOP);
                long c = call(k);
                if (!c) { sigset_t q; sigpending(&q); _exit(handled * 2 + sigismember(&q, SIGUSR1)); }
                int w = 0;
                long e = c < 0 ? errno : 0;
                if (c > 0) waitpid(c, &w, 0);
                printf("  made: %s, handled %d; child: handled %d, pending %d\n", c > 0 ? "yes" : strerror(e), handled, WEXITSTATUS(w) >> 1, WEXITSTATUS(w) & 1), _exit(0);
            }
            int w, in = 0, sent = 0;
            waitpid(p, &w, 0), ptrace(PTRACE_SETOPTIONS, p, 0, PTRACE_O_TRACESYSGOOD), ptrace(PTRACE_SYSCALL, p, 0, 0);
            while (waitpid(p, &w, 0) == p && WIFSTOPPED(w)) {
                int sig = WSTOPSIG(w);
                struct user_regs_struct r;
                ptrace(PTRACE_GETREGS, p, 0, &r);
                if (sig == (SIGTRAP | 0x80)) {
                    in = !in, sig = 0;
                    if (r.orig_rax == nr[k]) {
                        if (in) printf("  called\n");
                        else if ((long)r.rax < 0) printf("  returns %ld\n", (long)r.rax);
                        else puts("  returns a pid");
                        if (in && !sent) sent = 1, syscall(SYS_tgkill, p, p, SIGUSR1);
                    }
                } else if (sig == SIGUSR1)
                    puts("  told of the signal");
                ptrace(PTRACE_SYSCALL, p, 0, sig);
            }
        }
    puts("TEST PASS forksig");
}
