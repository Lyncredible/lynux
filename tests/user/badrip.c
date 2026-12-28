// Going back to user mode with an impossible address, stack or segment.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>
#include <sched.h>
typedef unsigned long ul;
static const ul bad[] = {1ul << 47, (1ul << 47) - 1, (1ul << 47) - 4096, 0x7ffffffff000 - 1, 1ul << 63, 0xffff800000000000, 0xffff7fffffffffff, -1ul, -4096ul, 0xffffffffff600000, 0, 5};
#define N (sizeof bad / sizeof *bad)
static char alt[65536] __attribute__((aligned(16))), stk[65536] __attribute__((aligned(16)));
static ul want, near = 1; static int how;
static void seen(int s, siginfo_t *i, void *u) { ucontext_t *c = u; char b[200], at[40], ip[40]; ul a = (ul)i->si_addr, r = c->uc_mcontext.gregs[REG_RIP];
    // Which instruction of the C library uses the stack first isn't told.
    if (a && a - near < 256) strcpy(at, "there"); else sprintf(at, "%lx", a); if (r > 0x400000 && r < 0x800000) strcpy(ip, "in the code"); else sprintf(ip, "%lx", r);
    int n = sprintf(b, " %d/%d addr %s rip %s err %lx trap %ld", s, i->si_code, at, ip, (ul)c->uc_mcontext.gregs[REG_ERR], (long)c->uc_mcontext.gregs[REG_TRAPNO]); write(1, b, n); _exit(0); }
static void catch(void) { stack_t a = {alt, 0, sizeof alt}; sigaltstack(&a, 0); struct sigaction s = {.sa_sigaction = seen, .sa_flags = SA_SIGINFO | SA_ONSTACK}; sigaction(SIGSEGV, &s, 0), sigaction(SIGBUS, &s, 0), sigaction(SIGILL, &s, 0); }
static void change(int s, siginfo_t *i, void *u) { greg_t *g = ((ucontext_t *)u)->uc_mcontext.gregs; if (how == 1) g[REG_RIP] = want; if (how == 2) g[REG_RSP] = want; if (how == 3) g[REG_EFL] = want; if (how == 4) g[REG_CSGSFS] = g[REG_CSGSFS] & ~0xfffful | want & 0xffff; if (how == 5) g[REG_CSGSFS] = g[REG_CSGSFS] & 0xfffffffffffful | want << 48; }
static int child(void *x) { return 0; }
static void end(int k) { int st; waitpid(k, &st, 0); if (WIFSIGNALED(st)) printf(" signal %d", WTERMSIG(st)); else if (WEXITSTATUS(st)) printf(" exit %d", WEXITSTATUS(st)); puts(""); fflush(stdout); }
static void frame(int h, ul w) { printf("  %lx:", w), fflush(stdout); int k = fork(); if (!k) { catch(); how = h, want = w; if (h == 2) near = w; struct sigaction s = {.sa_sigaction = change, .sa_flags = SA_SIGINFO}; sigaction(SIGUSR1, &s, 0); raise(SIGUSR1); write(1, " back", 5); _exit(0); } end(k); }
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0); int st;
    puts("case: a handler's address"); for (int i = 0; i < N; i++) { if (bad[i] < 2) continue; printf("  %lx:", bad[i]), fflush(stdout); int k = fork(); if (!k) { catch(); struct sigaction s = {.sa_handler = (void *)bad[i]}; if (sigaction(SIGUSR1, &s, 0)) printf(" %s", strerrorname_np(errno)), fflush(stdout); raise(SIGUSR1); _exit(0); } end(k); }
    puts("case: rip in a signal frame"); for (int i = 0; i < N; i++) frame(1, bad[i]);
    puts("case: rsp in a signal frame"); for (int i = 0; i < N; i++) frame(2, bad[i]);
    puts("case: flags in a signal frame"); static const ul fl[] = {0x3202, 0x4202, 0x20202, 0x10202, 0x100202, 0x200202, -1ul, 0}; for (int i = 0; i < 8; i++) frame(3, fl[i]);
    puts("case: a tracer's rip"); for (int i = 0; i < N; i++) {
        printf("  %lx:", bad[i]), fflush(stdout); int k = fork(); if (!k) { catch(); ptrace(PTRACE_TRACEME, 0, 0, 0); raise(SIGSTOP); _exit(0); }
        struct user_regs_struct r; waitpid(k, &st, 0); ptrace(PTRACE_GETREGS, k, 0, &r); r.rip = bad[i], r.orig_rax = -1; if (ptrace(PTRACE_SETREGS, k, 0, &r)) printf(" %s", strerrorname_np(errno)); fflush(stdout); ptrace(PTRACE_DETACH, k, 0, 0); end(k); }
    puts("case: a tracer's rip, one step"); for (int i = 0; i < N; i++) {
        printf("  %lx:", bad[i]), fflush(stdout); int k = fork(); if (!k) { catch(); ptrace(PTRACE_TRACEME, 0, 0, 0); raise(SIGSTOP); _exit(0); }
        struct user_regs_struct r; waitpid(k, &st, 0); ptrace(PTRACE_GETREGS, k, 0, &r); r.rip = bad[i], r.orig_rax = -1; ptrace(PTRACE_SETREGS, k, 0, &r); ptrace(PTRACE_SINGLESTEP, k, 0, 0); waitpid(k, &st, 0); printf(" stops with %d", WSTOPSIG(st)); fflush(stdout); ptrace(PTRACE_DETACH, k, 0, 0); end(k); }
    puts("case: a tracer's rip after a system call"); for (int i = 0; i < N; i++) {
        printf("  %lx:", bad[i]), fflush(stdout); int k = fork(); if (!k) { catch(); ptrace(PTRACE_TRACEME, 0, 0, 0); raise(SIGSTOP); getppid(); _exit(0); }
        struct user_regs_struct r; waitpid(k, &st, 0); for (int j = 0; j < 2; j++) ptrace(PTRACE_SYSCALL, k, 0, 0), waitpid(k, &st, 0); ptrace(PTRACE_GETREGS, k, 0, &r); r.rip = r.rcx = bad[i]; ptrace(PTRACE_SETREGS, k, 0, &r); ptrace(PTRACE_DETACH, k, 0, 0); end(k); }
    puts("case: a clone's stack"); for (int i = 0; i < N; i++) if (bad[i] > 5) { printf("  %lx:", bad[i]), fflush(stdout); int k = fork(); if (!k) { catch(); near = bad[i]; int c = syscall(SYS_clone, SIGCHLD, bad[i], 0, 0, 0); if (c < 0) printf(" %s", strerrorname_np(errno)), fflush(stdout), _exit(0); if (!c) syscall(SYS_exit_group, 5); waitpid(c, &st, 0); printf(" child %x", st), fflush(stdout), _exit(0); } end(k); }
    puts("TEST PASS badrip"); return 0;
}
