// Which of several signals a process dies of: the first fatal one sent.
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static volatile int hits, noted, order[64];
void note(int s) { order[noted++] = s; }
static void h(int s) { hits++; }
static void *spin(void *a) { for (;;) pause(); }
// The child doesn't run while the signals are sent: same CPU, idle class.
static void go(const char *w, const int *sig, int mode) {
    int p[2], st;
    char c;
    pipe(p), fflush(stdout);
    pid_t pid = fork();
    if (!pid) {
        struct sched_param sp = {0};
        struct rlimit r = {0, 0};
        setrlimit(RLIMIT_CORE, &r);
        if (mode == 1) signal(SIGTERM, SIG_IGN), signal(SIGHUP, h);
        if (mode == 2) { sigset_t s; sigemptyset(&s), sigaddset(&s, SIGTERM), sigprocmask(SIG_BLOCK, &s, 0); }
        if (mode == 3) { pthread_t t; pthread_create(&t, 0, spin, 0), pthread_create(&t, 0, spin, 0); }
        if (mode == 4) ptrace(PTRACE_TRACEME, 0, 0, 0);
        if (mode == 6) { sigset_t s; sigemptyset(&s), sigaddset(&s, SIGTERM), sigprocmask(SIG_BLOCK, &s, 0); pthread_t t; pthread_create(&t, 0, spin, 0), sigprocmask(SIG_UNBLOCK, &s, 0); }
        sched_setscheduler(0, SCHED_IDLE, &sp), write(p[1], "x", 1);
        if (mode == 5) raise(SIGSTOP);
        for (;;) pause();
    }
    read(p[0], &c, 1), usleep(20000);
    if (mode == 5) waitpid(pid, &st, WUNTRACED);
    struct sched_param sp = {10};
    sched_setscheduler(0, SCHED_FIFO, &sp);
    for (; *sig; sig++) *sig < 0 ? tgkill(pid, pid, -*sig) : kill(pid, *sig);
    sp.sched_priority = 0, sched_setscheduler(0, SCHED_OTHER, &sp);
    printf("  %s:", w);
    for (int i = 0; i < 40; i++) {
        pid_t r = waitpid(pid, &st, WNOHANG | WUNTRACED);
        if (r == pid && WIFSTOPPED(st) && mode == 4) { printf(" stop %d", WSTOPSIG(st)), ptrace(PTRACE_CONT, pid, 0, WSTOPSIG(st)), i = 0; continue; }
        if (r == pid && WIFSTOPPED(st)) { printf(" stopped"); continue; }
        if (r == pid) { printf(" %s %d\n", WIFSIGNALED(st) ? "died of" : "exit", WIFSIGNALED(st) ? WTERMSIG(st) : WEXITSTATUS(st)); goto out; }
        usleep(5000);
    }
    puts(" lives"), kill(pid, SIGKILL), kill(pid, SIGCONT), waitpid(pid, &st, 0);
out:
    close(p[0]), close(p[1]);
}
#define S(...) (const int[]){__VA_ARGS__, 0}
int main(void) {
    cpu_set_t s;
    CPU_ZERO(&s);
    CPU_SET(0, &s);
    sched_setaffinity(0, sizeof s, &s), setvbuf(stdout, 0, _IOLBF, 0), alarm(50);
    static const char *const w[] = {"case: plain", "case: SIGTERM ignored, SIGHUP caught", "case: SIGTERM blocked", "case: three threads", "case: traced", "case: stopped", "case: SIGTERM blocked in one thread"};
    for (int m = 0; m < 7; m++) {
        puts(w[m]);
        go("KILL HUP", S(9, 1), m), go("HUP KILL", S(1, 9), m), go("TERM HUP", S(15, 1), m), go("HUP TERM", S(1, 15), m);
        go("TERM HUP KILL", S(15, 1, 9), m), go("QUIT HUP", S(3, 1), m), go("SEGV HUP", S(11, 1), m), go("HUP SEGV", S(1, 11), m), go("SEGV QUIT", S(11, 3), m), go("QUIT KILL", S(3, 9), m);
        go("USR1 INT", S(10, 2), m), go("RT INT", S(40, 2), m), go("INT RT", S(2, 40), m), go("CHLD INT HUP", S(17, 2, 1), m);
        go("thread TERM, HUP", S(-15, 1), m), go("TERM, thread HUP", S(15, -1), m), go("thread QUIT, thread HUP", S(-3, -1), m);
        go("STOP TERM", S(19, 15), m), go("TERM STOP", S(15, 19), m), go("TERM CONT", S(15, 18), m), go("STOP KILL", S(19, 9), m);
    }
    puts("case: the order they are taken in");
    sigset_t all;
    sigfillset(&all), sigprocmask(SIG_BLOCK, &all, 0);
    static const int sets[][6] = {{15, 1, 11}, {1, -15}, {-15, 1, -11, 3}, {40, 34, 31, 2}, {-40, 1, 10}, {8, 7, 5, 4, 31, 11}};
    int fd = signalfd(-1, &all, SFD_NONBLOCK);
    for (int how = 0; how < 3; how++)
        for (int k = 0; k < 6; k++) {
            for (int i = 0; i < 6 && sets[k][i]; i++) sets[k][i] < 0 ? tgkill(getpid(), getpid(), -sets[k][i]) : kill(getpid(), sets[k][i]);
            printf("  %s:", how == 0 ? "sigtimedwait" : how == 1 ? "signalfd" : "handlers");
            struct timespec z = {0};
            struct signalfd_siginfo si;
            int r;
            if (how == 0) while ((r = sigtimedwait(&all, 0, &z)) > 0) printf(" %d", r);
            if (how == 1) while (read(fd, &si, sizeof si) > 0) printf(" %d", si.ssi_signo);
            if (how == 2) {
                for (int g = 1; g < 65; g++) signal(g, note);
                noted = 0, sigprocmask(SIG_UNBLOCK, &all, 0), sigprocmask(SIG_BLOCK, &all, 0);
                for (int i = 0; i < noted; i++) printf(" %d", order[i]);
            }
            puts("");
        }
    puts("TEST PASS fatalsig");
}
