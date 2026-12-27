// What SIGCHLD says of CPU times, who gets it for a traced process, and signals by a thread's number.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define E(r) ({ long r_ = (r); r_ < 0 ? -errno : (int)r_; })
static volatile int *sh;
static sigset_t chld;
static siginfo_t si;
static int sig(int ms) { struct timespec t = {ms / 1000, ms % 1000 * 1000000}; memset(&si, 0, sizeof si); return E(sigtimedwait(&chld, &si, &t)); }
static void burn(int ms, int sys) { struct timespec t; do { if (sys) for (int i = 0; i < 50; i++) getppid(); clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t); } while (t.tv_sec * 1000 + t.tv_nsec / 1000000 < ms); }
static void *thread(void *a) { sh[1] = gettid(); for (;;) pause(); }
static void got(int s) { sh[2] = s, sh[3] = gettid(); }
static const char *who(int p, int k) { return p == k ? "it" : p ? "another" : "0"; }
static void told(const char *what, int k, int ms) { int r = sig(ms); if (r < 0) printf("  %s: %d\n", what, r); else printf("  %s: %d code %d status %x by %s\n", what, r, si.si_code, si.si_status, who(si.si_pid, k)); }
int main() {
    setvbuf(stdout, 0, _IONBF, 0);
    if (fork()) { while (wait(0) > 0); return 0; }
    int st, k;
    siginfo_t w;
    sh = mmap(0, 4096, 3, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    sigemptyset(&chld), sigaddset(&chld, SIGCHLD), sigprocmask(SIG_BLOCK, &chld, 0);
    puts("case: times");
    for (int i = 0; i < 3; i++) {
        if (!(k = fork())) {
            if (i == 2) { if (!fork()) burn(300, 0), _exit(0); wait(0); } else burn(300, 0);
            _exit(3);
        }
        int r = sig(5000);
        long t = si.si_utime + si.si_stime;
        memset(&w, 0, sizeof w);
        struct rusage u;
        syscall(SYS_waitid, P_PID, k, &w, WEXITED, &u);
        printf("  %d: %d, time %s, by waitid %ld, usage %s\n", i, r, t > 5 ? "some" : "none", (long)(w.si_utime + w.si_stime), u.ru_utime.tv_sec * 1000 + u.ru_utime.tv_usec / 1000 + u.ru_stime.tv_usec / 1000 > 250 ? "0.3 s" : "none");
    }
    if (!(k = fork())) { burn(300, 0), raise(SIGSTOP), _exit(0); }
    sig(5000), printf("  stopped: code %d, time %s\n", si.si_code, si.si_utime + si.si_stime > 5 ? "some" : "none"), waitpid(k, &st, WUNTRACED), kill(k, SIGCONT), sig(5000), printf("  goes on: code %d, time %s\n", si.si_code, si.si_utime + si.si_stime > 5 ? "some" : "none"), waitpid(k, &st, 0), sig(100);
    puts("case: signals by a thread's number");
    if (!(k = fork())) {
        pthread_t t;
        signal(SIGUSR1, got), signal(SIGUSR2, got), pthread_create(&t, 0, thread, 0);
        for (;;) pause();
    }
    while (!sh[1]) usleep(1000);
    usleep(20000);
    int t = sh[1];
    printf("  kill 0: %d", E(kill(t, 0))), printf(", USR1: %d", E(kill(t, SIGUSR1))), usleep(50000), printf(", got %d by %s\n", sh[2] == SIGUSR1, sh[3] == k ? "the first" : sh[3] == t ? "it" : "none");
    memset(&si, 0, sizeof si), si.si_code = SI_QUEUE;
    printf("  rt_sigqueueinfo: %d", E(syscall(SYS_rt_sigqueueinfo, t, SIGUSR2, &si))), usleep(50000), printf(", got %d by %s\n", sh[2] == SIGUSR2, sh[3] == k ? "the first" : sh[3] == t ? "it" : "none");
    printf("  tkill: %d", E(syscall(SYS_tkill, t, SIGUSR1))), usleep(50000), printf(", got %d by %s\n", sh[2] == SIGUSR1, sh[3] == k ? "the first" : sh[3] == t ? "it" : "none");
    printf("  tgkill with it as both: %d, group %d\n", E(syscall(SYS_tgkill, t, t, 0)), E(kill(-t, 0)));
    printf("  waitpid: %d, getpgid %d, getsid %d, setpgid %d, getpriority %d, sched_getscheduler %d, pidfd_open %d\n", E(waitpid(t, &st, WNOHANG)), getpgid(t) == getpgrp(), getsid(t) == getsid(0), E(setpgid(t, 0)), E(getpriority(PRIO_PROCESS, t)), E(syscall(SYS_sched_getscheduler, t)), E(syscall(SYS_pidfd_open, t, 0)));
    printf("  SIGKILL: %d", E(kill(t, SIGKILL))), told("; told", k, 2000), waitpid(k, &st, 0);
    puts("case: a tracer that isn't the parent");
    if (!(k = fork())) { while (!sh[4]) usleep(1000); _exit(5); }
    int tr = fork();
    if (!tr) {
        ptrace(PTRACE_SEIZE, k, 0, 0), sh[4] = 1;
        told("tracer", k, 1000), sh[5] = 1;
        while (!sh[6]) usleep(1000);
        int r = waitpid(k, &st, __WALL);
        printf("  it waits: %s %x\n", who(r, k), st), told("tracer again", k, 200), _exit(0);
    }
    while (!sh[5]) usleep(1000);
    told("parent before", k, 30), sh[6] = 1, waitpid(tr, 0, 0), sig(500), printf("  parent: code %d by %s", si.si_code, who(si.si_pid, k)), told(", then", tr, 200), printf("  it waits: %d\n", waitpid(k, &st, 0) == k);
    while (sig(50) > 0);
    puts("case: SIGCHLD ignored, by a tracer that is the parent");
    for (int i = 0; i < 2; i++) {
        struct sigaction sa = {.sa_handler = i ? SIG_DFL : SIG_IGN, .sa_flags = i ? SA_NOCLDWAIT : 0};
        sigaction(SIGCHLD, &sa, 0), sh[4] = 0;
        if (!(k = fork())) { while (!sh[4]) usleep(1000); _exit(5); }
        printf("  seize %d", E(ptrace(PTRACE_SEIZE, k, 0, 0))), sh[4] = 1, usleep(100000);
        int r = E(waitpid(k, &st, __WALL)); // one call at a time
        printf(", wait %s %x", r < 0 ? strerror(-r) : who(r, k), r < 0 ? 0 : st), told(", told", k, 100);
    }
    puts("TEST PASS childsig");
}
