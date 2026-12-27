// A process's signal goes to a thread that waits for it with sigtimedwait,
// and on to another when the one woken blocks it for a handler.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static volatile int byh, waited, stop, first, inh, during;
static volatile int t1, t2;
static sigset_t u1, all, none;
static void h(int s) { byh = gettid(); }
static void hs(int s) { during = inh; byh = gettid(); }
static void hu(int s) { inh = 1; for (int i = 0; i < 500 && !byh; i++) usleep(1000); inh = 0; }
static void *sleeper(void *a) { t2 = gettid(); sigset_t *m = a; if (m) pthread_sigmask(SIG_SETMASK, m, 0); while (!stop) { struct timespec t = {0, 100000000}; nanosleep(&t, 0); } return 0; }
static int swait(int ms) { struct timespec t = {ms / 1000, ms % 1000 * 1000000}; int r = sigtimedwait(&u1, 0, &t); return r < 0 ? -errno : r; }
static void *waiter(void *a) { t1 = gettid(); pthread_sigmask(SIG_BLOCK, &u1, 0); waited = swait(400); return 0; }
static void on(int s, void (*f)(int), int mask) { struct sigaction a = {.sa_handler = f}; if (mask) sigaddset(&a.sa_mask, mask); sigaction(s, &a, 0); }
static void *killer(void *a) { usleep(50000); kill(getpid(), (long)a); return 0; }
int main() {
    if (fork()) { while (wait(0) > 0); return 0; }
    pthread_t a, b, c;
    sigemptyset(&u1), sigaddset(&u1, SIGUSR1), sigfillset(&all);
    on(SIGUSR1, h, 0);
    puts("case: one waits for it, another has it open");
    pthread_create(&a, 0, sleeper, 0), pthread_sigmask(SIG_BLOCK, &u1, 0);
    pthread_create(&c, 0, killer, (void *)SIGUSR1);
    int r = swait(400); usleep(150000);
    printf("  the first waits: %d, a handler ran %d\n", r, byh != 0), pthread_join(c, 0);
    byh = 0, pthread_create(&b, 0, waiter, 0), usleep(50000), kill(getpid(), SIGUSR1), pthread_join(b, 0), usleep(150000);
    printf("  another waits: %d, a handler ran %d\n", waited, byh != 0);
    byh = 0, pthread_create(&b, 0, waiter, 0), usleep(50000), syscall(SYS_kill, t1, SIGUSR1), pthread_join(b, 0), usleep(150000);
    printf("  by its number: %d, a handler ran %d\n", waited, byh != 0);
    stop = 1, pthread_join(a, 0);
    puts("case: one waits for a signal that would end or is ignored");
    static const int act[] = {SIGUSR1, SIGCHLD, SIGURG, SIGTERM};
    for (int i = 0; i < 4; i++) {
        fflush(stdout); int k = fork();
        if (!k) { sigset_t m; sigemptyset(&m), sigaddset(&m, act[i]); signal(act[i], i == 2 ? SIG_IGN : SIG_DFL); pthread_sigmask(SIG_BLOCK, &m, 0); pthread_create(&c, 0, killer, (void *)(long)act[i]); struct timespec t = {0, 300000000}; int q = sigtimedwait(&m, 0, &t); _exit(q < 0 ? 100 : q); }
        int st; waitpid(k, &st, 0); printf("  %s: %x\n", sigabbrev_np(act[i]), st);
    }
    puts("case: another has it open, by default");
    for (int i = 0; i < 6; i++) {
        fflush(stdout); int k = fork(), sig = act[i % 3 ? 3 : 0];
        if (!k) {
            stop = 0; sigset_t m; sigemptyset(&m), sigaddset(&m, sig), signal(sig, SIG_DFL);
            if (i & 1) pthread_sigmask(SIG_BLOCK, &m, 0); // else the other thread waits
            u1 = m, sigemptyset(&none), pthread_create(&a, 0, i & 1 ? sleeper : waiter, i & 1 ? &none : 0), usleep(30000);
            struct timespec t = {0, 300000000}; int q;
            if (i & 1) pthread_create(&c, 0, killer, (void *)(long)sig), q = sigtimedwait(&m, 0, &t); else kill(getpid(), sig), pthread_join(a, 0), q = waited;
            _exit(q < 0 ? 100 : q);
        }
        int st; waitpid(k, &st, 0); printf("  %s, %s waits: %x\n", sigabbrev_np(sig), i & 1 ? "the first" : "another", st);
    }
    puts("case: a namespace's init waits");
    for (int i = 0; i < 6; i++) {
        fflush(stdout); int sig = i & 1 ? SIGINT : SIGTERM, k = syscall(SYS_clone, CLONE_NEWPID | SIGCHLD, 0, 0, 0, 0);
        if (!k) {
            sigset_t m; sigemptyset(&m), sigaddset(&m, sig), signal(sig, SIG_DFL), sigprocmask(SIG_BLOCK, &m, 0);
            if (i > 3 && !fork()) usleep(100000), i == 4 ? kill(1, sig) : syscall(SYS_tgkill, 1, 1, sig), _exit(0);
            struct timespec t = {0, 400000000}; int q = sigtimedwait(&m, 0, &t); _exit(q < 0 ? 100 : q);
        }
        if (i < 4) usleep(100000), i < 2 ? kill(k, sig) : syscall(SYS_tgkill, k, k, sig);
        int st; waitpid(k, &st, 0); printf("  %s by %s from %s: %x\n", sigabbrev_np(sig), i == 2 || i == 3 || i == 5 ? "tgkill" : "kill", i > 3 ? "inside" : "outside", st);
    }
    puts("case: many short waits, and signals all the while");
    fflush(stdout);
    int died = 0; struct timespec t0, t1; clock_gettime(CLOCK_MONOTONIC, &t0);
    do {
        sigset_t m; sigemptyset(&m), sigaddset(&m, SIGTERM), signal(SIGTERM, SIG_DFL), pthread_sigmask(SIG_BLOCK, &m, 0);
        int k = fork(), st;
        if (!k) for (unsigned i = 0;; i++) { struct timespec t = {0, 1 + i % 40 * 500}; sigtimedwait(&m, 0, &t); }
        for (int i = 0; i < 20000 && k; i++) if (kill(k, SIGTERM), !(i & 63) && waitpid(k, &st, WNOHANG) == k) died++, k = 0;
        if (k) kill(k, SIGKILL), waitpid(k, 0, 0);
        clock_gettime(CLOCK_MONOTONIC, &t1);
    } while (t1.tv_sec < t0.tv_sec + 3);
    printf("  died %d times\n", died);
    puts("case: not one it waits for");
    on(SIGUSR2, h, 0), byh = 0, pthread_create(&c, 0, killer, (void *)SIGUSR2), pthread_sigmask(SIG_UNBLOCK, 0, 0);
    { sigset_t m; sigfillset(&m), sigdelset(&m, SIGUSR2); pthread_sigmask(SIG_SETMASK, &m, 0); }
    pthread_join(c, 0), byh = 0, pthread_create(&c, 0, killer, (void *)SIGUSR2), r = swait(300);
    printf("  %d, a handler ran %d\n", r, byh != 0), pthread_join(c, 0);
    sigset_t m; pthread_sigmask(SIG_SETMASK, 0, &m);
    printf("  its mask after: USR1 %d, USR2 %d\n", sigismember(&m, SIGUSR1), sigismember(&m, SIGUSR2));
    puts("case: the one woken blocks it for a handler");
    on(SIGUSR1, hu, SIGUSR2), on(SIGUSR2, hs, 0), stop = 0;
    sigset_t open; sigemptyset(&open), sigaddset(&open, SIGWINCH);
    pthread_sigmask(SIG_SETMASK, &all, 0);
    sigset_t only = open; sigaddset(&only, SIGUSR1);
    pthread_create(&a, 0, sleeper, &open); while (!t2) usleep(100); usleep(20000); int one = t2;
    pthread_create(&b, 0, sleeper, &only); usleep(50000);
    int taken = 0, inside = 0;
    for (int i = 0; i < 40; i++) {
        byh = during = 0;
        kill(getpid(), SIGWINCH), usleep(3000), kill(getpid(), SIGUSR1), kill(getpid(), SIGUSR2);
        for (int k = 0; k < 900 && (!byh || inh); k++) usleep(1000);
        taken += byh != 0, inside += during || byh && byh != one; usleep(2000);
        struct timespec z = {0}; sigset_t w; sigemptyset(&w), sigaddset(&w, SIGWINCH), sigtimedwait(&w, 0, &z);
    }
    printf("  taken %d, by the other or during the handler %d\n", taken, inside);
    stop = 1, pthread_join(a, 0), pthread_join(b, 0);
    puts("TEST PASS sigwaits"), fflush(stdout);
}
