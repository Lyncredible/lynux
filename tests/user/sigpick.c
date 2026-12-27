// Which thread takes a signal sent to a process.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define N 4
static volatile int tid[N], mode[N], eintr[N], taken[64], nt, stop, who_eintr[64], ne;
static sigset_t usr;
static int me(void) { int t = gettid(); for (int i = 0; i < N; i++) if (tid[i] == t) return i; return 9; }
static void h(int s) { taken[__sync_fetch_and_add(&nt, 1)] = me(); }
// 0: asleep, 1: in system calls, 2: running, 3: asleep with the signal blocked
static void *thread(void *a) {
    int i = (long)a, was = -1;
    tid[i] = gettid();
    while (!stop) {
        if (mode[i] != was) { was = mode[i]; pthread_sigmask(was == 3 ? SIG_BLOCK : SIG_UNBLOCK, &usr, 0); }
        if (mode[i] == 1) getppid();
        else if (mode[i] == 2) for (volatile int k = 0; k < 1000; k++);
        else { struct timespec t = {0, 300000000}; if (nanosleep(&t, 0) && errno == EINTR) who_eintr[__sync_fetch_and_add(&ne, 1)] = i; }
    }
    return 0;
}
static void show(const char *n, int from, int count) {
    nt = ne = 0;
    usleep(400000);
    for (int k = 0; k < count; k++) {
        if (from < 0) kill(getpid(), SIGUSR1); else if (from == 99) sigqueue(getpid(), SIGUSR1, (union sigval){0}); else syscall(SYS_kill, tid[from], SIGUSR1);
        usleep(20000);
    }
    printf("  %s: taken by", n);
    for (int k = 0; k < nt; k++) printf(" %d", taken[k]);
    printf(", sleeps ended"); for (int k = 0; k < ne; k++) printf(" %d", who_eintr[k]);
    puts("");
}
static void set(int a, int b, int c, int d) { mode[0] = a, mode[1] = b, mode[2] = c, mode[3] = d; }
int main() {
    if (fork()) { int s; while (wait(&s) > 0); return 0; }
    sigemptyset(&usr), sigaddset(&usr, SIGUSR1);
    struct sigaction sa = {.sa_handler = h};
    sigaction(SIGUSR1, &sa, 0);
    // The first thread only sends, with the signal blocked but where said.
    pthread_sigmask(SIG_BLOCK, &usr, 0);
    pthread_t t[N];
    for (long i = 0; i < N; i++) { pthread_create(&t[i], 0, thread, (void *)i); while (!tid[i]) usleep(100); }
    puts("case: the first thread has it blocked");
    set(0, 0, 0, 0), show("all asleep", -1, 9);
    set(1, 0, 0, 0), show("one in calls", -1, 9);
    set(2, 0, 0, 0), show("one running", -1, 9);
    set(3, 0, 3, 0), show("two blocked", -1, 6);
    set(3, 3, 3, 0), show("one open", -1, 3);
    set(0, 0, 0, 0), show("by the third's number", 2, 4);
    set(0, 3, 0, 0), show("by the second's, blocked", 1, 6);
    puts("case: the first thread takes it");
    pthread_sigmask(SIG_UNBLOCK, &usr, 0);
    set(0, 0, 0, 0), show("all asleep", -1, 3), show("by the third's number", 2, 3);
    puts("case: pending, then unblocked");
    pthread_sigmask(SIG_BLOCK, &usr, 0);
    set(3, 3, 3, 3), nt = ne = 0, usleep(700000), kill(getpid(), SIGUSR1), usleep(20000), printf("  held %d", nt), set(3, 3, 0, 3), usleep(700000), printf(", taken by %d of %d\n", taken[0], nt);
    stop = 1;
    for (int i = 0; i < N; i++) pthread_join(t[i], 0);
    puts("TEST PASS sigpick"), fflush(stdout);
}
