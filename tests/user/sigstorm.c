// Every signal queued for a process is taken, while its threads block and
// unblock them, sleep, wait in ppoll and sigsuspend, end and are made.
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static volatile int got, usr, stop, made;
static sigset_t set, none;
static void h(int s) { __sync_fetch_and_add(s == SIGUSR1 ? &usr : &got, 1); }
static void *toggles(void *a) {
    long i = (long)a;
    while (!stop) {
        pthread_sigmask(SIG_BLOCK, &set, 0);
        for (volatile int k = 0; k < 200 * (i + 1); k++);
        if (i == 1) { struct timespec t = {0, 200000}; ppoll(0, 0, &t, &none); }
        if (i == 2) { struct timespec t = {0, 300000}; nanosleep(&t, 0); }
        pthread_sigmask(SIG_UNBLOCK, &set, 0);
        if (i == 3) { struct timespec t = {0, 100000}; nanosleep(&t, 0); }
    }
    return 0;
}
static void *brief(void *a) { for (volatile int k = 0; k < 3000; k++); return 0; }
static void *makes(void *a) {
    pthread_sigmask(SIG_BLOCK, &set, 0);
    while (!stop) { pthread_t t; pthread_attr_t at; pthread_attr_init(&at); sigset_t o; pthread_sigmask(SIG_SETMASK, &none, &o); int r = pthread_create(&t, 0, brief, 0); pthread_sigmask(SIG_SETMASK, &o, 0); if (!r) pthread_join(t, 0), made++; }
    return 0;
}
static long now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000 + t.tv_nsec / 1000000; }
int main() {
    if (fork()) { while (wait(0) > 0); return 0; }
    struct sigaction sa = {.sa_handler = h, .sa_flags = SA_RESTART};
    sigaction(SIGRTMIN + 3, &sa, 0), sigaction(SIGUSR1, &sa, 0);
    sigemptyset(&none), sigemptyset(&set), sigaddset(&set, SIGRTMIN + 3), sigaddset(&set, SIGUSR1);
    pthread_t t[5];
    pthread_sigmask(SIG_BLOCK, &set, 0);
    for (long i = 0; i < 4; i++) pthread_create(&t[i], 0, toggles, (void *)i);
    pthread_create(&t[4], 0, makes, 0);
    int sent = 0, late = 0;
    for (long end = now() + 4000; now() < end;) {
        for (int i = 0; i < 20; i++) if (!sigqueue(getpid(), SIGRTMIN + 3, (union sigval){0})) sent++;
        long w = now();
        while (got < sent && now() - w < 1000) sched_yield();
        if (got < sent) { late++; break; }
    }
    printf("  all taken: %d, late %d, enough %d\n", got == sent, late, sent > 1000);
    // One at a time, to a process whose threads all sleep or block it.
    int miss = 0;
    for (int i = 0; i < 1000; i++) {
        int was = usr;
        kill(getpid(), SIGUSR1);
        long w = now();
        while (usr == was && now() - w < 1000) usleep(50);
        miss += usr == was;
    }
    printf("  missed one by one: %d\n", miss);
    stop = 1;
    for (int i = 0; i < 5; i++) pthread_join(t[i], 0);
    printf("  threads made: %d\n", made > 100);
    puts("TEST PASS sigstorm"), fflush(stdout);
}
