// CPU time as clocks, getrusage, times, /proc and timers tell it: exact, not
// in ticks. A busy host may hold it up now and then: single misses are let pass.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/times.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
typedef long long ll;
static ll ns(clockid_t c) { struct timespec t; clock_gettime(c, &t); return t.tv_sec * 1000000000ll + t.tv_nsec; }
static ll ru(int w) { struct rusage r; getrusage(w, &r); return (r.ru_utime.tv_sec + r.ru_stime.tv_sec) * 1000000ll + r.ru_utime.tv_usec + r.ru_stime.tv_usec; }
static void burn(ll n) { ll e = ns(CLOCK_THREAD_CPUTIME_ID) + n; while (ns(CLOCK_THREAD_CPUTIME_ID) < e) for (volatile int i = 0; i < 100; i++); }
static void wall(ll n) { ll e = ns(CLOCK_MONOTONIC) + n; while (ns(CLOCK_MONOTONIC) < e) for (volatile int i = 0; i < 100; i++); }
static int near(ll v, ll want, ll off) { return v >= want - off && v <= want + off; }
static volatile ll fired; static volatile int fires;
static void h(int s) { if (!fires++) fired = ns(CLOCK_PROCESS_CPUTIME_ID); }
static void *th(void *a) { wall(30000000); *(ll *)a = ns(CLOCK_THREAD_CPUTIME_ID); return 0; }
static volatile int stop;
static void *yields(void *a) { struct timespec t = {0, 20000}; for (int i = 0; !stop; i++) i & 7 ? sched_yield() : nanosleep(&t, 0); return 0; }
static void *quick(void *a) { return 0; }
static void *starts(void *a) { pthread_t t; while (!stop) if (!pthread_create(&t, 0, quick, 0)) pthread_join(t, 0); return 0; }
int main() {
    mkdir("/proc", 0755), mount("proc", "/proc", "proc", 0, 0);
    if (fork()) { while (wait(0) > 0); return 0; }
    puts("case: short runs");
    ll p0 = ns(CLOCK_PROCESS_CPUTIME_ID), t0 = ns(CLOCK_THREAD_CPUTIME_ID), r0 = ru(RUSAGE_SELF), q0 = ru(RUSAGE_THREAD), w = 0;
    struct tms m0, m1; times(&m0);
    for (int i = 0; i < 60; i++) { ll a = ns(CLOCK_MONOTONIC); wall(1500000); w += ns(CLOCK_MONOTONIC) - a; usleep(3000); }
    ll p = ns(CLOCK_PROCESS_CPUTIME_ID) - p0, t = ns(CLOCK_THREAD_CPUTIME_ID) - t0, r = ru(RUSAGE_SELF) - r0, q = ru(RUSAGE_THREAD) - q0; times(&m1);
    printf("  process clock %d, thread clock %d, getrusage %d %d, times %d\n", near(p, w, 25000000), near(t, w, 25000000), near(r * 1000, w, 25000000), near(q * 1000, w, 25000000), near((m1.tms_utime + m1.tms_stime - m0.tms_utime - m0.tms_stime) * 10000000ll, w, 40000000));
    puts("case: the clock moves");
    int same = 0; ll last = ns(CLOCK_PROCESS_CPUTIME_ID), big = 0;
    for (int i = 0; i < 20000; i++) { ll n = ns(CLOCK_PROCESS_CPUTIME_ID); same += n == last; if (n < last) puts("  back"); big += n - last > 3000000; last = n; }
    printf("  the same twice %d, at most 3 ms on %d\n", same > 20, big < 6);
    last = ru(RUSAGE_SELF); int moved = 0;
    for (int i = 0; i < 10; i++) { burn(500000); ll n = ru(RUSAGE_SELF); moved += n - last >= 400 && n - last < 6000; last = n; }
    printf("  getrusage each 0.5 ms %d\n", moved >= 6);
    puts("case: it sleeps");
    int few = 0;
    for (int i = 0; i < 5; i++) last = ns(CLOCK_PROCESS_CPUTIME_ID), usleep(50000), few += ns(CLOCK_PROCESS_CPUTIME_ID) - last < 1000000;
    printf("  less than 1 ms %d\n", few >= 3);
    puts("case: two threads");
    pthread_t a, b; ll x = 0, y = 0; int all = 0, ok2 = 0;
    for (int i = 0; i < 5; i++) {
        t0 = ns(CLOCK_THREAD_CPUTIME_ID), p0 = ns(CLOCK_PROCESS_CPUTIME_ID), r0 = ru(RUSAGE_SELF);
        pthread_create(&a, 0, th, &x), pthread_create(&b, 0, th, &y), pthread_join(a, 0), pthread_join(b, 0);
        p = ns(CLOCK_PROCESS_CPUTIME_ID) - p0, r = ru(RUSAGE_SELF) - r0;
        // Theirs and the first's, and what they took to end.
        x += y + ns(CLOCK_THREAD_CPUTIME_ID) - t0;
        all += p > x - 200000 && p < x + 15000000, ok2 += r * 1000 > x - 200000 && r * 1000 < x + 15000000;
    }
    printf("  the process's is theirs %d, getrusage %d\n", all >= 3, ok2 >= 3);
    puts("case: read while threads switch, start and end");
    pthread_t ts[3]; int back = 0, back2 = 0; ll c0 = 0, u0 = 0, end = ns(CLOCK_MONOTONIC) + 1000000000;
    for (int i = 0; i < 3; i++) pthread_create(&ts[i], 0, i < 2 ? yields : starts, 0);
    while (ns(CLOCK_MONOTONIC) < end) {
        ll n = ns(CLOCK_PROCESS_CPUTIME_ID), m = ru(RUSAGE_SELF);
        back += n < c0, back2 += m < u0, c0 = n, u0 = m;
    }
    stop = 1; for (int i = 0; i < 3; i++) pthread_join(ts[i], 0);
    printf("  the clock went back %d times, getrusage %d\n", back, back2);
    puts("case: a child");
    struct rusage u; ll before, c; int ok3 = 0, ok4 = 0;
    for (int i = 0; i < 5; i++) {
        before = ru(RUSAGE_CHILDREN);
        int k = fork(); if (!k) burn(7300000), _exit(0);
        wait4(k, 0, 0, &u);
        c = (u.ru_utime.tv_sec + u.ru_stime.tv_sec) * 1000000ll + u.ru_utime.tv_usec + u.ru_stime.tv_usec;
        ok3 += (c >= 7300 && c < 9900), ok4 += near(ru(RUSAGE_CHILDREN) - before, c, 2);
    }
    printf("  wait4 %d, children %d\n", ok3 >= 3, ok4 == 5);
    puts("case: a timer on the process's clock");
    signal(SIGUSR1, h);
    int early = 0, late = 0;
    for (int i = 0; i < 20; i++) {
        struct sigevent se = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1}; timer_t id; timer_create(CLOCK_PROCESS_CPUTIME_ID, &se, &id);
        struct itimerspec it = {.it_value = {0, 5300000}}, o; fires = 0; ll s = ns(CLOCK_PROCESS_CPUTIME_ID); timer_settime(id, 0, &it, 0);
        while (!fires && ns(CLOCK_PROCESS_CPUTIME_ID) - s < 60000000) for (volatile int j = 0; j < 100; j++);
        ll d = fired - s; early += d < 5300000, late += d > 5300000 + 10500000, timer_delete(id);
    }
    printf("  early %d, over a tick late %d\n", early, late > 6);
    puts("case: /proc");
    char f[4000]; ll ut, st, rt = 0;
    burn(20000000);
    FILE *g = fopen("/proc/self/stat", "r"); fgets(f, sizeof f, g), fclose(g);
    sscanf(strrchr(f, ')') + 2, "%*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %lld %lld", &ut, &st);
    g = fopen("/proc/self/schedstat", "r"); fscanf(g, "%lld", &rt), fclose(g);
    printf("  stat like getrusage %d, schedstat like the thread's clock %d\n", near((ut + st) * 10000, ru(RUSAGE_SELF), 21000), near(rt, ns(CLOCK_THREAD_CPUTIME_ID), 11000000));
    struct rusage v; getrusage(RUSAGE_SELF, &v);
    burn(200000000); struct rusage z; getrusage(RUSAGE_SELF, &z);
    printf("  a busy program's time grows as its clock does %d\n", near(ru(RUSAGE_SELF) * 1000, ns(CLOCK_PROCESS_CPUTIME_ID), 1000000));
    puts("TEST PASS cpuexact"), fflush(stdout);
}
