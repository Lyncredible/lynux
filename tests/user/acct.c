// CPU-time accounting: times, getrusage, CPU clocks, wait4 rusage, /proc/PID/stat.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/times.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); exit(1); } } while (0)

static double now(clockid_t c) {
    struct timespec t;
    clock_gettime(c, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void spin(double secs) {
    double t = now(CLOCK_MONOTONIC);
    volatile unsigned long x = 0;
    while (now(CLOCK_MONOTONIC) - t < secs) x++;
}

static double tv(struct timeval t) { return t.tv_sec + t.tv_usec / 1e6; }

static void *spin_thread(void *a) {
    (void)a;
    double t0 = now(CLOCK_THREAD_CPUTIME_ID);
    spin(0.2);
    double d = now(CLOCK_THREAD_CPUTIME_ID) - t0;
    return (void *)(long)(d > 0.15 && d < 0.4);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    long hz = sysconf(_SC_CLK_TCK);
    CHECK(hz == 100);
    // Busy time is user time; sleeping adds none.
    struct tms a, b;
    clock_t r0 = times(&a);
    double c0 = now(CLOCK_PROCESS_CPUTIME_ID);
    spin(0.3);
    usleep(300000);
    clock_t r1 = times(&b);
    double c1 = now(CLOCK_PROCESS_CPUTIME_ID);
    long du = b.tms_utime - a.tms_utime, ds = b.tms_stime - a.tms_stime;
    CHECK(r1 - r0 >= 55 && r1 - r0 <= 80);  // ~0.6 s elapsed
    CHECK(du + ds >= 22 && du + ds <= 45);  // ~0.3 s on CPU
    CHECK(c1 - c0 > 0.22 && c1 - c0 < 0.45);
    struct rusage ru;
    CHECK(getrusage(RUSAGE_SELF, &ru) == 0 && tv(ru.ru_utime) + tv(ru.ru_stime) >= 0.25);
    CHECK(ru.ru_maxrss > 100); // KiB
    // Per-thread clock.
    pthread_t th;
    void *ok;
    CHECK(pthread_create(&th, NULL, spin_thread, NULL) == 0 && pthread_join(th, &ok) == 0 && ok);
    // Children: wait4 rusage and RUSAGE_CHILDREN / tms_cutime.
    pid_t c = fork();
    if (c == 0) {
        spin(0.25);
        _exit(0);
    }
    int st;
    CHECK(wait4(c, &st, 0, &ru) == c);
    double cu = tv(ru.ru_utime) + tv(ru.ru_stime);
    CHECK(cu > 0.05 && cu < 0.5); // spin() is wall-clock: less CPU under host load
    struct rusage rc;
    CHECK(getrusage(RUSAGE_CHILDREN, &rc) == 0 && tv(rc.ru_utime) + tv(rc.ru_stime) >= cu - 0.01);
    struct tms t2;
    times(&t2);
    CHECK(t2.tms_cutime + t2.tms_cstime >= 18);
    // /proc/self/stat utime+stime (fields 14, 15) and starttime (22).
    FILE *f = fopen("/proc/self/stat", "r");
    CHECK(f);
    char buf[1024];
    CHECK(fgets(buf, sizeof buf, f));
    fclose(f);
    char *p = strrchr(buf, ')') + 2;
    unsigned long v[50] = {0};
    char state;
    sscanf(p, "%c", &state);
    p += 2;
    for (int i = 4; i <= 24; i++) v[i] = strtoul(p, &p, 10);
    CHECK(state == 'R');
    CHECK(v[14] + v[15] >= 45);  // 0.3 s + 0.2 s thread
    CHECK(v[16] + v[17] >= 18);  // children
    CHECK(v[23] > 0 && v[24] > 0); // vsize, rss
    // /proc/stat aggregate is monotonic and includes our time.
    f = fopen("/proc/stat", "r");
    CHECK(f && fgets(buf, sizeof buf, f));
    fclose(f);
    unsigned long us, ni, sy, id;
    CHECK(sscanf(buf, "cpu %lu %lu %lu %lu", &us, &ni, &sy, &id) == 4 && us + sy >= 70);
    // wait4 with a faulting rusage pointer: EFAULT, but the child is reaped
    // and its CPU time is added exactly once.
    struct rusage before, after;
    getrusage(RUSAGE_CHILDREN, &before);
    pid_t fk = fork();
    if (fk == 0) {
        spin(0.2);
        _exit(0);
    }
    int fst;
    CHECK(wait4(fk, &fst, 0, (struct rusage *)16) == -1 && errno == EFAULT);
    CHECK(wait4(fk, &fst, 0, NULL) == -1 && errno == ECHILD);
    getrusage(RUSAGE_CHILDREN, &after);
    double add = tv(after.ru_utime) + tv(after.ru_stime) - tv(before.ru_utime) - tv(before.ru_stime);
    CHECK(add > 0.1 && add < 0.35);
    printf("TEST PASS acct\n");
    return 0;
}
