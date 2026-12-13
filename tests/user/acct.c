// CPU-time accounting: times, getrusage, CPU clocks, wait4 rusage, /proc/PID/stat.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sched.h>
#include <sys/mman.h>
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

static void *yielder(void *a) {
    volatile int *stop = a;
    while (!*stop) sched_yield();
    return NULL;
}

static long status_field(const char *name) {
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    long v = -1;
    size_t n = strlen(name);
    while (f && fgets(line, sizeof line, f))
        if (!strncmp(line, name, n) && line[n] == ':') v = atol(line + n + 1);
    if (f) fclose(f);
    return v;
}

// Event counts: page faults, context switches (getrusage, wait4,
// /proc/self/stat, /proc/self/status, /proc/self/schedstat).
static void events(void) {
    struct rusage a, b;
    const int N = 64;
    CHECK(getrusage(RUSAGE_SELF, &a) == 0);
    char *m = mmap(NULL, N * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(m != MAP_FAILED);
    for (int i = 0; i < N; i++) m[i * 4096] = 1;
    CHECK(getrusage(RUSAGE_SELF, &b) == 0);
    CHECK(b.ru_minflt - a.ru_minflt >= N && b.ru_minflt - a.ru_minflt < N + 32);
    CHECK(b.ru_majflt == a.ru_majflt);
    munmap(m, N * 4096);
    // Sleeping is a voluntary switch.
    CHECK(getrusage(RUSAGE_THREAD, &a) == 0);
    for (int i = 0; i < 5; i++) usleep(1000);
    CHECK(getrusage(RUSAGE_THREAD, &b) == 0);
    CHECK(b.ru_nvcsw - a.ru_nvcsw >= 5);
    CHECK(status_field("voluntary_ctxt_switches") >= b.ru_nvcsw);
    // Yielding to a runnable thread on the same CPU is involuntary.
    cpu_set_t one;
    CPU_ZERO(&one);
    CPU_SET(0, &one);
    CHECK(sched_setaffinity(0, sizeof one, &one) == 0);
    volatile int stop = 0;
    pthread_t th;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setaffinity_np(&at, sizeof one, &one);
    CHECK(pthread_create(&th, &at, yielder, (void *)&stop) == 0);
    usleep(10000);
    CHECK(getrusage(RUSAGE_THREAD, &a) == 0);
    for (int i = 0; i < 20; i++) sched_yield();
    CHECK(getrusage(RUSAGE_THREAD, &b) == 0);
    stop = 1;
    pthread_join(th, NULL);
    CHECK(b.ru_nivcsw - a.ru_nivcsw >= 10);
    CHECK(status_field("nonvoluntary_ctxt_switches") >= b.ru_nivcsw);
    // A child's faults reach wait4 and RUSAGE_CHILDREN.
    struct rusage c0, c1, w;
    CHECK(getrusage(RUSAGE_CHILDREN, &c0) == 0);
    pid_t c = fork();
    if (c == 0) {
        char *q = mmap(NULL, 200 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        for (int i = 0; i < 200; i++) q[i * 4096] = 1;
        usleep(1000);
        _exit(0);
    }
    int st;
    CHECK(wait4(c, &st, 0, &w) == c);
    CHECK(w.ru_minflt >= 200 && w.ru_nvcsw >= 1);
    CHECK(getrusage(RUSAGE_CHILDREN, &c1) == 0);
    CHECK(c1.ru_minflt - c0.ru_minflt == w.ru_minflt);
    CHECK(c1.ru_nvcsw - c0.ru_nvcsw == w.ru_nvcsw);
    // /proc/self/stat minflt (10), cminflt (11), majflt (12), cmajflt (13).
    CHECK(getrusage(RUSAGE_SELF, &a) == 0);
    FILE *f = fopen("/proc/self/stat", "r");
    char buf[1024];
    CHECK(f && fgets(buf, sizeof buf, f));
    fclose(f);
    char *p = strrchr(buf, ')') + 4;
    unsigned long v[14] = {0};
    for (int i = 4; i <= 13; i++) v[i] = strtoul(p, &p, 10);
    CHECK(v[10] >= (unsigned long)a.ru_minflt && v[10] < (unsigned long)a.ru_minflt + 16);
    CHECK(v[11] == (unsigned long)c1.ru_minflt);
    CHECK(v[12] == (unsigned long)a.ru_majflt && v[13] == (unsigned long)c1.ru_majflt);
    // /proc/self/schedstat: ns on CPU, ns waiting, timeslices.
    unsigned long long r0, r1, d, n;
    f = fopen("/proc/self/schedstat", "r");
    CHECK(f && fscanf(f, "%llu %llu %llu", &r0, &d, &n) == 3);
    fclose(f);
    spin(0.05);
    f = fopen("/proc/self/schedstat", "r");
    CHECK(f && fscanf(f, "%llu %llu %llu", &r1, &d, &n) == 3);
    fclose(f);
    CHECK(r1 - r0 >= 40000000ULL && r1 - r0 < 200000000ULL && n > 0);
    CPU_ZERO(&one);
    for (int i = 0; i < CPU_SETSIZE; i++) CPU_SET(i, &one);
    sched_setaffinity(0, sizeof one, &one);
    puts("events ok");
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
    events();
    printf("TEST PASS acct\n");
    return 0;
}
