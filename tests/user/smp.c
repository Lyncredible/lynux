// Multiprocessor: CPUs reported consistently, threads spread over them,
// affinity pins, contended futexes and atomics stay correct, and TLB
// shootdown: once mprotect/munmap returns, no other CPU still writes
// through a stale mapping. Run with argv[1] = expected CPU count.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); exit(1); } } while (0)

static int ncpu;

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

// ---- spread: busy threads end up on several CPUs at once
static atomic_int go, seen_mask;
static void *spin(void *a) {
    (void)a;
    while (!atomic_load(&go))
        ;
    double end = now() + 0.4;
    while (now() < end)
        atomic_fetch_or(&seen_mask, 1 << sched_getcpu());
    return NULL;
}

static void spread(void) {
    pthread_t th[8];
    int n = ncpu < 8 ? ncpu : 8;
    for (int i = 0; i < n; i++)
        CHECK(pthread_create(&th[i], NULL, spin, NULL) == 0);
    atomic_store(&go, 1);
    for (int i = 0; i < n; i++)
        pthread_join(th[i], NULL);
    int m = atomic_load(&seen_mask);
    CHECK(__builtin_popcount(m) >= 2);
    CHECK(m < (1 << ncpu));
    printf("spread ok\n");
}

// ---- affinity
static void affinity(void) {
    cpu_set_t s;
    CHECK(sched_getaffinity(0, sizeof s, &s) == 0);
    CHECK(CPU_COUNT(&s) == ncpu);
    for (int c = 0; c < ncpu && c < 4; c++) {
        CPU_ZERO(&s);
        CPU_SET(c, &s);
        CHECK(sched_setaffinity(0, sizeof s, &s) == 0);
        for (int i = 0; i < 2000; i++) {
            CHECK(sched_getcpu() == c);
            if (i % 100 == 0)
                sched_yield();
        }
        CHECK(sched_getaffinity(0, sizeof s, &s) == 0);
        CHECK(CPU_COUNT(&s) == 1 && CPU_ISSET(c, &s));
    }
    // A child inherits the mask.
    pid_t p = fork();
    if (p == 0) {
        cpu_set_t t;
        sched_getaffinity(0, sizeof t, &t);
        _exit(CPU_COUNT(&t) == 1 && CPU_ISSET((ncpu < 4 ? ncpu : 4) - 1, &t) ? 0 : 1);
    }
    int st;
    CHECK(waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    CPU_ZERO(&s);
    CHECK(sched_setaffinity(0, sizeof s, &s) == -1 && errno == EINVAL);
    for (int c = 0; c < ncpu; c++)
        CPU_SET(c, &s);
    CHECK(sched_setaffinity(0, sizeof s, &s) == 0);
    printf("affinity ok\n");
}

// ---- contention
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static long counter;
static atomic_long acounter;
#define ITERS 200000
static void *bump(void *a) {
    (void)a;
    for (int i = 0; i < ITERS; i++) {
        pthread_mutex_lock(&mu);
        counter++;
        pthread_mutex_unlock(&mu);
        atomic_fetch_add(&acounter, 1);
    }
    return NULL;
}

static void contention(void) {
    pthread_t th[8];
    int n = ncpu * 2 < 8 ? ncpu * 2 : 8;
    for (int i = 0; i < n; i++)
        CHECK(pthread_create(&th[i], NULL, bump, NULL) == 0);
    for (int i = 0; i < n; i++)
        pthread_join(th[i], NULL);
    CHECK(counter == (long)n * ITERS);
    CHECK(atomic_load(&acounter) == (long)n * ITERS);
    printf("contention ok\n");
}

// ---- TLB shootdown
static volatile long *page;
static atomic_int writing, faulted, stop;
static __thread sigjmp_buf jb;

static void segv(int sig) {
    (void)sig;
    siglongjmp(jb, 1);
}

static void *writer(void *a) {
    (void)a;
    if (sigsetjmp(jb, 1)) {
        atomic_store(&faulted, 1);
        return NULL;
    }
    long i = 0;
    while (!atomic_load(&stop)) {
        page[0] = ++i;
        atomic_store(&writing, 1);
    }
    return NULL;
}

static void shootdown(void) {
    struct sigaction sa = {.sa_handler = segv};
    sigaction(SIGSEGV, &sa, NULL);
    for (int round = 0; round < 20; round++) {
        page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        CHECK(page != MAP_FAILED);
        atomic_store(&writing, 0);
        atomic_store(&faulted, 0);
        atomic_store(&stop, 0);
        pthread_t th;
        CHECK(pthread_create(&th, NULL, writer, NULL) == 0);
        while (!atomic_load(&writing))
            ;
        // Spin a little so the writer is surely running on its CPU.
        double t = now() + 0.005;
        while (now() < t)
            ;
        CHECK(mprotect((void *)page, 4096, PROT_READ) == 0);
        long v1 = page[0];
        t = now() + 0.02;
        while (now() < t)
            ;
        long v2 = page[0];
        CHECK(v1 == v2);
        pthread_join(th, NULL);
        CHECK(atomic_load(&faulted));
        CHECK(munmap((void *)page, 4096) == 0);
    }
    signal(SIGSEGV, SIG_DFL);
    printf("shootdown ok\n");
}

// ---- many processes at once
static void forks(void) {
    pid_t ps[32];
    for (int i = 0; i < 32; i++) {
        ps[i] = fork();
        CHECK(ps[i] >= 0);
        if (ps[i] == 0) {
            volatile long x = 0;
            for (long j = 0; j < 2000000; j++)
                x += j;
            _exit(i);
        }
    }
    for (int i = 0; i < 32; i++) {
        int st;
        CHECK(waitpid(ps[i], &st, 0) == ps[i]);
        CHECK(WIFEXITED(st) && WEXITSTATUS(st) == i);
    }
    printf("forks ok\n");
}

int main(int argc, char **argv) {
    ncpu = argc > 1 ? atoi(argv[1]) : 2;
    mkdir("/proc", 0755);
    mkdir("/sys", 0755);
    mount("proc", "/proc", "proc", 0, NULL);
    mount("sysfs", "/sys", "sysfs", 0, NULL);
    CHECK(sysconf(_SC_NPROCESSORS_ONLN) == ncpu);
    CHECK(sysconf(_SC_NPROCESSORS_CONF) == ncpu);
    FILE *f = fopen("/proc/cpuinfo", "r");
    CHECK(f);
    char line[256];
    int procs = 0;
    while (fgets(line, sizeof line, f))
        procs += strncmp(line, "processor", 9) == 0;
    fclose(f);
    CHECK(procs == ncpu);
    printf("cpus ok\n");
    spread();
    affinity();
    contention();
    shootdown();
    forks();
    printf("TEST PASS smp\n");
    return 0;
}
