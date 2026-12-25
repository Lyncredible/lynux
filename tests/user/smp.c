// Multiprocessor: CPUs reported consistently, threads spread over them,
// affinity pins, contended futexes and atomics stay correct, and TLB
// shootdown: once mprotect/munmap returns, no other CPU still writes
// through a stale mapping; another thread's affinity change has moved it
// off an excluded CPU by the time it returns; threads faulting at once
// produce one core dump. Run with argv[1] = expected CPU count.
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
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <linux/futex.h>
#include <sys/syscall.h>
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

// ---- remote affinity: the setter returns once the target is off CPU 1
static atomic_int round_go, round_ready, round_cpu, target_tid;
static void *pinned(void *a) {
    (void)a;
    atomic_store(&target_tid, syscall(SYS_gettid));
    for (int r = 1; r <= 50; r++) {
        cpu_set_t s;
        CPU_ZERO(&s);
        CPU_SET(1, &s);
        CHECK(sched_setaffinity(0, sizeof s, &s) == 0);
        CHECK(sched_getcpu() == 1);
        atomic_store(&round_ready, r);
        while (atomic_load(&round_go) != r)
            ;
        atomic_store(&round_cpu, sched_getcpu() + 1);
    }
    return NULL;
}

static void remote_affinity(void) {
    pthread_t th;
    CHECK(pthread_create(&th, NULL, pinned, NULL) == 0);
    for (int r = 1; r <= 50; r++) {
        while (atomic_load(&round_ready) != r)
            ;
        cpu_set_t s;
        CPU_ZERO(&s);
        CPU_SET(0, &s);
        CHECK(sched_setaffinity(atomic_load(&target_tid), sizeof s, &s) == 0);
        atomic_store(&round_cpu, 0);
        atomic_store(&round_go, r);
        while (atomic_load(&round_cpu) == 0)
            ;
        if (atomic_load(&round_cpu) != 1) printf("round %d: on cpu %d\n", r, round_cpu - 1);
        CHECK(atomic_load(&round_cpu) == 1);
    }
    pthread_join(th, NULL);
    printf("remote affinity ok\n");
}

// ---- threads on different CPUs faulting at once: one dumps, all die
static pthread_barrier_t fault_bar;
static void *fault_now(void *a) {
    cpu_set_t s;
    CPU_ZERO(&s);
    CPU_SET((long)a % ncpu, &s);
    sched_setaffinity(0, sizeof s, &s);
    pthread_barrier_wait(&fault_bar);
    *(volatile int *)0 = 1;
    return NULL;
}

static void corerace(void) {
    mkdir("/cores", 0755);
    CHECK(chdir("/cores") == 0);
    for (int r = 0; r < 20; r++) {
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (pid == 0) {
            struct rlimit rl = {RLIM_INFINITY, RLIM_INFINITY};
            setrlimit(RLIMIT_CORE, &rl);
            int n = ncpu < 4 ? ncpu : 4;
            pthread_barrier_init(&fault_bar, NULL, n);
            pthread_t th[4];
            for (long i = 1; i < n; i++)
                pthread_create(&th[i], NULL, fault_now, (void *)i);
            fault_now(0);
        }
        int st = 0;
        double end = now() + 10;
        pid_t w;
        while ((w = waitpid(pid, &st, WNOHANG)) == 0 && now() < end)
            usleep(1000);
        if (w == 0) {
            printf("round %d: dumping process hung\n", r);
            kill(pid, SIGKILL);
        }
        CHECK(w == pid);
        CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV && WCOREDUMP(st));
    }
    CHECK(chdir("/") == 0);
    printf("corerace ok\n");
}

// ---- poll ping-pong across CPUs while unrelated pipes keep waking every
// poller: no wakeup is lost (each round trip must complete)
static int pp[4][2][2];
static atomic_int noise_stop;
static void *pong(void *a) {
    long i = (long)a;
    char c;
    for (int r = 0; r < 3000; r++) {
        struct pollfd p = {pp[i][0][0], POLLIN, 0};
        CHECK(poll(&p, 1, -1) == 1);
        CHECK(read(pp[i][0][0], &c, 1) == 1 && write(pp[i][1][1], &c, 1) == 1);
    }
    return NULL;
}
static void *noise(void *a) {
    int *fd = a;
    char c = 0;
    while (!atomic_load(&noise_stop)) {
        CHECK(write(fd[1], &c, 1) == 1 && read(fd[0], &c, 1) == 1);
    }
    return NULL;
}
static void pollwake(void) {
    pthread_t th[4], nz[2];
    int nfd[2][2];
    for (int i = 0; i < 2; i++) {
        CHECK(pipe(nfd[i]) == 0);
        CHECK(pthread_create(&nz[i], NULL, noise, nfd[i]) == 0);
    }
    for (long i = 0; i < 4; i++) {
        CHECK(pipe(pp[i][0]) == 0 && pipe(pp[i][1]) == 0);
        CHECK(pthread_create(&th[i], NULL, pong, (void *)i) == 0);
    }
    char c = 'x';
    for (int r = 0; r < 3000; r++) {
        for (int i = 0; i < 4; i++)
            CHECK(write(pp[i][0][1], &c, 1) == 1);
        for (int i = 0; i < 4; i++) {
            struct pollfd p = {pp[i][1][0], POLLIN, 0};
            CHECK(poll(&p, 1, -1) == 1);
            CHECK(read(pp[i][1][0], &c, 1) == 1);
        }
    }
    for (int i = 0; i < 4; i++)
        pthread_join(th[i], NULL);
    atomic_store(&noise_stop, 1);
    for (int i = 0; i < 2; i++)
        pthread_join(nz[i], NULL);
    printf("pollwake ok\n");
}

// ---- many processes at once
// Both ends of a unix socketpair polled at once on two CPUs while bytes
// flow both ways (poll once held its queue's lock while taking the peer's:
// an ABBA deadlock between the ends).
static int up[2];
static atomic_int up_stop;
static void *unix_end(void *a) {
    int fd = up[(long)a];
    char b[64];
    while (!atomic_load(&up_stop)) {
        struct pollfd p = {fd, POLLIN | POLLOUT, 0};
        poll(&p, 1, 0);
        if (p.revents & POLLOUT) write(fd, b, sizeof b);
        if (p.revents & POLLIN) read(fd, b, sizeof b);
    }
    return 0;
}

// ---- futexfifo: a wake goes to a waiter queued before it (not to one
// arriving after), and only to waiters whose bitset matches.
static _Atomic unsigned fword;
static atomic_int fdone[2], ftid[2];
struct fw { int i; unsigned bits; };
static long futex(void *a, int op, unsigned v, struct timespec *t, unsigned v3) {
    return syscall(SYS_futex, a, op, v, t, NULL, v3);
}
static void *fwaiter(void *a) {
    struct fw *w = a;
    atomic_store(&ftid[w->i], gettid());
    long r = futex(&fword, FUTEX_WAIT_BITSET_PRIVATE, 0, NULL, w->bits);
    atomic_store(&fdone[w->i], r == 0 ? 1 : -1);
    return NULL;
}
static void waitdone(int i) {
    for (int n = 0; n < 2000 && !atomic_load(&fdone[i]); n++)
        usleep(5000);
    CHECK(atomic_load(&fdone[i]) == 1);
}
// Waiter i sleeps; on a busy host it can take a second to even start.
static void waitasleep(int i) {
    char p[64], state = 0;
    for (int n = 0; n < 2000 && state != 'S'; n++) {
        usleep(5000);
        snprintf(p, sizeof p, "/proc/self/task/%d/stat", atomic_load(&ftid[i]));
        FILE *f = fopen(p, "r");
        if (f) {
            if (fscanf(f, "%*d (%*[^)]) %c", &state) != 1) state = 0;
            fclose(f);
        }
    }
    CHECK(state == 'S');
}
static void futexfifo(void) {
    cpu_set_t one, all;
    CHECK(sched_getaffinity(0, sizeof all, &all) == 0);
    CPU_ZERO(&one);
    CPU_SET(0, &one);
    // One CPU: the waiter can't run between our wake and our wait.
    CHECK(sched_setaffinity(0, sizeof one, &one) == 0);
    pthread_t t[2];
    struct fw w[2] = {{0, 1}, {1, 2}};
    CHECK(pthread_create(&t[0], NULL, fwaiter, &w[0]) == 0);
    waitasleep(0);
    CHECK(futex(&fword, FUTEX_WAKE_PRIVATE, 1, NULL, 0) == 1);
    struct timespec to = {0, 100000000};
    CHECK(futex(&fword, FUTEX_WAIT_PRIVATE, 0, &to, 0) == -1 && errno == ETIMEDOUT);
    waitdone(0);
    pthread_join(t[0], NULL);
    atomic_store(&fdone[0], 0);
    atomic_store(&ftid[0], 0);
    CHECK(pthread_create(&t[0], NULL, fwaiter, &w[0]) == 0);
    CHECK(pthread_create(&t[1], NULL, fwaiter, &w[1]) == 0);
    waitasleep(0);
    waitasleep(1);
    CHECK(futex(&fword, FUTEX_WAKE_BITSET_PRIVATE, 1, NULL, 2) == 1);
    waitdone(1);
    CHECK(atomic_load(&fdone[0]) == 0);
    CHECK(futex(&fword, FUTEX_WAKE_BITSET_PRIVATE, 1, NULL, 1) == 1);
    waitdone(0);
    pthread_join(t[0], NULL);
    pthread_join(t[1], NULL);
    CHECK(sched_setaffinity(0, sizeof all, &all) == 0);
    printf("futexfifo ok\n");
}

// A task bound to another CPU runs as soon as it is woken, not at that
// CPU's next tick (1 ms): the best of 100 batches, for busy hosts.
static void pinnedwake(void) {
    int cpu = ncpu - 1, a[2], b[2];
    cpu_set_t all, s;
    char x = 0;
    CHECK(sched_getaffinity(0, sizeof all, &all) == 0);
    CHECK(pipe(a) == 0 && pipe(b) == 0);
    pid_t p = fork();
    if (p == 0) {
        CPU_ZERO(&s);
        CPU_SET(cpu, &s);
        // Not bound: no answers, and the parent's read fails.
        if (sched_setaffinity(0, sizeof s, &s)) _exit(1);
        close(a[1]);
        while (read(a[0], &x, 1) == 1) write(b[1], &x, 1);
        _exit(0);
    }
    CPU_ZERO(&s);
    CPU_SET(0, &s);
    CHECK(sched_setaffinity(0, sizeof s, &s) == 0);
    close(a[0]), close(b[1]);
    long best = 1L << 60;
    for (int i = 0; i < 100; i++) {
        struct timespec t, e;
        clock_gettime(CLOCK_MONOTONIC, &t);
        for (int j = 0; j < 5; j++) CHECK(write(a[1], &x, 1) == 1 && read(b[0], &x, 1) == 1);
        clock_gettime(CLOCK_MONOTONIC, &e);
        long ns = ((e.tv_sec - t.tv_sec) * 1000000000L + e.tv_nsec - t.tv_nsec) / 5;
        if (ns < best) best = ns;
    }
    close(a[1]), close(b[0]);
    CHECK(waitpid(p, NULL, 0) == p);
    CHECK(sched_setaffinity(0, sizeof all, &all) == 0);
    if (best >= 500000) printf("pinnedwake: %ld ns a round trip\n", best);
    CHECK(best < 500000);
    printf("pinnedwake ok\n");
}

static void unixpoll(void) {
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, up) == 0);
    pthread_t t[2];
    for (long i = 0; i < 2; i++) pthread_create(&t[i], 0, unix_end, (void *)i);
    usleep(1500 * 1000);
    atomic_store(&up_stop, 1);
    for (int i = 0; i < 2; i++) pthread_join(t[i], 0);
    close(up[0]), close(up[1]);
    printf("unixpoll ok\n");
}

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
    // The /sys mounted at boot lists every CPU.
    char want[32], got[32] = {0};
    snprintf(want, sizeof want, "0-%d\n", ncpu - 1);
    FILE *on = fopen("/sys/devices/system/cpu/online", "r");
    CHECK(on && fgets(got, sizeof got, on));
    fclose(on);
    CHECK(strcmp(got, want) == 0);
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
    remote_affinity();
    corerace();
    pollwake();
    unixpoll();
    futexfifo();
    pinnedwake();
    printf("TEST PASS smp\n");
    return 0;
}
