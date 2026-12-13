// futex2: futex_wake, futex_wait, futex_requeue and futex_waitv.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c,e) CHECK((c) == -1 && errno == (e))

struct wv { uint64_t val, uaddr; uint32_t flags, res; };
#define U32 FUTEX2_SIZE_U32
#define PV (FUTEX2_SIZE_U32 | FUTEX2_PRIVATE)
#define ALL 0xffffffffL

static long fwake(void *a, long mask, int nr, unsigned f) { return syscall(454, a, mask, nr, f); }
static long fwait(void *a, long val, long mask, unsigned f, void *t, int clk) { return syscall(455, a, val, mask, f, t, clk); }
static long fwaitv(struct wv *v, unsigned n, unsigned f, void *t, int clk) { return syscall(449, v, n, f, t, clk); }
static long frequeue(struct wv *v, unsigned f, int nw, int nr) { return syscall(456, v, f, nw, nr); }

static uint32_t w[16] __attribute__((aligned(8)));
static volatile long res;
static volatile int rerr;

static void *waitv_thread(void *arg) {
    res = fwaitv(arg, 2, 0, 0, 0);
    rerr = errno;
    return 0;
}

static void *wait_thread(void *arg) {
    res = fwait(arg, 0, ALL, PV, 0, 0);
    rerr = errno;
    return 0;
}

static void settle(void) { usleep(100000); }
static void on(int s) { (void)s; }

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);
    struct timespec z = {0, 0}, bad = {0, 2000000000};

    // futex_wake: 32-bit only, known flags, a nonzero 32-bit mask.
    ERR(fwake(w, ALL, 1, FUTEX2_SIZE_U8), EINVAL);
    ERR(fwake(w, ALL, 1, FUTEX2_SIZE_U16), EINVAL);
    ERR(fwake(w, ALL, 1, FUTEX2_SIZE_U64), EINVAL);
    ERR(fwake(w, ALL, 1, U32 | 0x10), EINVAL);
    ERR(fwake(w, ALL, 1, U32 | 0x100), EINVAL);
    ERR(fwake(w, 0, 1, U32), EINVAL);
    ERR(fwake(w, -1L, 1, U32), EINVAL);
    ERR(fwake(w, 1L << 32, 1, U32), EINVAL);
    ERR(fwake((char *)w + 1, ALL, 1, U32), EINVAL);
    ERR(fwake((void *)8, ALL, 1, U32), EFAULT);
    CHECK(fwake((void *)8, ALL, 1, PV) == 0);
    CHECK(fwake(w, ALL, -1, U32) == 0);
    CHECK(fwake(w, ALL, 1, U32 | 0x08) == 0);
    // NUMA: a node id follows the value; -1 is filled in.
    w[5] = 1;
    ERR(fwake(w + 4, ALL, 1, U32 | FUTEX2_NUMA), EINVAL);
    w[5] = -1;
    CHECK(fwake(w + 4, ALL, 1, U32 | FUTEX2_NUMA) == 0 && w[5] == 0);
    ERR(fwake(w + 5, ALL, 1, U32 | FUTEX2_NUMA), EINVAL);
    puts("wake ok");

    // futex_wait: absolute timeouts on two clocks, checked only if given.
    ERR(fwait(w, 1, ALL, U32, 0, 0), EAGAIN);
    ERR(fwait(w, 1L << 32, ALL, U32, 0, 0), EINVAL);
    ERR(fwait(w, 0, 0, U32, 0, 0), EINVAL);
    ERR(fwait(w, 0, ALL, U32, &z, CLOCK_MONOTONIC), ETIMEDOUT);
    ERR(fwait(w, 0, ALL, U32, &z, CLOCK_REALTIME), ETIMEDOUT);
    ERR(fwait(w, 0, ALL, U32, &z, CLOCK_BOOTTIME), EINVAL);
    ERR(fwait(w, 1, ALL, U32, 0, 99), EAGAIN);
    ERR(fwait(w, 0, ALL, U32, &bad, CLOCK_MONOTONIC), EINVAL);
    ERR(fwait(w, 0, ALL, U32, (void *)8, CLOCK_MONOTONIC), EFAULT);
    ERR(fwait(w, 0, ALL, FUTEX2_SIZE_U8, &z, CLOCK_MONOTONIC), EINVAL);
    w[7] = 3;
    ERR(fwait(w + 6, 1, ALL, U32 | FUTEX2_NUMA, 0, 0), EINVAL);
    w[7] = 0;
    ERR(fwait(w + 6, 1, ALL, U32 | FUTEX2_NUMA, 0, 0), EAGAIN);
    // A zero count wakes nobody; masks select waiters.
    pthread_t t;
    CHECK(pthread_create(&t, 0, wait_thread, w + 8) == 0);
    settle();
    CHECK(fwake(w + 8, ALL, 0, PV) == 0);
    CHECK(fwake(w + 8, 0, 1, PV) == -1);
    CHECK(fwake(w + 8, 1, 1, PV) == 1);
    CHECK(pthread_join(t, 0) == 0 && res == 0);
    // Interrupted waits restart under SA_RESTART.
    struct sigaction sa = {0};
    sa.sa_handler = on;
    sa.sa_flags = SA_RESTART;
    CHECK(sigaction(SIGUSR1, &sa, 0) == 0);
    res = 99;
    CHECK(pthread_create(&t, 0, wait_thread, w + 8) == 0);
    settle();
    CHECK(pthread_kill(t, SIGUSR1) == 0);
    settle();
    CHECK(res == 99);
    CHECK(fwake(w + 8, ALL, 1, PV) == 1);
    CHECK(pthread_join(t, 0) == 0 && res == 0);
    puts("wait ok");

    // futex_waitv: argument checks, then the index of the futex woken.
    struct wv v[3] = {{0, (uint64_t)w, U32, 0}, {0, (uint64_t)(w + 1), PV, 0}, {1, (uint64_t)(w + 2), U32, 0}};
    ERR(fwaitv(v, 2, 0, &z, CLOCK_MONOTONIC), ETIMEDOUT);
    ERR(fwaitv(v, 3, 0, &z, CLOCK_MONOTONIC), EAGAIN);
    ERR(fwaitv(v, 2, 1, &z, CLOCK_MONOTONIC), EINVAL);
    ERR(fwaitv(v, 0, 0, &z, CLOCK_MONOTONIC), EINVAL);
    ERR(fwaitv(v, 129, 0, &z, CLOCK_MONOTONIC), EINVAL);
    ERR(fwaitv(0, 1, 0, &z, CLOCK_MONOTONIC), EINVAL);
    ERR(fwaitv((void *)8, 1, 0, &z, CLOCK_MONOTONIC), EFAULT);
    ERR(fwaitv(v, 1, 0, &z, 99), EINVAL);
    ERR(fwaitv(v + 2, 1, 0, 0, 99), EAGAIN);
    v[0].res = 1;
    ERR(fwaitv(v, 1, 0, &z, CLOCK_MONOTONIC), EINVAL);
    v[0].res = 0;
    v[0].flags = FUTEX2_SIZE_U8;
    ERR(fwaitv(v, 1, 0, &z, CLOCK_MONOTONIC), EINVAL);
    v[0].flags = U32 | 0x10;
    ERR(fwaitv(v, 1, 0, &z, CLOCK_MONOTONIC), EINVAL);
    v[0].flags = U32;
    v[0].val = 1ULL << 32;
    ERR(fwaitv(v, 1, 0, &z, CLOCK_MONOTONIC), EINVAL);
    v[0].val = 0;
    v[0].uaddr = (uint64_t)w + 1;
    ERR(fwaitv(v, 1, 0, &z, CLOCK_MONOTONIC), EINVAL);
    v[0].uaddr = 8;
    ERR(fwaitv(v, 1, 0, &z, CLOCK_MONOTONIC), EFAULT);

    struct wv vw[2] = {{0, (uint64_t)(w + 9), PV, 0}, {0, (uint64_t)(w + 10), PV, 0}};
    CHECK(pthread_create(&t, 0, waitv_thread, vw) == 0);
    settle();
    CHECK(fwake(w + 10, ALL, 1, PV) == 1);
    CHECK(pthread_join(t, 0) == 0 && res == 1);
    CHECK(pthread_create(&t, 0, waitv_thread, vw) == 0);
    settle();
    CHECK(syscall(SYS_futex, w + 9, FUTEX_WAKE_BITSET_PRIVATE, 1, 0, 0, 1) == 1);
    CHECK(pthread_join(t, 0) == 0 && res == 0);
    // The same futex twice: both entries are woken, the last reported.
    struct wv dup[2] = {{0, (uint64_t)(w + 9), PV, 0}, {0, (uint64_t)(w + 9), PV, 0}};
    CHECK(pthread_create(&t, 0, waitv_thread, dup) == 0);
    settle();
    CHECK(fwake(w + 9, ALL, 5, PV) == 2);
    CHECK(pthread_join(t, 0) == 0 && res == 1);
    puts("waitv ok");

    // futex_requeue compares the first futex's value; both must agree on
    // being private.
    struct wv a[2] = {{0, (uint64_t)w, U32, 0}, {0, (uint64_t)(w + 1), U32, 0}};
    struct wv b[2] = {{0, (uint64_t)(w + 11), PV, 0}, {7, (uint64_t)(w + 12), PV, 0}};
    struct wv c[2] = {{0, (uint64_t)w, U32, 0}, {0, (uint64_t)(w + 1), PV, 0}};
    struct wv d[2] = {{5, (uint64_t)w, PV, 0}, {0, (uint64_t)(w + 1), PV, 0}};
    CHECK(frequeue(a, 0, 1, 1) == 0);
    ERR(frequeue(a, 1, 1, 1), EINVAL);
    ERR(frequeue(c, 0, 1, 1), EINVAL);
    ERR(frequeue(d, 0, 1, 1), EAGAIN);
    ERR(frequeue(b, 0, -1, 1), EINVAL);
    ERR(frequeue(b, 0, 1, -1), EINVAL);
    ERR(frequeue(0, 0, 1, 1), EINVAL);
    CHECK(pthread_create(&t, 0, wait_thread, w + 11) == 0);
    settle();
    CHECK(frequeue(b, 0, 0, 1) == 1);
    settle();
    CHECK(fwake(w + 11, ALL, 1, PV) == 0);
    CHECK(fwake(w + 12, ALL, 1, PV) == 1);
    CHECK(pthread_join(t, 0) == 0 && res == 0);
    puts("requeue ok");
    puts("TEST PASS futex2");
    return 0;
}
