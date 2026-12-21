// Priority-inheritance futexes: lock, trylock, unlock handoff, dead
// owners, timeouts and requeue onto a PI futex.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c,e) CHECK((c) == -1 && errno == (e))
#define WAITERS FUTEX_WAITERS
#define DIED FUTEX_OWNER_DIED

static uint32_t w[8] __attribute__((aligned(8)));
static long F(void *a, int op, long v, void *t, void *a2, uint32_t v3) { return syscall(SYS_futex, a, op, v, t, a2, v3); }
static void settle(void) { usleep(100000); }

static volatile uint32_t got_word;
static volatile int got_tid;
static void *locker(void *a) {
    CHECK(F(a, FUTEX_LOCK_PI_PRIVATE, 0, 0, 0, 0) == 0);
    got_word = *(uint32_t *)a;
    got_tid = gettid();
    CHECK(F(a, FUTEX_UNLOCK_PI_PRIVATE, 0, 0, 0, 0) == 0);
    return 0;
}
// Take the lock and exit holding it.
static void *dier(void *a) {
    CHECK(F(a, FUTEX_LOCK_PI_PRIVATE, 0, 0, 0, 0) == 0);
    settle();
    settle();
    return 0;
}
// Takes the lock, says so in `held`, and keeps it until `release` is
// set, however slow the machine.
static int held, release;
static void *holder(void *a) {
    CHECK(F(a, FUTEX_LOCK_PI_PRIVATE, 0, 0, 0, 0) == 0);
    __atomic_store_n(&held, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&release, __ATOMIC_ACQUIRE))
        usleep(1000);
    return 0;
}
static volatile int rq_ok;
static void *rqwaiter(void *a) {
    (void)a;
    CHECK(F(w + 2, FUTEX_WAIT_REQUEUE_PI_PRIVATE, 0, 0, w + 3, 0) == 0);
    CHECK((w[3] & FUTEX_TID_MASK) == (uint32_t)gettid());
    __atomic_add_fetch(&rq_ok, 1, __ATOMIC_SEQ_CST);
    CHECK(F(w + 3, FUTEX_UNLOCK_PI_PRIVATE, 0, 0, 0, 0) == 0);
    return 0;
}
static void *plain_waiter(void *a) {
    (void)a;
    F(w + 2, FUTEX_WAIT_PRIVATE, 0, 0, 0, 0);
    return 0;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);
    uint32_t me = gettid();
    pthread_t t, d;

    // Uncontended: the kernel takes and releases a free lock.
    CHECK(F(w, FUTEX_LOCK_PI_PRIVATE, 0, 0, 0, 0) == 0 && w[0] == me);
    ERR(F(w, FUTEX_LOCK_PI_PRIVATE, 0, 0, 0, 0), EDEADLK);
    ERR(F(w, FUTEX_TRYLOCK_PI_PRIVATE, 0, 0, 0, 0), EDEADLK);
    ERR(F(w, FUTEX_LOCK_PI2_PRIVATE, 0, 0, 0, 0), EDEADLK);
    CHECK(F(w, FUTEX_UNLOCK_PI_PRIVATE, 0, 0, 0, 0) == 0 && w[0] == 0);
    ERR(F(w, FUTEX_UNLOCK_PI_PRIVATE, 0, 0, 0, 0), EPERM);
    CHECK(F(w, FUTEX_TRYLOCK_PI_PRIVATE, 0, 0, 0, 0) == 0 && w[0] == me);
    w[0] = 0;
    ERR(F((char *)w + 1, FUTEX_LOCK_PI_PRIVATE, 0, 0, 0, 0), EINVAL);
    struct timespec bad = {0, 2000000000};
    ERR(F(w, FUTEX_LOCK_PI_PRIVATE, 0, &bad, 0, 0), EINVAL);
    puts("uncontended ok");

    // Contended: the waiter sets WAITERS; unlock hands over directly.
    CHECK(F(w, FUTEX_LOCK_PI_PRIVATE, 0, 0, 0, 0) == 0);
    got_word = 0;
    CHECK(pthread_create(&t, 0, locker, w) == 0);
    settle();
    CHECK(w[0] == (WAITERS | me));
    ERR(F(w, FUTEX_WAKE_PRIVATE, 1, 0, 0, 0), EINVAL);
    CHECK(F(w, FUTEX_UNLOCK_PI_PRIVATE, 0, 0, 0, 0) == 0);
    CHECK(pthread_join(t, 0) == 0);
    CHECK(got_word == (WAITERS | got_tid) && w[0] == 0);
    puts("handoff ok");

    // Owners that exit: a waiter gets the lock marked OWNER_DIED; with no
    // waiter the next locker finds no owner.
    CHECK(pthread_create(&d, 0, dier, w + 1) == 0);
    settle();
    CHECK(pthread_create(&t, 0, locker, w + 1) == 0);
    CHECK(pthread_join(d, 0) == 0 && pthread_join(t, 0) == 0);
    CHECK(got_word == (WAITERS | DIED | got_tid));
    w[1] = 0;
    CHECK(pthread_create(&d, 0, dier, w + 1) == 0);
    CHECK(pthread_join(d, 0) == 0);
    uint32_t dead = w[1];
    ERR(F(w + 1, FUTEX_LOCK_PI_PRIVATE, 0, 0, 0, 0), ESRCH);
    CHECK(w[1] == (dead | WAITERS));
    ERR(F(w + 1, FUTEX_TRYLOCK_PI_PRIVATE, 0, 0, 0, 0), ESRCH);
    w[1] = DIED;
    CHECK(F(w + 1, FUTEX_LOCK_PI_PRIVATE, 0, 0, 0, 0) == 0 && w[1] == (DIED | me));
    CHECK(F(w + 1, FUTEX_UNLOCK_PI_PRIVATE, 0, 0, 0, 0) == 0 && w[1] == 0);
    puts("owner death ok");

    // Timeouts: LOCK_PI is absolute CLOCK_REALTIME, LOCK_PI2 monotonic.
    w[0] = 0;
    __atomic_store_n(&held, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&release, 0, __ATOMIC_RELAXED);
    CHECK(pthread_create(&d, 0, holder, w) == 0);
    while (!__atomic_load_n(&held, __ATOMIC_ACQUIRE))
        usleep(1000);
    struct timespec past = {1, 0};
    ERR(F(w, FUTEX_LOCK_PI_PRIVATE, 0, &past, 0, 0), ETIMEDOUT);
    ERR(F(w, FUTEX_LOCK_PI2_PRIVATE, 0, &past, 0, 0), ETIMEDOUT);
    ERR(F(w, FUTEX_TRYLOCK_PI_PRIVATE, 0, 0, 0, 0), EAGAIN);
    struct timespec soon;
    clock_gettime(CLOCK_MONOTONIC, &soon);
    soon.tv_nsec += 50000000;
    if (soon.tv_nsec >= 1000000000) { soon.tv_sec++; soon.tv_nsec -= 1000000000; }
    ERR(F(w, FUTEX_LOCK_PI2_PRIVATE, 0, &soon, 0, 0), ETIMEDOUT);
    __atomic_store_n(&release, 1, __ATOMIC_RELEASE);
    CHECK(pthread_join(d, 0) == 0);
    puts("timeout ok");

    // Requeue onto a PI futex: the first waiter takes the free lock, the
    // second waits for it.
    w[2] = w[3] = 0;
    pthread_t r1, r2;
    CHECK(pthread_create(&r1, 0, rqwaiter, 0) == 0 && pthread_create(&r2, 0, rqwaiter, 0) == 0);
    settle();
    ERR(F(w + 2, FUTEX_WAKE_PRIVATE, 1, 0, 0, 0), EINVAL);
    ERR(F(w + 2, FUTEX_CMP_REQUEUE_PI_PRIVATE, 1, (void *)1, w + 2, 0), EINVAL);
    ERR(F(w + 2, FUTEX_CMP_REQUEUE_PI_PRIVATE, 1, (void *)1, w + 4, 0), EINVAL);
    ERR(F(w + 2, FUTEX_CMP_REQUEUE_PI_PRIVATE, 2, (void *)1, w + 3, 0), EINVAL);
    ERR(F(w + 2, FUTEX_CMP_REQUEUE_PI_PRIVATE, 1, (void *)1, w + 3, 9), EAGAIN);
    ERR(F(w + 2, FUTEX_REQUEUE_PRIVATE, 1, (void *)1, w + 4, 0), EINVAL);
    CHECK(F(w + 2, FUTEX_CMP_REQUEUE_PI_PRIVATE, 1, (void *)5, w + 3, 0) == 2);
    CHECK(pthread_join(r1, 0) == 0 && pthread_join(r2, 0) == 0);
    CHECK(rq_ok == 2 && w[3] == 0);
    CHECK(pthread_create(&t, 0, plain_waiter, 0) == 0);
    settle();
    ERR(F(w + 2, FUTEX_CMP_REQUEUE_PI_PRIVATE, 1, (void *)1, w + 3, 0), EINVAL);
    CHECK(F(w + 2, FUTEX_WAKE_PRIVATE, 1, 0, 0, 0) == 1);
    CHECK(pthread_join(t, 0) == 0);
    ERR(F(w + 2, FUTEX_WAIT_REQUEUE_PI_PRIVATE, 0, 0, w + 2, 0), EINVAL);
    ERR(F(w + 2, FUTEX_WAIT_REQUEUE_PI_PRIVATE, 1, 0, w + 3, 0), EAGAIN);
    ERR(F(w + 2, FUTEX_WAIT_REQUEUE_PI_PRIVATE, 0, &past, w + 3, 0), ETIMEDOUT);
    puts("requeue ok");

    // glibc's priority-inheritance mutex on top.
    pthread_mutexattr_t ma;
    pthread_mutex_t m;
    CHECK(pthread_mutexattr_init(&ma) == 0 && pthread_mutexattr_setprotocol(&ma, PTHREAD_PRIO_INHERIT) == 0);
    CHECK(pthread_mutex_init(&m, &ma) == 0 && pthread_mutex_lock(&m) == 0);
    CHECK(pthread_mutex_trylock(&m) == EBUSY);
    CHECK(pthread_mutex_unlock(&m) == 0);
    puts("TEST PASS futexpi");
    return 0;
}
