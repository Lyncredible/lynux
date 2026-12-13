// futex(2) argument checks, requeue and FUTEX_WAKE_OP encoding.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c,e) CHECK((c) == -1 && errno == (e))

static long futex(void *a, int op, long val, void *t, void *a2, uint32_t v3) {
    return syscall(SYS_futex, a, op, val, t, a2, v3);
}

static uint32_t w[4] __attribute__((aligned(8)));
static uint32_t f1, f2;
static volatile int done;

static void *waiter(void *arg) {
    (void)arg;
    CHECK(futex(&f1, FUTEX_WAIT_PRIVATE, 0, 0, 0, 0) == 0);
    __atomic_add_fetch(&done, 1, __ATOMIC_SEQ_CST);
    return 0;
}

// Let threads reach their futex waits.
static void settle(void) { usleep(100000); }

static uint32_t fr;
static volatile long res;
static volatile int rerr;
static struct timespec *rts;
static void on(int s) { (void)s; }
static void *rwaiter(void *arg) {
    int bitset = arg != 0;
    res = futex(&fr, bitset ? FUTEX_WAIT_BITSET_PRIVATE : FUTEX_WAIT_PRIVATE, 0, rts, 0, -1);
    rerr = errno;
    return 0;
}

// Interrupt a waiter with `sig`; whether its wait is still in progress.
static int interrupted(int flags, struct timespec *t, int bitset, int sig) {
    struct sigaction sa = {0};
    sa.sa_handler = on;
    sa.sa_flags = flags;
    CHECK(sigaction(SIGUSR1, &sa, 0) == 0);
    res = 99;
    rerr = 0;
    rts = t;
    pthread_t th;
    CHECK(pthread_create(&th, 0, rwaiter, bitset ? (void *)1 : 0) == 0);
    settle();
    // A stop halts the whole process: a child continues it.
    int helper = 0;
    if (sig == SIGSTOP && !(helper = fork())) {
        usleep(100000);
        kill(getppid(), SIGCONT);
        _exit(0);
    }
    CHECK(pthread_kill(th, sig) == 0);
    if (helper)
        CHECK(waitpid(helper, 0, 0) == helper);
    settle();
    int waiting = res == 99;
    futex(&fr, FUTEX_WAKE_PRIVATE, 10, 0, 0, 0);
    CHECK(pthread_join(th, 0) == 0);
    if (!waiting)
        CHECK(res == -1 && rerr == EINTR);
    else
        CHECK(res == 0);
    return waiting;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);
    struct timespec bad = {0, 1000000000}, neg = {-1, 0}, z = {0, 0};
    char *u = (char *)w + 1;

    ERR(futex(u, FUTEX_WAIT, 0, 0, 0, 0), EINVAL);
    ERR(futex(u, FUTEX_WAKE, 1, 0, 0, 0), EINVAL);
    ERR(futex(w, FUTEX_WAIT, 0, &bad, 0, 0), EINVAL);
    ERR(futex(w, FUTEX_WAIT, 0, &neg, 0, 0), EINVAL);
    ERR(futex(w, FUTEX_WAIT, 1, &bad, 0, 0), EINVAL);
    ERR(futex(w, FUTEX_WAIT, 0, (void *)8, 0, 0), EFAULT);
    ERR(futex(w, FUTEX_WAIT, 0, &z, 0, 0), ETIMEDOUT);
    ERR(futex(w, FUTEX_WAIT_BITSET, 0, &z, 0, 0), EINVAL);
    ERR(futex(w, FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME, 0, &z, 0, -1), ETIMEDOUT);
    ERR(futex(w, FUTEX_WAIT | FUTEX_CLOCK_REALTIME, 0, &z, 0, 0), ENOSYS);
    ERR(futex(w, FUTEX_WAKE | FUTEX_CLOCK_REALTIME, 1, 0, 0, 0), ENOSYS);
    ERR(futex(w, 99, 1, 0, 0, 0), ENOSYS);
    CHECK(futex(w, FUTEX_WAKE, -1, 0, 0, 0) == 0);
    ERR(futex(w, FUTEX_WAKE_BITSET, 1, 0, 0, 0), EINVAL);
    ERR(futex((void *)8, FUTEX_WAIT, 0, 0, 0, 0), EFAULT);
    ERR(futex((void *)8, FUTEX_WAKE, 1, 0, 0, 0), EFAULT);
    CHECK(futex((void *)8, FUTEX_WAKE_PRIVATE, 1, 0, 0, 0) == 0);
    ERR(futex(w, FUTEX_REQUEUE, -1, 0, w + 1, 0), EINVAL);
    ERR(futex(w, FUTEX_REQUEUE, 1, (void *)-1L, w + 1, 0), EINVAL);
    CHECK(futex(w, FUTEX_CMP_REQUEUE, 1, (void *)1, w, 0) == 0);
    ERR(futex(w, FUTEX_CMP_REQUEUE, 1, (void *)1, w + 1, 5), EAGAIN);
    ERR(futex(w, FUTEX_CMP_REQUEUE, 1, (void *)1, u, 0), EINVAL);
    puts("args ok");

    // WAKE_OP arguments are signed 12-bit fields.
    CHECK(futex(w, FUTEX_WAKE_OP, 1, (void *)1, w + 1, FUTEX_OP(FUTEX_OP_ADD, 0xfff, FUTEX_OP_CMP_EQ, 0)) == 0);
    CHECK((int)w[1] == -1);
    CHECK(futex(w, FUTEX_WAKE_OP, 1, (void *)1, w + 1, FUTEX_OP(FUTEX_OP_SET, 5, FUTEX_OP_CMP_LT, 0)) == 0);
    CHECK(w[1] == 5);
    CHECK(futex(w, FUTEX_WAKE_OP, 1, (void *)1, w + 1, FUTEX_OP(FUTEX_OP_SET | 8, 33, FUTEX_OP_CMP_EQ, 0)) == 0);
    CHECK(w[1] == 2);
    ERR(futex(w, FUTEX_WAKE_OP, 1, (void *)1, w + 1, FUTEX_OP(7, 1, FUTEX_OP_CMP_EQ, 0)), ENOSYS);
    CHECK(w[1] == 2);
    // An unknown comparison fails after the update.
    ERR(futex(w, FUTEX_WAKE_OP, 1, (void *)1, w + 1, FUTEX_OP(FUTEX_OP_SET, 9, 7, 0)), ENOSYS);
    CHECK(w[1] == 9);
    ERR(futex(w, FUTEX_WAKE_OP, 1, (void *)1, u, FUTEX_OP(FUTEX_OP_SET, 1, 0, 0)), EINVAL);
    ERR(futex(w, FUTEX_WAKE_OP, 1, (void *)1, (void *)8, FUTEX_OP(FUTEX_OP_SET, 1, 0, 0)), EFAULT);
    puts("wakeop ok");

    // Requeue: wake one, move two, leave one; the moved ones need a wake on f2.
    pthread_t t[4];
    for (int i = 0; i < 4; i++)
        CHECK(pthread_create(&t[i], 0, waiter, 0) == 0);
    settle();
    CHECK(futex(&f1, FUTEX_CMP_REQUEUE_PRIVATE, 1, (void *)2, &f2, 0) == 3);
    settle();
    CHECK(done == 1);
    CHECK(futex(&f1, FUTEX_WAKE_PRIVATE, 10, 0, 0, 0) == 1);
    settle();
    CHECK(done == 2);
    CHECK(futex(&f2, FUTEX_WAKE_PRIVATE, 10, 0, 0, 0) == 2);
    for (int i = 0; i < 4; i++)
        CHECK(pthread_join(t[i], 0) == 0);
    CHECK(done == 4);

    // Wake counts are ints, checked after each wake: 0 and -1 wake one.
    done = 0;
    for (int i = 0; i < 3; i++)
        CHECK(pthread_create(&t[i], 0, waiter, 0) == 0);
    settle();
    CHECK(futex(&f1, FUTEX_WAKE_PRIVATE, 0, 0, 0, 0) == 1);
    CHECK(futex(&f1, FUTEX_WAKE_PRIVATE, -1, 0, 0, 0) == 1);
    CHECK(futex(&f1, FUTEX_WAKE_OP_PRIVATE, 0, 0, w + 3, FUTEX_OP(FUTEX_OP_SET, 0, FUTEX_OP_CMP_EQ, 0)) == 1);
    for (int i = 0; i < 3; i++)
        CHECK(pthread_join(t[i], 0) == 0);
    CHECK(done == 3);

    // Requeue onto the same futex counts but wakes only nr_wake.
    done = 0;
    for (int i = 0; i < 3; i++)
        CHECK(pthread_create(&t[i], 0, waiter, 0) == 0);
    settle();
    CHECK(futex(&f1, FUTEX_REQUEUE_PRIVATE, 1, (void *)5, &f1, 0) == 3);
    settle();
    CHECK(done == 1);
    CHECK(futex(&f1, FUTEX_WAKE_PRIVATE, 10, 0, 0, 0) == 2);
    for (int i = 0; i < 3; i++)
        CHECK(pthread_join(t[i], 0) == 0);
    puts("requeue ok");

    // Signals: untimed waits restart under SA_RESTART, timed ones only
    // when no handler runs (a stop and continue).
    struct timespec ten = {10, 0};
    CHECK(interrupted(SA_RESTART, 0, 0, SIGUSR1));
    CHECK(interrupted(SA_RESTART, 0, 1, SIGUSR1));
    CHECK(!interrupted(0, 0, 0, SIGUSR1));
    CHECK(!interrupted(SA_RESTART, &ten, 0, SIGUSR1));
    CHECK(!interrupted(0, &ten, 0, SIGUSR1));
    CHECK(interrupted(0, &ten, 0, SIGSTOP));
    CHECK(interrupted(0, 0, 0, SIGSTOP));
    long r = syscall(SYS_restart_syscall);
    CHECK(r == -1 && errno == EINTR);
    puts("restart ok");
    puts("TEST PASS futex");
    return 0;
}
