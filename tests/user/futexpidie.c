// A PI futex's owner exits (no robust list) while another thread waits
// in FUTEX_LOCK_PI or FUTEX_LOCK_PI2: the waiter gets the lock, marked
// FUTEX_OWNER_DIED with FUTEX_WAITERS. The owner exits only once the
// waiter is blocked: FUTEX_WAITERS set and the waiting thread asleep.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s errno=%d\n", __LINE__, #c, errno); exit(1); } } while (0)

static uint32_t word;
static int locked, waiter_tid;

static long F(void *u, int op, struct timespec *t) { return syscall(SYS_futex, u, op, 0, t, 0, 0); }

// Whether thread `tid` is asleep (state S in its stat).
static int asleep(int tid) {
    char p[64], b[256] = {0};
    snprintf(p, sizeof p, "/proc/self/task/%d/stat", tid);
    int fd = open(p, O_RDONLY);
    if (fd < 0)
        return 0;
    int n = read(fd, b, sizeof b - 1);
    close(fd);
    char *e = n > 0 ? strrchr(b, ')') : NULL;
    return e && e[1] == ' ' && e[2] == 'S';
}

static void *owner(void *a) {
    (void)a;
    CHECK(F(&word, FUTEX_LOCK_PI_PRIVATE, 0) == 0);
    __atomic_store_n(&locked, 1, __ATOMIC_RELEASE);
    // Up to 5 s for the waiter to block on the lock.
    int tid = 0, i;
    for (i = 0; i < 5000; i++) {
        tid = __atomic_load_n(&waiter_tid, __ATOMIC_ACQUIRE);
        if (tid && (__atomic_load_n(&word, __ATOMIC_ACQUIRE) & FUTEX_WAITERS) && asleep(tid))
            break;
        usleep(1000);
    }
    CHECK(i < 5000);
    return 0;
}

int main(void) {
    mount("proc", "/proc", "proc", 0, NULL);
    for (int k = 0; k < 2; k++) {
        pthread_t d;
        word = 0;
        __atomic_store_n(&locked, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&waiter_tid, 0, __ATOMIC_RELAXED);
        CHECK(pthread_create(&d, 0, owner, 0) == 0);
        while (!__atomic_load_n(&locked, __ATOMIC_ACQUIRE))
            usleep(1000);
        __atomic_store_n(&waiter_tid, (int)gettid(), __ATOMIC_RELEASE);
        struct timespec t;
        clock_gettime(k ? CLOCK_MONOTONIC : CLOCK_REALTIME, &t);
        t.tv_sec += 10;
        errno = 0;
        long r = F(&word, k ? FUTEX_LOCK_PI2_PRIVATE : FUTEX_LOCK_PI_PRIVATE, &t);
        printf("%s owner exited during wait: r %ld errno %d owner me %d bits %#x\n", k ? "PI2" : "PI", r,
               r ? errno : 0, (word & FUTEX_TID_MASK) == (unsigned)gettid(), word & (FUTEX_WAITERS | FUTEX_OWNER_DIED));
        CHECK(pthread_join(d, 0) == 0);
    }
    printf("TEST PASS futexpidie\n");
    return 0;
}
