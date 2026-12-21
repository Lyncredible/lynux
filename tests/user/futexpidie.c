// A PI futex's owner exits (no robust list) while another thread waits
// in FUTEX_LOCK_PI or FUTEX_LOCK_PI2: the waiter gets the lock, marked
// FUTEX_OWNER_DIED with FUTEX_WAITERS.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
static uint32_t w[2];
static long F(void *u, int op, struct timespec *t) { return syscall(SYS_futex, u, op, 0, t, 0, 0); }
static void *dier(void *a) { F(a, FUTEX_LOCK_PI_PRIVATE, 0); usleep(100000); return 0; }
int main(void) {
    for (int k = 0; k < 2; k++) {
        pthread_t d;
        w[k] = 0;
        pthread_create(&d, 0, dier, &w[k]);
        usleep(30000);
        struct timespec t;
        clock_gettime(k ? CLOCK_MONOTONIC : CLOCK_REALTIME, &t);
        t.tv_sec += 2;
        errno = 0;
        long r = F(&w[k], k ? FUTEX_LOCK_PI2_PRIVATE : FUTEX_LOCK_PI_PRIVATE, &t);
        printf("%s owner exited during wait: r %ld errno %d owner me %d bits %#x\n", k ? "PI2" : "PI", r,
               r ? errno : 0, (w[k] & 0x3fffffff) == (unsigned)gettid(), w[k] & 0xc0000000);
        pthread_join(d, 0);
    }
    printf("TEST PASS futexpidie\n");
    return 0;
}
