// Scheduling parameters as Linux 7.0 reports them: a fair task's EEVDF
// slice as its sched_getattr runtime and (in whole jiffies, HZ 1000) as its
// round-robin interval; SCHED_RR's 100 ms; priority ranges of every policy.
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (errno %d)\n", __LINE__, #c, errno); exit(1); } } while (0)

struct attr { uint32_t size, policy; uint64_t flags; int32_t nice; uint32_t prio; uint64_t rt, dl, per; uint32_t umin, umax; };

static long ncpu;

static uint64_t slice(void) {
    long n = ncpu < 1 ? 1 : ncpu > 8 ? 8 : ncpu, log = 0;
    while (n >>= 1) log++;
    return 700000ULL * (1 + log);
}

static void expect(int policy, uint64_t runtime, long interval) {
    struct timespec ts;
    struct attr a = {0};
    CHECK(sched_rr_get_interval(0, &ts) == 0);
    CHECK(syscall(SYS_sched_getattr, 0, &a, sizeof a, 0) == 0);
    if (a.policy != (uint32_t)policy || a.rt != runtime || ts.tv_sec != 0 || ts.tv_nsec != interval)
        printf("policy %u runtime %llu interval %ld.%09ld\n", a.policy, (unsigned long long)a.rt, ts.tv_sec, ts.tv_nsec);
    CHECK(a.policy == (uint32_t)policy && a.rt == runtime);
    CHECK(ts.tv_sec == 0 && ts.tv_nsec == interval);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    long fair = slice() / 1000000 * 1000000;
    struct sched_param p = {0};
    expect(SCHED_OTHER, slice(), fair);
    CHECK(sched_setscheduler(0, SCHED_BATCH, &p) == 0);
    expect(SCHED_BATCH, slice(), fair);
    CHECK(sched_setscheduler(0, SCHED_IDLE, &p) == 0);
    expect(SCHED_IDLE, slice(), fair);
    p.sched_priority = 1;
    CHECK(sched_setscheduler(0, SCHED_FIFO, &p) == 0);
    expect(SCHED_FIFO, 0, 0);
    CHECK(sched_setscheduler(0, SCHED_RR, &p) == 0);
    expect(SCHED_RR, 0, 100000000);
    puts("intervals ok");

    for (int pol = 0; pol <= 7; pol++) {
        int lo = pol == 1 || pol == 2, hi = lo ? 99 : 0;
        errno = 0;
        if (pol == 4) {
            CHECK(sched_get_priority_max(pol) == -1 && errno == EINVAL);
            CHECK(sched_get_priority_min(pol) == -1 && errno == EINVAL);
            continue;
        }
        CHECK(sched_get_priority_max(pol) == hi && sched_get_priority_min(pol) == lo);
    }
    CHECK(sched_get_priority_max(8) == -1 && errno == EINVAL);
    puts("priorities ok");
    puts("TEST PASS schedparam");
    return 0;
}
