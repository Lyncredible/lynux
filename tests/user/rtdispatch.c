// Single-CPU dispatch of FIFO and RR tasks. The pipes coordinate wakeups
// so that the observations don't depend on the speed of the guest.
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { perror(#x); _exit(1); } } while (0)

static void policy(int type, int priority) {
    struct sched_param p = {priority};
    CHECK(sched_setscheduler(0, type, &p) == 0);
}

static int available(int fd) {
    int n;
    CHECK(ioctl(fd, FIONREAD, &n) == 0);
    return n;
}

static long long runtime(void) {
    struct timespec t;
    CHECK(clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t) == 0);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

int main(void) {
    cpu_set_t cpus;
    CPU_ZERO(&cpus);
    CPU_SET(0, &cpus);
    CHECK(sched_setaffinity(0, sizeof cpus, &cpus) == 0);
    setbuf(stdout, NULL);
    alarm(10);
    enum { N = 6 };
    const int prio[N] = {10, 30, 20, 30, 50, 60};
    int ready[2], result[2], release[N][2];
    CHECK(pipe(ready) == 0 && pipe(result) == 0);
    for (int i = 0; i < N; i++) {
        CHECK(pipe(release[i]) == 0);
        int pid = fork();
        CHECK(pid >= 0);
        char c;
        if (!pid) {
            policy(i == 1 ? SCHED_RR : SCHED_FIFO, prio[i]);
            CHECK(write(ready[1], "!", 1) == 1);
            CHECK(read(release[i][0], &c, 1) == 1);
            CHECK(write(result[1], &c, 1) == 1);
            _exit(0);
        }
        CHECK(read(ready[0], &c, 1) == 1);
    }
    policy(SCHED_FIFO, 50);
    const char *ids = "abcdef";
    for (int i = 0; i < 4; i++)
        CHECK(write(release[i][1], ids + i, 1) == 1);
    CHECK(sched_yield() == 0);
    printf("lower after yield %d\n", available(result[0]));
    CHECK(write(release[4][1], ids + 4, 1) == 1);
    // Cross multiple scheduler ticks with an equal-priority peer ready.
    long long start = runtime();
    while (runtime() - start < 30000000) {}
    printf("equal after ticks %d\n", available(result[0]));
    CHECK(write(release[5][1], ids + 5, 1) == 1);
    printf("higher after wake %d\n", available(result[0]));
    CHECK(sched_yield() == 0);
    printf("equal after yield %d\n", available(result[0]));
    policy(SCHED_OTHER, 0);
    printf("after demotion %d\n", available(result[0]));
    char order[N + 1] = {0};
    for (int i = 0; i < N; i++) {
        int status;
        CHECK(read(result[0], order + i, 1) == 1);
        CHECK(wait(&status) > 0 && status == 0);
    }
    printf("dispatch order %s\n", order);
    puts("TEST PASS rtdispatch");
}
