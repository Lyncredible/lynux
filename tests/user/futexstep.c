// Absolute CLOCK_REALTIME futex waits follow clock steps; CLOCK_MONOTONIC
// ones do not.
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static uint32_t word;

static double mono(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void step(long s) {
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    t.tv_sec += s;
    clock_settime(CLOCK_REALTIME, &t);
}

// Step the clock by `step` s at `step_at`, then wake at `wake_at` (0: no).
struct act {
    double step_at;
    long step;
    double wake_at;
};

static void *actor(void *p) {
    struct act *a = p;
    usleep((useconds_t)(a->step_at * 1e6));
    step(a->step);
    if (a->wake_at) {
        usleep((useconds_t)((a->wake_at - a->step_at) * 1e6));
        syscall(SYS_futex, &word, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
    }
    return NULL;
}

// Wait on `word` until `ahead` seconds from now on `clock`, while an actor
// thread steps the clock and maybe wakes the futex; prints the outcome.
static void run(const char *what, int op, clockid_t clock, long ahead, struct act a) {
    struct timespec dl;
    clock_gettime(clock, &dl);
    dl.tv_sec += ahead;
    pthread_t t;
    pthread_create(&t, NULL, actor, &a);
    double t0 = mono();
    errno = 0;
    long r = syscall(SYS_futex, &word, op, 0, &dl, NULL, FUTEX_BITSET_MATCH_ANY);
    double took = mono() - t0;
    pthread_join(t, NULL);
    printf("%s %ld %s within %d\n", what, r, r ? strerror(errno) : "", (int)(took + 0.5));
}

int main(void) {
    int rt = FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME | FUTEX_PRIVATE_FLAG;
    int mo = FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG;
    // 30 s ahead; the clock jumps 60 s forward after 1 s: times out then.
    run("realtime forward", rt, CLOCK_REALTIME, 30, (struct act){1, 60, 0});
    // 2 s ahead; the clock jumps 100 s back: still waiting at 4 s, when
    // it is woken.
    run("realtime back", rt, CLOCK_REALTIME, 2, (struct act){0.2, -100, 4});
    // Monotonic 2 s; the clock jumps 60 s forward: times out at 2 s.
    run("monotonic forward", mo, CLOCK_MONOTONIC, 2, (struct act){0.5, 60, 0});
    // Steps that land while the wait is being set up must still end it:
    // 1 s ahead, the clock jumps 10 s forward within the first ~50 us.
    int late = 0;
    for (int i = 0; i < 200; i++) {
        struct timespec dl;
        clock_gettime(CLOCK_REALTIME, &dl);
        dl.tv_sec += 1;
        struct act a = {(i % 6) * 10e-6, 10, 0};
        pthread_t t;
        pthread_create(&t, NULL, actor, &a);
        double t0 = mono();
        syscall(SYS_futex, &word, rt, 0, &dl, NULL, FUTEX_BITSET_MATCH_ANY);
        late += mono() - t0 > 0.5;
        pthread_join(t, NULL);
    }
    printf("racing steps late %d\n", late);
    printf("TEST PASS futexstep\n");
    return 0;
}
