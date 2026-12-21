// POSIX timers and clock steps: an absolute CLOCK_REALTIME timer follows
// a step of the wall clock; a relative one does not.
#include <signal.h>
#include <stdio.h>
#include <time.h>

static struct timespec now(void) {
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return t;
}

static void step(long s) {
    struct timespec t = now();
    t.tv_sec += s;
    clock_settime(CLOCK_REALTIME, &t);
}

static timer_t mk(void) {
    struct sigevent ev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGRTMIN};
    timer_t id;
    timer_create(CLOCK_REALTIME, &ev, &id);
    return id;
}

// Whether the signal arrives within ms.
static int fired(int ms) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGRTMIN);
    struct timespec to = {ms / 1000, (ms % 1000) * 1000000L};
    return sigtimedwait(&s, NULL, &to) == SIGRTMIN;
}

int main(void) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGRTMIN);
    sigprocmask(SIG_BLOCK, &s, NULL);

    // Periodic absolute, first at +1 s, 60 s period; 10 s forward (early in
    // boot, so the deadline lands before it): due now with no overruns,
    // then again 60 s after the first.
    timer_t a = mk();
    struct itimerspec e = {{60, 0}, now()};
    e.it_value.tv_sec += 1;
    timer_settime(a, TIMER_ABSTIME, &e, NULL);
    step(10);
    int ef = fired(500);
    printf("overdue fired %d overrun %d\n", ef, timer_getoverrun(a));
    struct itimerspec eg;
    timer_gettime(a, &eg);
    printf("overdue next ~51s %d\n", eg.it_value.tv_sec >= 49 && eg.it_value.tv_sec <= 51);

    // Absolute, 30 s ahead; the clock jumps 60 s forward: due now.
    struct itimerspec v = {{0, 0}, now()};
    v.it_value.tv_sec += 30;
    timer_settime(a, TIMER_ABSTIME, &v, NULL);
    step(60);
    printf("abs forward fired %d\n", fired(2000));

    // Absolute, 2 s ahead; the clock jumps 100 s back: not due for ~102 s.
    v.it_value = now();
    v.it_value.tv_sec += 2;
    timer_settime(a, TIMER_ABSTIME, &v, NULL);
    step(-100);
    printf("abs back fired %d\n", fired(3000));
    struct itimerspec g;
    timer_gettime(a, &g);
    printf("abs back remaining ~100s %d\n", g.it_value.tv_sec >= 95 && g.it_value.tv_sec <= 101);

    // Periodic absolute, 1 s period, first at +1 s; 10.5 s forward:
    // fires once with the missed periods as overruns.
    struct itimerspec p = {{1, 0}, now()};
    p.it_value.tv_sec += 1;
    timer_settime(a, TIMER_ABSTIME, &p, NULL);
    step(10);
    struct timespec h = {0, 500000000};
    nanosleep(&h, NULL);
    int f = fired(500);
    printf("periodic fired %d overrun %d\n", f, timer_getoverrun(a));
    struct itimerspec pg;
    timer_gettime(a, &pg);
    printf("periodic phase kept %d\n", pg.it_value.tv_sec == 0 && pg.it_value.tv_nsec > 300000000 && pg.it_value.tv_nsec < 700000000);
    timer_settime(a, 0, &(struct itimerspec){0}, NULL);
    fired(0);

    // Relative, 3 s; the clock jumps 100 s forward: still not due.
    timer_t r = mk();
    struct itimerspec rv = {{0, 0}, {3, 0}};
    timer_settime(r, 0, &rv, NULL);
    step(100);
    printf("rel fired early %d\n", fired(1000));
    printf("rel fired later %d\n", fired(4000));
    printf("TEST PASS timerstep\n");
    return 0;
}
