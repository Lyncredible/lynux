// CLOCK_TAI, as Linux 7.0: CLOCK_REALTIME plus adjtimex's TAI offset
// (ADJ_TAI, 0 to 100000; others ignored), through the vDSO and the
// syscall; absolute sleeps and POSIX timers on CLOCK_TAI wait until that
// TAI time, and follow a TAI offset change while waiting;
// timerfd_create and clock_settime refuse it. Durations in buckets.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/timex.h>
#include <time.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef CLOCK_TAI
#define CLOCK_TAI 11
#endif
static long long ns(int id, int sys) {
    struct timespec t;
    if (sys) syscall(SYS_clock_gettime, id, &t);
    else clock_gettime(id, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}
// CLOCK_TAI - CLOCK_REALTIME, rounded to seconds.
static long diff(int sys) {
    long long r = ns(CLOCK_REALTIME, sys), t = ns(CLOCK_TAI, sys);
    return (long)((t - r + 500000000LL) / 1000000000LL);
}
static const char *bucket(long long d) {
    return d < 100000000 ? "<0.1s" : d < 250000000 ? "0.1-0.25s" : d < 500000000 ? "0.25-0.5s" : ">0.5s";
}
static void tai(long v) {
    struct timex t = {0};
    t.modes = ADJ_TAI;
    t.constant = v;
    adjtimex(&t);
    memset(&t, 0, sizeof t);
    adjtimex(&t);
    printf("ADJ_TAI %ld: tai %d, TAI - REALTIME vdso %ld syscall %ld\n", v, t.tai, diff(0), diff(1));
}
int main(void) {
    printf("default: TAI - REALTIME vdso %ld syscall %ld\n", diff(0), diff(1));
    tai(37);
    tai(-1);
    tai(100001);
    tai(100000);
    tai(37);
    // An absolute sleep until TAI now + 0.3 s.
    long long t0 = ns(CLOCK_MONOTONIC, 0), w = ns(CLOCK_TAI, 0) + 300000000LL;
    struct timespec d = {w / 1000000000LL, w % 1000000000LL};
    int r = clock_nanosleep(CLOCK_TAI, TIMER_ABSTIME, &d, 0);
    printf("clock_nanosleep TAI absolute +0.3 s: %d after %s\n", r, bucket(ns(CLOCK_MONOTONIC, 0) - t0));
    // A timerfd.
    // timerfd doesn't take CLOCK_TAI.
    errno = 0;
    int fd = timerfd_create(CLOCK_TAI, 0);
    printf("timerfd_create TAI: %d errno %d\n", fd < 0 ? -1 : 0, errno);
    struct itimerspec its = {{0, 0}, {0, 0}};
    // A POSIX timer.
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGRTMIN);
    sigprocmask(SIG_BLOCK, &s, 0);
    struct sigevent ev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGRTMIN};
    timer_t tm;
    timer_create(CLOCK_TAI, &ev, &tm);
    t0 = ns(CLOCK_MONOTONIC, 0);
    w = ns(CLOCK_TAI, 0) + 300000000LL;
    its.it_value.tv_sec = w / 1000000000LL;
    its.it_value.tv_nsec = w % 1000000000LL;
    timer_settime(tm, TIMER_ABSTIME, &its, 0);
    int sig = 0;
    sigwait(&s, &sig);
    printf("timer TAI absolute +0.3 s: signal %d after %s\n", sig == SIGRTMIN, bucket(ns(CLOCK_MONOTONIC, 0) - t0));
    // A TAI offset change moves waiting CLOCK_TAI timers and sleeps:
    // armed for TAI + 2 s, the offset grows 2 s after 0.3 s.
    t0 = ns(CLOCK_MONOTONIC, 0);
    w = ns(CLOCK_TAI, 0) + 2000000000LL;
    its.it_value.tv_sec = w / 1000000000LL;
    its.it_value.tv_nsec = w % 1000000000LL;
    timer_settime(tm, TIMER_ABSTIME, &its, 0);
    usleep(300000);
    struct timex tx = {.modes = ADJ_TAI, .constant = 39};
    adjtimex(&tx);
    sigwait(&s, &sig);
    printf("timer TAI absolute +2 s, offset +2 s after 0.3 s: after %s\n", bucket(ns(CLOCK_MONOTONIC, 0) - t0));
    tx.constant = 37;
    adjtimex(&tx);
    pid_t c = fork();
    if (c == 0) {
        t0 = ns(CLOCK_MONOTONIC, 0);
        w = ns(CLOCK_TAI, 0) + 2000000000LL;
        d.tv_sec = w / 1000000000LL;
        d.tv_nsec = w % 1000000000LL;
        clock_nanosleep(CLOCK_TAI, TIMER_ABSTIME, &d, 0);
        printf("clock_nanosleep TAI absolute +2 s, offset +2 s after 0.3 s: after %s\n", bucket(ns(CLOCK_MONOTONIC, 0) - t0));
        fflush(stdout);
        _exit(0);
    }
    usleep(300000);
    tx.constant = 39;
    adjtimex(&tx);
    waitpid(c, 0, 0);
    tx.constant = 37;
    adjtimex(&tx);
    struct timespec now;
    clock_gettime(CLOCK_TAI, &now);
    errno = 0;
    r = clock_settime(CLOCK_TAI, &now);
    printf("clock_settime TAI: %d errno %d\n", r, errno);
    clock_getres(CLOCK_TAI, &now);
    printf("clock_getres TAI: %ld.%09ld\n", (long)now.tv_sec, now.tv_nsec);
    tai(0);
    printf("TEST PASS clocktai\n");
    return 0;
}
