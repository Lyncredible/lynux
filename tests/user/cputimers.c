// CPU-time timers: setitimer's ITIMER_VIRTUAL and ITIMER_PROF, timer_create
// on the process and thread CPU clocks, and RLIMIT_CPU (SIGXCPU, then
// SIGKILL). Each fires after CPU time is spent, never while sleeping.
// clock_nanosleep on CPU clocks waits for CPU time spent by others.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c)                                                                 \
    do {                                                                         \
        if (!(c)) {                                                              \
            printf("FAIL line %d: %s (errno %d)\n", __LINE__, #c, errno);        \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

static volatile sig_atomic_t got[65];
static void on_sig(int s) { got[s]++; }

static long long cpu_ns(clockid_t c) {
    struct timespec ts;
    clock_gettime(c, &ts);
    return ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

// Spend `ms` of CPU time on clock `c`, or stop early once `sig` arrives.
static void burn(clockid_t c, long ms, int sig) {
    long long end = cpu_ns(c) + ms * 1000000LL;
    while (cpu_ns(c) < end && !(sig && got[sig]))
        ;
}

static void sleep_ms(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) != 0)
        CHECK(errno == EINTR);
}

static clockid_t thread_clock;
static volatile int thread_go, thread_done;
static void *spinner(void *a) {
    (void)a;
    CHECK(pthread_getcpuclockid(pthread_self(), &thread_clock) == 0);
    thread_go = 1;
    while (!thread_done)
        ;
    return NULL;
}

// Burns 300 ms of its own CPU time, then arms abs_tm (main's
// CLOCK_THREAD_CPUTIME_ID timer) for 40 ms past main's clock.
static timer_t abs_tm;
static clockid_t main_clock;
static void *abs_setter(void *a) {
    (void)a;
    burn(CLOCK_THREAD_CPUTIME_ID, 300, 0);
    long long t = cpu_ns(main_clock) + 40000000LL;
    struct itimerspec ts = {{0, 0}, {t / 1000000000LL, t % 1000000000LL}};
    CHECK(timer_settime(abs_tm, TIMER_ABSTIME, &ts, NULL) == 0);
    return NULL;
}

int main(void) {
    for (int s = 1; s < 65; s++)
        if (s != SIGKILL && s != SIGSTOP)
            signal(s, on_sig);

    // ITIMER_VIRTUAL does not run while the process sleeps.
    struct itimerval it = {{0, 0}, {0, 50000}}, cur;
    struct rusage r0, r1;
    struct timespec t0, t1;
    getrusage(RUSAGE_SELF, &r0), clock_gettime(CLOCK_MONOTONIC, &t0);
    CHECK(setitimer(ITIMER_VIRTUAL, &it, NULL) == 0);
    sleep_ms(200);
    CHECK(getitimer(ITIMER_VIRTUAL, &cur) == 0);
    getrusage(RUSAGE_SELF, &r1), clock_gettime(CLOCK_MONOTONIC, &t1);
    if (got[SIGVTALRM] || cur.it_value.tv_usec <= 30000)
        printf("user %ld to %ld us, system %ld to %ld, left %ld, fired %d, slept %ld ms\n", (long)r0.ru_utime.tv_usec, (long)r1.ru_utime.tv_usec, (long)r0.ru_stime.tv_usec, (long)r1.ru_stime.tv_usec, (long)cur.it_value.tv_usec, got[SIGVTALRM], (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000);
    CHECK(got[SIGVTALRM] == 0 && cur.it_value.tv_usec > 30000);
    burn(CLOCK_PROCESS_CPUTIME_ID, 1000, SIGVTALRM);
    CHECK(got[SIGVTALRM] == 1);
    CHECK(getitimer(ITIMER_VIRTUAL, &cur) == 0 && cur.it_value.tv_usec == 0 && cur.it_value.tv_sec == 0);
    puts("virtual ok");

    // ITIMER_PROF with an interval keeps firing while CPU time is spent.
    struct itimerval pr = {{0, 20000}, {0, 20000}};
    CHECK(setitimer(ITIMER_PROF, &pr, NULL) == 0);
    // It counts ticks: fewer than the clock's time on a busy host.
    for (long long e = cpu_ns(CLOCK_PROCESS_CPUTIME_ID) + 5000000000LL; got[SIGPROF] < 5 && cpu_ns(CLOCK_PROCESS_CPUTIME_ID) < e;)
        ;
    struct itimerval off = {{0, 0}, {0, 0}}, old;
    CHECK(setitimer(ITIMER_PROF, &off, &old) == 0);
    CHECK(old.it_interval.tv_usec == 20000);
    printf("prof fired %s\n", got[SIGPROF] >= 5 ? "often" : "rarely");
    CHECK(got[SIGPROF] >= 5);
    puts("prof ok");

    // timer_create on the process CPU clock.
    struct sigevent ev;
    memset(&ev, 0, sizeof ev);
    ev.sigev_notify = SIGEV_SIGNAL;
    ev.sigev_signo = SIGUSR1;
    timer_t tm;
    CHECK(timer_create(CLOCK_PROCESS_CPUTIME_ID, &ev, &tm) == 0);
    struct itimerspec ts = {{0, 0}, {0, 50000000}}, tcur;
    CHECK(timer_settime(tm, 0, &ts, NULL) == 0);
    sleep_ms(200);
    CHECK(timer_gettime(tm, &tcur) == 0 && tcur.it_value.tv_nsec > 30000000);
    CHECK(got[SIGUSR1] == 0);
    burn(CLOCK_PROCESS_CPUTIME_ID, 1000, SIGUSR1);
    CHECK(got[SIGUSR1] == 1);
    CHECK(timer_delete(tm) == 0);

    // An absolute time on the process CPU clock.
    got[SIGUSR1] = 0;
    CHECK(timer_create(CLOCK_PROCESS_CPUTIME_ID, &ev, &tm) == 0);
    long long at = cpu_ns(CLOCK_PROCESS_CPUTIME_ID) + 40000000LL;
    struct itimerspec abs_ts = {{0, 0}, {at / 1000000000LL, at % 1000000000LL}};
    CHECK(timer_settime(tm, TIMER_ABSTIME, &abs_ts, NULL) == 0);
    burn(CLOCK_PROCESS_CPUTIME_ID, 1000, SIGUSR1);
    CHECK(got[SIGUSR1] == 1);
    CHECK(timer_delete(tm) == 0);
    puts("process clock ok");

    // timer_create on a thread's CPU clock counts only that thread.
    ev.sigev_signo = SIGUSR2;
    CHECK(timer_create(CLOCK_THREAD_CPUTIME_ID, &ev, &tm) == 0);
    ts.it_value.tv_nsec = 40000000;
    CHECK(timer_settime(tm, 0, &ts, NULL) == 0);
    burn(CLOCK_THREAD_CPUTIME_ID, 1000, SIGUSR2);
    CHECK(got[SIGUSR2] == 1);
    CHECK(timer_delete(tm) == 0);

    pthread_t th;
    CHECK(pthread_create(&th, NULL, spinner, NULL) == 0);
    while (!thread_go)
        ;
    ev.sigev_signo = SIGWINCH;
    CHECK(timer_create(thread_clock, &ev, &tm) == 0);
    ts.it_value.tv_nsec = 40000000;
    CHECK(timer_settime(tm, 0, &ts, NULL) == 0);
    for (int i = 0; i < 100 && !got[SIGWINCH]; i++)
        sleep_ms(20);
    // A timer on the thread's clock outlives the thread: once it exits the
    // timer reads as disarmed and timer_settime fails with ESRCH.
    timer_t dead;
    ev.sigev_signo = SIGPWR;
    CHECK(timer_create(thread_clock, &ev, &dead) == 0);
    ts.it_value.tv_sec = 10;
    ts.it_interval.tv_sec = 1;
    CHECK(timer_settime(dead, 0, &ts, NULL) == 0);
    ts.it_value.tv_sec = 0;
    ts.it_interval.tv_sec = 0;
    thread_done = 1;
    pthread_join(th, NULL);
    CHECK(got[SIGWINCH] == 1);
    CHECK(timer_delete(tm) == 0);
    // join returns before Linux reaps the thread; give it a moment.
    sleep_ms(200);
    struct itimerspec dcur;
    memset(&dcur, 0xff, sizeof dcur);
    CHECK(timer_gettime(dead, &dcur) == 0);
    CHECK(dcur.it_value.tv_sec == 0 && dcur.it_value.tv_nsec == 0 && dcur.it_interval.tv_sec == 0 &&
          dcur.it_interval.tv_nsec == 0);
    errno = 0;
    CHECK(timer_settime(dead, 0, &ts, NULL) == -1 && errno == ESRCH);
    CHECK(timer_delete(dead) == 0);

    // TIMER_ABSTIME on a CLOCK_THREAD_CPUTIME_ID timer, set from another
    // thread: the time is on the creating thread's clock, not the setter's.
    ev.sigev_signo = SIGWINCH;
    got[SIGWINCH] = 0;
    CHECK(timer_create(CLOCK_THREAD_CPUTIME_ID, &ev, &abs_tm) == 0);
    CHECK(pthread_getcpuclockid(pthread_self(), &main_clock) == 0);
    CHECK(pthread_create(&th, NULL, abs_setter, NULL) == 0);
    pthread_join(th, NULL);
    sleep_ms(100); // no CPU time on this thread: nothing fires
    CHECK(got[SIGWINCH] == 0);
    burn(CLOCK_THREAD_CPUTIME_ID, 1000, SIGWINCH);
    CHECK(got[SIGWINCH] == 1);
    CHECK(timer_delete(abs_tm) == 0);

    // clock_getcpuclockid for the caller's own process.
    clockid_t pc;
    CHECK(clock_getcpuclockid(getpid(), &pc) == 0);
    ev.sigev_signo = SIGURG;
    CHECK(timer_create(pc, &ev, &tm) == 0);
    CHECK(timer_settime(tm, 0, &ts, NULL) == 0);
    burn(CLOCK_PROCESS_CPUTIME_ID, 1000, SIGURG);
    CHECK(got[SIGURG] == 1);
    CHECK(timer_delete(tm) == 0);
    puts("thread clock ok");

    // RLIMIT_CPU: SIGXCPU at the soft limit (which then moves up a second),
    // SIGKILL at the hard limit.
    int p[2];
    CHECK(pipe(p) == 0);
    pid_t kid = fork();
    if (kid == 0) {
        close(p[0]);
        struct rlimit rl = {1, 2};
        CHECK(setrlimit(RLIMIT_CPU, &rl) == 0);
        int seen = 0;
        for (;;) {
            if (got[SIGXCPU] != seen) {
                seen = got[SIGXCPU];
                CHECK(getrlimit(RLIMIT_CPU, &rl) == 0);
                char b = '0' + (char)rl.rlim_cur;
                if (write(p[1], &b, 1) != 1)
                    _exit(3);
            }
        }
    }
    close(p[1]);
    int st;
    CHECK(waitpid(kid, &st, 0) == kid);
    char b[8] = {0};
    CHECK(read(p[0], b, sizeof b - 1) >= 0);
    printf("rlimit cpu: %s, xcpu soft now %s\n",
           WIFSIGNALED(st) ? strsignal(WTERMSIG(st)) : "exited", b);
    CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL && strcmp(b, "2") == 0);
    puts("rlimit ok");

    // clock_nanosleep: clocks that cannot sleep are EOPNOTSUPP and unknown
    // ones EINVAL, both before the time is read.
    struct timespec ns50 = {0, 50000000};
    CHECK(syscall(SYS_clock_nanosleep, CLOCK_THREAD_CPUTIME_ID, 0, (void *)1, 0) == -1 && errno == EOPNOTSUPP);
    CHECK(syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC_RAW, 0, (void *)1, 0) == -1 && errno == EOPNOTSUPP);
    CHECK(syscall(SYS_clock_nanosleep, 16, 0, (void *)1, 0) == -1 && errno == EOPNOTSUPP);
    CHECK(syscall(SYS_clock_nanosleep, 24, 0, (void *)1, 0) == -1 && errno == EINVAL);
    CHECK(syscall(SYS_clock_nanosleep, 0x7fffffff, 0, (void *)1, 0) == -1 && errno == EINVAL);
    // The caller's own thread clock is EINVAL, after the time is read.
    clockid_t self_clock;
    CHECK(pthread_getcpuclockid(pthread_self(), &self_clock) == 0);
    CHECK(syscall(SYS_clock_nanosleep, self_clock, 0, (void *)1, 0) == -1 && errno == EFAULT);
    CHECK(syscall(SYS_clock_nanosleep, self_clock, 0, &ns50, 0) == -1 && errno == EINVAL);
    // Nothing else runs, so sleeping on the process clock never ends: a
    // signal interrupts it with the time left.
    struct sigaction al = {.sa_handler = on_sig};
    CHECK(sigaction(SIGALRM, &al, NULL) == 0);
    struct timespec left = {0, 0};
    ualarm(200000, 0);
    CHECK(clock_nanosleep(CLOCK_PROCESS_CPUTIME_ID, 0, &ns50, &left) == EINTR);
    CHECK(left.tv_sec == 0 && left.tv_nsec > 0 && left.tv_nsec <= 50000000);
    // With a thread spinning, the process clock moves and the sleep ends;
    // a sleep on that thread's clock ends too.
    thread_go = thread_done = 0;
    pthread_t sp;
    CHECK(pthread_create(&sp, NULL, spinner, NULL) == 0);
    while (!thread_go)
        ;
    alarm(10);
    CHECK(clock_nanosleep(CLOCK_PROCESS_CPUTIME_ID, 0, &ns50, NULL) == 0);
    CHECK(clock_nanosleep(thread_clock, 0, &ns50, NULL) == 0);
    long long tgt = cpu_ns(thread_clock) + 50000000LL;
    struct timespec sleep_to = {tgt / 1000000000LL, tgt % 1000000000LL};
    CHECK(clock_nanosleep(thread_clock, TIMER_ABSTIME, &sleep_to, NULL) == 0);
    CHECK(cpu_ns(thread_clock) >= tgt);
    alarm(0);
    thread_done = 1;
    CHECK(pthread_join(sp, NULL) == 0);
    puts("cpu nanosleep ok");

    puts("TEST PASS cputimers");
    return 0;
}
