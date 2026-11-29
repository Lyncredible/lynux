// POSIX timers (timer_create & co), sigwaitinfo from a non-main thread, and
// exit_group while another thread sleeps in sigwait.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); exit(1); } } while (0)

static volatile sig_atomic_t got, code, val;
static void handler(int s, siginfo_t *si, void *u) {
    (void)u;
    got = s, code = si->si_code, val = si->si_value.sival_int;
}

static atomic_int thread_calls;
static void notify(union sigval v) {
    if (v.sival_int == 77) atomic_fetch_add(&thread_calls, 1);
}

static void *waiter(void *a) {
    sigset_t *set = a;
    siginfo_t si;
    int s = sigwaitinfo(set, &si);
    return (void *)(long)(s == SIGUSR1 ? si.si_code : -100);
}

static void *forever(void *a) {
    sigset_t *set = a;
    int s;
    sigwait(set, &s);
    return NULL;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    // SIGEV_SIGNAL with SA_SIGINFO: si_code SI_TIMER and si_value.
    struct sigaction sa = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO};
    sigaction(SIGRTMIN + 1, &sa, NULL);
    timer_t t;
    struct sigevent ev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGRTMIN + 1, .sigev_value.sival_int = 42};
    CHECK(timer_create(CLOCK_MONOTONIC, &ev, &t) == 0);
    struct itimerspec its = {.it_value.tv_nsec = 20000000}, cur;
    CHECK(timer_settime(t, 0, &its, NULL) == 0);
    CHECK(timer_gettime(t, &cur) == 0 && cur.it_value.tv_nsec > 0 && cur.it_value.tv_nsec <= 20000000);
    for (int i = 0; i < 100 && !got; i++) usleep(5000);
    CHECK(got == SIGRTMIN + 1 && code == SI_TIMER && val == 42);
    CHECK(timer_gettime(t, &cur) == 0 && cur.it_value.tv_sec == 0 && cur.it_value.tv_nsec == 0);
    // Absolute deadline on CLOCK_REALTIME.
    got = 0;
    timer_t tr;
    CHECK(timer_create(CLOCK_REALTIME, &ev, &tr) == 0);
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    its.it_value = now;
    its.it_value.tv_nsec += 30000000;
    if (its.it_value.tv_nsec >= 1000000000) its.it_value.tv_sec++, its.it_value.tv_nsec -= 1000000000;
    CHECK(timer_settime(tr, TIMER_ABSTIME, &its, NULL) == 0);
    CHECK(timer_gettime(tr, &cur) == 0 && cur.it_value.tv_sec == 0 && cur.it_value.tv_nsec > 0);
    for (int i = 0; i < 100 && !got; i++) usleep(5000);
    CHECK(got == SIGRTMIN + 1);
    CHECK(timer_delete(tr) == 0);
    // Periodic timer with the signal blocked: overruns accumulate.
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGRTMIN + 1);
    sigprocmask(SIG_BLOCK, &set, NULL);
    struct itimerspec per = {.it_value.tv_nsec = 5000000, .it_interval.tv_nsec = 5000000};
    CHECK(timer_settime(t, 0, &per, NULL) == 0);
    usleep(100000);
    siginfo_t si;
    CHECK(sigwaitinfo(&set, &si) == SIGRTMIN + 1 && si.si_code == SI_TIMER && si.si_value.sival_int == 42);
    CHECK(si.si_overrun >= 3);
    CHECK(timer_getoverrun(t) >= 0);
    CHECK(timer_delete(t) == 0);
    CHECK(timer_delete(t) == -1 && errno == EINVAL);
    sigprocmask(SIG_UNBLOCK, &set, NULL);
    printf("signal timers ok\n");
    // SIGEV_THREAD (glibc helper thread + sigwaitinfo on SIGTIMER).
    struct sigevent te = {.sigev_notify = SIGEV_THREAD, .sigev_notify_function = notify, .sigev_value.sival_int = 77};
    CHECK(timer_create(CLOCK_MONOTONIC, &te, &t) == 0);
    struct itimerspec rep = {.it_value.tv_nsec = 10000000, .it_interval.tv_nsec = 10000000};
    CHECK(timer_settime(t, 0, &rep, NULL) == 0);
    for (int i = 0; i < 200 && atomic_load(&thread_calls) < 3; i++) usleep(5000);
    CHECK(atomic_load(&thread_calls) >= 3);
    CHECK(timer_delete(t) == 0);
    printf("thread timers ok\n");
    // sigwaitinfo in a second thread; the signal is blocked in every thread.
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    sigprocmask(SIG_BLOCK, &set, NULL);
    pthread_t th;
    pthread_create(&th, NULL, waiter, &set);
    usleep(20000);
    kill(getpid(), SIGUSR1);
    void *r;
    pthread_join(th, &r);
    CHECK((long)r == SI_USER);
    // exit_group with a thread parked in sigwait must not hang.
    pid_t pid = fork();
    if (pid == 0) {
        pthread_create(&th, NULL, forever, &set);
        usleep(20000);
        exit(5);
    }
    int st;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 5);
    // ... and SIGKILL of such a process.
    pid = fork();
    if (pid == 0) {
        pthread_create(&th, NULL, forever, &set);
        int s;
        sigwait(&set, &s);
        exit(0);
    }
    usleep(20000);
    kill(pid, SIGKILL);
    CHECK(waitpid(pid, &st, 0) == pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);
    printf("sigwait ok\n");
    printf("TEST PASS timer\n");
    return 0;
}
