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

static atomic_int counted, release_thread;
static volatile pid_t target_tid;
static void counter(int s, siginfo_t *si, void *u) {
    (void)s, (void)si, (void)u;
    atomic_fetch_add(&counted, 1);
}
static void *tid_thread(void *a) {
    (void)a;
    target_tid = gettid();
    while (!atomic_load(&release_thread)) usleep(1000);
    return NULL;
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
    // timer_getoverrun reports the overrun of the last delivered signal.
    CHECK(timer_getoverrun(t) == si.si_overrun);
    CHECK(timer_delete(t) == 0);
    CHECK(timer_delete(t) == -1 && errno == EINVAL);
    sigprocmask(SIG_UNBLOCK, &set, NULL);
    // Two timers sharing one (RT) signal: both notifications arrive, each
    // with its own sigval, and nothing is left pending.
    int rs = SIGRTMIN + 2;
    sigemptyset(&set);
    sigaddset(&set, rs);
    sigprocmask(SIG_BLOCK, &set, NULL);
    timer_t ta, tb;
    struct sigevent ea = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = rs, .sigev_value.sival_int = 101};
    struct sigevent eb = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = rs, .sigev_value.sival_int = 202};
    CHECK(timer_create(CLOCK_MONOTONIC, &ea, &ta) == 0 && timer_create(CLOCK_MONOTONIC, &eb, &tb) == 0);
    struct itimerspec once = {.it_value.tv_nsec = 10000000};
    CHECK(timer_settime(ta, 0, &once, NULL) == 0 && timer_settime(tb, 0, &once, NULL) == 0);
    usleep(50000);
    struct timespec zero = {0, 0}, sec = {1, 0};
    int sum = 0;
    for (int k = 0; k < 2; k++) {
        CHECK(sigtimedwait(&set, &si, &sec) == rs && si.si_code == SI_TIMER);
        sum += si.si_value.sival_int;
    }
    CHECK(sum == 303);
    CHECK(sigtimedwait(&set, &si, &zero) == -1 && errno == EAGAIN);
    // Consumed without siginfo (NULL info): the timer can fire again.
    CHECK(timer_settime(ta, 0, &once, NULL) == 0);
    CHECK(sigtimedwait(&set, NULL, &sec) == rs);
    CHECK(timer_settime(ta, 0, &once, NULL) == 0);
    CHECK(sigtimedwait(&set, &si, &sec) == rs && si.si_value.sival_int == 101);
    timer_delete(ta);
    timer_delete(tb);
    sigprocmask(SIG_UNBLOCK, &set, NULL);
    // SIGEV_THREAD_ID whose target exited: dropped, not sent to the process.
    sa.sa_sigaction = counter;
    sigaction(SIGRTMIN + 3, &sa, NULL);
    pthread_t tt;
    CHECK(pthread_create(&tt, NULL, tid_thread, NULL) == 0);
    while (!target_tid) usleep(1000);
    struct sigevent et = {.sigev_notify = SIGEV_THREAD_ID, .sigev_signo = SIGRTMIN + 3};
    et._sigev_un._tid = target_tid;
    timer_t td;
    CHECK(timer_create(CLOCK_MONOTONIC, &et, &td) == 0);
    atomic_store(&release_thread, 1);
    pthread_join(tt, NULL);
    usleep(20000);
    struct itimerspec rep2 = {.it_value.tv_nsec = 5000000, .it_interval.tv_nsec = 5000000};
    CHECK(timer_settime(td, 0, &rep2, NULL) == 0);
    usleep(60000);
    timer_delete(td);
    CHECK(atomic_load(&counted) == 0);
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
