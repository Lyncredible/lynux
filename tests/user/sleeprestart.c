// Interrupted sleeps and waits, as Linux: nanosleep/clock_nanosleep,
// poll/ppoll, select/pselect6 and epoll_wait under a signal with a
// handler (with and without SA_RESTART), a stop/continue, and timeout
// write-back and validation for select, pselect6 and ppoll.
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static void on_alrm(int s) { (void)s; }
static void handler(int restart) {
    struct sigaction sa = {0};
    sa.sa_handler = on_alrm;
    sa.sa_flags = restart ? SA_RESTART : 0;
    sigaction(SIGALRM, &sa, NULL);
}
// SIGALRM after 50 ms.
static void alarm50(void) {
    struct itimerval it = {{0, 0}, {0, 50000}};
    setitimer(ITIMER_REAL, &it, NULL);
}
static int p[2];
static int ep;
// Raw ppoll and pselect6: glibc's wrappers pass a copy of the timeout.
static long rppoll(struct pollfd *f, int n, struct timespec *ts) { return syscall(SYS_ppoll, f, n, ts, NULL, 8); }
static long rpselect(int n, fd_set *w, struct timespec *ts) { return syscall(SYS_pselect6, n, NULL, w, NULL, ts, NULL); }
static void drain(void) {
    struct pollfd f = {.fd = p[0], .events = POLLIN};
    char c;
    while (poll(&f, 1, 0) == 1)
        if (read(p[0], &c, 1) <= 0)
            break;
}
// Each call waits 300 ms unless interrupted.
static long call(int which, int *slept) {
    long t0 = now_ms();
    long r = 0;
    switch (which) {
    case 0: {
        struct timespec ts = {0, 300000000}, rem = {9, 9};
        r = nanosleep(&ts, &rem);
        if (r < 0)
            printf("  rem sane %d\n", rem.tv_sec == 0 && rem.tv_nsec > 0 && rem.tv_nsec < 300000000);
        break;
    }
    case 1: {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        ts.tv_nsec += 300000000;
        if (ts.tv_nsec >= 1000000000) {
            ts.tv_sec++;
            ts.tv_nsec -= 1000000000;
        }
        r = -clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL);
        if (r) {
            errno = -r;
            r = -1;
        }
        break;
    }
    case 2: {
        struct pollfd f = {.fd = p[0], .events = POLLIN};
        r = poll(&f, 1, 300);
        break;
    }
    case 3: {
        struct pollfd f = {.fd = p[0], .events = POLLIN};
        struct timespec ts = {0, 300000000};
        r = rppoll(&f, 1, &ts);
        printf("  ppoll ts left sane %d\n", ts.tv_sec == 0 && ts.tv_nsec < 300000000);
        break;
    }
    case 4: {
        fd_set s;
        FD_ZERO(&s);
        FD_SET(p[0], &s);
        struct timeval tv = {0, 300000};
        r = select(p[0] + 1, &s, NULL, NULL, &tv);
        printf("  select tv left sane %d\n", tv.tv_sec == 0 && tv.tv_usec < 300000);
        break;
    }
    case 5: {
        struct epoll_event e;
        r = epoll_wait(ep, &e, 1, 300);
        break;
    }
    case 6: {
        char c;
        r = read(p[0], &c, 1);
        break;
    }
    }
    long dt = now_ms() - t0;
    // The read's end is timed by the writer, which began before `t0`.
    *slept = dt >= (which == 6 ? 150 : 290);
    return r;
}
static const char *names[] = {"nanosleep", "clock_nanosleep abs", "poll", "ppoll", "select", "epoll_wait", "read pipe"};

int main(void) {
    // Init ignores SIGSTOP from its own processes (as Linux), so run as
    // its child, like the Linux reference run.
    if (getpid() == 1) {
        pid_t c = fork();
        if (c > 0) {
            int st;
            while (waitpid(c, &st, 0) != c)
                ;
            return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
        }
    }
    printf("first\n");
    if (pipe(p))
        return 1;
    ep = epoll_create1(0);
    struct epoll_event e = {.events = EPOLLIN};
    epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &e);
    for (int restart = 0; restart < 2; restart++) {
        handler(restart);
        for (int w = 0; w < 7; w++) {
            if (w == 6) {
                // The read has no timeout: a writer ends it if it restarts.
                if (fork() == 0) {
                    usleep(300000);
                    if (write(p[1], "x", 1) < 0)
                        _exit(1);
                    _exit(0);
                }
            }
            alarm50();
            int slept;
            long r = call(w, &slept);
            printf("%s SA_RESTART=%d: %ld %s full %d\n", names[w], restart, r, r < 0 ? strerrorname_np(errno) : "",
                   slept);
            if (w == 6) {
                wait(NULL);
                drain();
            }
        }
    }
    // A stop and continue from another process: transparent everywhere
    // but epoll_wait.
    signal(SIGALRM, SIG_DFL);
    for (int w = 0; w < 7; w++) {
        pid_t me = getpid();
        if (fork() == 0) {
            usleep(50000);
            kill(me, SIGSTOP);
            usleep(20000);
            kill(me, SIGCONT);
            if (w == 6) {
                usleep(300000);
                if (write(p[1], "x", 1) < 0)
                    _exit(1);
            }
            _exit(0);
        }
        int slept;
        long r = call(w, &slept);
        printf("%s stop/cont: %ld %s full %d\n", names[w], r, r < 0 ? strerrorname_np(errno) : "", slept);
        wait(NULL);
        drain();
    }
    // Timeouts: write-back on success, zero and invalid values.
    fd_set s;
    FD_ZERO(&s);
    FD_SET(p[1], &s);
    struct timeval tv = {5, 0};
    long r = select(p[1] + 1, NULL, &s, NULL, &tv);
    printf("select ready: %ld tv left <5s %d >4s %d\n", r, tv.tv_sec < 5, tv.tv_sec >= 4);
    tv = (struct timeval){0, 0};
    r = select(p[1] + 1, NULL, &s, NULL, &tv);
    printf("select zero: %ld tv %ld %ld\n", r, (long)tv.tv_sec, (long)tv.tv_usec);
    tv = (struct timeval){-1, 0};
    r = select(1, NULL, NULL, NULL, &tv);
    printf("select negative: %ld %s\n", r, r < 0 ? strerrorname_np(errno) : "");
    tv = (struct timeval){0, -1};
    r = select(1, NULL, NULL, NULL, &tv);
    printf("select negative usec: %ld %s\n", r, r < 0 ? strerrorname_np(errno) : "");
    tv = (struct timeval){0, 2000000};
    long t0 = now_ms();
    r = select(1, NULL, NULL, NULL, &tv);
    printf("select usec 2e6: %ld %s ~2s %d tv %ld %ld\n", r, r < 0 ? strerrorname_np(errno) : "",
           now_ms() - t0 >= 1900, (long)tv.tv_sec, (long)tv.tv_usec);
    struct timespec ts = {0, 1000000000};
    r = rpselect(1, NULL, &ts);
    printf("pselect nsec 1e9: %ld %s\n", r, r < 0 ? strerrorname_np(errno) : "");
    ts = (struct timespec){0, 1000000000};
    struct pollfd f = {.fd = p[0], .events = POLLIN};
    r = rppoll(&f, 1, &ts);
    printf("ppoll nsec 1e9: %ld %s\n", r, r < 0 ? strerrorname_np(errno) : "");
    ts = (struct timespec){-1, 0};
    r = rppoll(&f, 1, &ts);
    printf("ppoll negative: %ld %s\n", r, r < 0 ? strerrorname_np(errno) : "");
    ts = (struct timespec){0, 20000000};
    r = rppoll(&f, 1, &ts);
    printf("ppoll timeout: %ld ts %ld %ld\n", r, (long)ts.tv_sec, ts.tv_nsec);
    tv = (struct timeval){0, 20000};
    r = select(1, NULL, NULL, NULL, &tv);
    printf("select timeout: %ld tv %ld %ld\n", r, (long)tv.tv_sec, (long)tv.tv_usec);
    ts = (struct timespec){5, 0};
    FD_ZERO(&s);
    FD_SET(p[1], &s);
    r = rpselect(p[1] + 1, &s, &ts);
    printf("pselect6 ready: %ld ts left <5s %d >4s %d\n", r, ts.tv_sec < 5, ts.tv_sec >= 4);
    ts = (struct timespec){0, 0};
    r = rpselect(p[1] + 1, &s, &ts);
    printf("pselect6 zero: %ld ts %ld %ld\n", r, (long)ts.tv_sec, ts.tv_nsec);
    f = (struct pollfd){.fd = p[1], .events = POLLOUT};
    ts = (struct timespec){5, 0};
    r = rppoll(&f, 1, &ts);
    printf("ppoll ready: %ld ts left <5s %d >4s %d\n", r, ts.tv_sec < 5, ts.tv_sec >= 4);
    printf("TEST PASS sleeprestart\n");
    return 0;
}
