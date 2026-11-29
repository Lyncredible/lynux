// epoll: level/edge-triggered, ONESHOT, errors, close semantics, nested
// epoll, timeouts, and a thread waking a blocked epoll_wait.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); exit(1); } } while (0)

static int add(int ep, int fd, unsigned ev, unsigned long data) {
    struct epoll_event e = {.events = ev, .data.u64 = data};
    return epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e);
}

static long ms_since(struct timespec *a) {
    struct timespec b;
    clock_gettime(CLOCK_MONOTONIC, &b);
    return (b.tv_sec - a->tv_sec) * 1000 + (b.tv_nsec - a->tv_nsec) / 1000000;
}

static int wfd;
static void *writer(void *a) {
    (void)a;
    usleep(50000);
    CHECK(write(wfd, "x", 1) == 1);
    return NULL;
}

static void on_usr1(int s) { (void)s; }
static struct epoll_event *volatile bad = (void *)8;

// Count connections a listener holds without accept: connect `n` clients
// (nonblocking), then accept whatever was queued.
static int queued_after(int l, struct sockaddr_in *a, int n, int *cl) {
    for (int k = 0; k < n; k++) {
        cl[k] = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        connect(cl[k], (struct sockaddr *)a, sizeof *a);
        usleep(20000);
    }
    usleep(100000);
    int got = 0, c;
    while ((c = accept4(l, NULL, NULL, SOCK_NONBLOCK)) >= 0) {
        got++;
        close(c);
    }
    return got;
}

// listen(2) backlog: Linux queues backlog + 1 connections; later SYNs aren't
// admitted (dropped on Linux, reset on Lynux) until accept makes room.
static void backlog(void) {
    int l = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t al = sizeof a;
    CHECK(bind(l, (struct sockaddr *)&a, sizeof a) == 0 && getsockname(l, (struct sockaddr *)&a, &al) == 0);
    CHECK(listen(l, 2) == 0);
    int cl[8];
    CHECK(queued_after(l, &a, 6, cl) == 3);
    for (int k = 0; k < 6; k++) close(cl[k]);
    // Relisten with a smaller backlog: no stale spare admits more.
    CHECK(listen(l, 0) == 0);
    CHECK(queued_after(l, &a, 4, cl) == 1);
    for (int k = 0; k < 4; k++) close(cl[k]);
    close(l);
}

int main(int argc, char **argv) {
    (void)argc;
    signal(SIGPIPE, SIG_IGN);
    struct epoll_event ev[8];
    int ep = epoll_create1(EPOLL_CLOEXEC);
    CHECK(ep >= 0 && (fcntl(ep, F_GETFD) & FD_CLOEXEC));
    CHECK(epoll_create1(12345) == -1 && errno == EINVAL);
    CHECK(epoll_create(0) == -1 && errno == EINVAL);
    int ep2 = epoll_create(1);
    CHECK(ep2 >= 0);

    // Level-triggered pipe: reported while data remains.
    int p[2];
    CHECK(pipe(p) == 0);
    CHECK(add(ep, p[0], EPOLLIN, 7) == 0);
    CHECK(add(ep, p[0], EPOLLIN, 7) == -1 && errno == EEXIST);
    CHECK(epoll_wait(ep, ev, 8, 0) == 0);
    CHECK(write(p[1], "ab", 2) == 2);
    CHECK(epoll_wait(ep, ev, 8, 0) == 1 && ev[0].events == EPOLLIN && ev[0].data.u64 == 7);
    CHECK(epoll_wait(ep, ev, 8, 0) == 1);
    char b[16];
    CHECK(read(p[0], b, 16) == 2);
    CHECK(epoll_wait(ep, ev, 8, 0) == 0);

    // Errors.
    struct epoll_event e = {.events = EPOLLIN};
    CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, p[1], &e) == -1 && errno == ENOENT);
    CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, p[1], NULL) == -1 && errno == ENOENT);
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, ep, &e) == -1 && errno == EINVAL);
    CHECK(epoll_ctl(ep, 99, p[1], &e) == -1 && errno == EINVAL);
    CHECK(epoll_ctl(p[0], EPOLL_CTL_ADD, p[1], &e) == -1 && errno == EINVAL);
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, 999, &e) == -1 && errno == EBADF);
    int rf = open(argv[0], O_RDONLY);
    CHECK(rf >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, rf, &e) == -1 && errno == EPERM);
    close(rf);
    CHECK(epoll_wait(ep, ev, 0, 0) == -1 && errno == EINVAL);
    CHECK(epoll_wait(p[0], ev, 1, 0) == -1 && errno == EINVAL);

    // POLLOUT + MOD; HUP after the write end closes.
    CHECK(add(ep, p[1], EPOLLOUT, 8) == 0);
    CHECK(epoll_wait(ep, ev, 8, 0) == 1 && ev[0].events == EPOLLOUT && ev[0].data.u64 == 8);
    e.events = EPOLLIN;
    e.data.u64 = 9;
    CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, p[1], &e) == 0);
    CHECK(epoll_wait(ep, ev, 8, 0) == 0);
    CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, p[1], NULL) == 0);
    int q[2];
    CHECK(pipe(q) == 0);
    CHECK(add(ep2, q[0], EPOLLIN, 1) == 0);
    close(q[1]);
    CHECK(epoll_wait(ep2, ev, 8, 0) == 1 && (ev[0].events & EPOLLHUP));
    close(q[0]);
    // Closing the only descriptor removes the entry.
    CHECK(epoll_wait(ep2, ev, 8, 0) == 0);

    // A dup keeps the entry alive after the registered fd is closed.
    int s[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0);
    int d = dup(s[0]);
    CHECK(add(ep2, s[0], EPOLLIN, 42) == 0);
    close(s[0]);
    CHECK(write(s[1], "z", 1) == 1);
    CHECK(epoll_wait(ep2, ev, 8, 0) == 1 && ev[0].data.u64 == 42);
    CHECK(read(d, b, 1) == 1);
    close(d);
    CHECK(write(s[1], "z", 1) == -1 && errno == EPIPE); // socket closed: entry gone
    CHECK(epoll_wait(ep2, ev, 8, 0) == 0);
    close(s[1]);

    // Edge-triggered: one report per new arrival.
    int efd = eventfd(0, EFD_NONBLOCK);
    CHECK(add(ep2, efd, EPOLLIN | EPOLLET, 5) == 0);
    CHECK(epoll_wait(ep2, ev, 8, 0) == 0);
    uint64_t one = 1;
    CHECK(write(efd, &one, 8) == 8);
    CHECK(epoll_wait(ep2, ev, 8, 0) == 1 && ev[0].data.u64 == 5);
    CHECK(epoll_wait(ep2, ev, 8, 0) == 0); // still readable, no new edge
    CHECK(write(efd, &one, 8) == 8);
    CHECK(epoll_wait(ep2, ev, 8, 0) == 1);
    uint64_t got;
    CHECK(read(efd, &got, 8) == 8 && got == 2);
    CHECK(epoll_ctl(ep2, EPOLL_CTL_DEL, efd, NULL) == 0);

    // ONESHOT: disabled after one report until MOD re-arms it.
    CHECK(add(ep2, efd, EPOLLIN | EPOLLONESHOT, 6) == 0);
    CHECK(write(efd, &one, 8) == 8);
    CHECK(epoll_wait(ep2, ev, 8, 0) == 1);
    CHECK(epoll_wait(ep2, ev, 8, 0) == 0);
    e.events = EPOLLIN | EPOLLONESHOT;
    e.data.u64 = 6;
    CHECK(epoll_ctl(ep2, EPOLL_CTL_MOD, efd, &e) == 0);
    CHECK(epoll_wait(ep2, ev, 8, 0) == 1 && ev[0].data.u64 == 6);
    CHECK(epoll_ctl(ep2, EPOLL_CTL_DEL, efd, NULL) == 0);

    // maxevents limits the batch.
    int e1 = eventfd(1, 0), e2 = eventfd(1, 0), e3 = eventfd(1, 0);
    int ep3 = epoll_create1(0);
    CHECK(add(ep3, e1, EPOLLIN, 1) == 0 && add(ep3, e2, EPOLLIN, 2) == 0 && add(ep3, e3, EPOLLIN, 3) == 0);
    CHECK(epoll_wait(ep3, ev, 2, 0) == 2);
    CHECK(epoll_wait(ep3, ev, 8, 0) == 3);

    // Round-robin: repeated maxevents=1 waits reach every level-ready entry.
    int seen = 0;
    for (int k = 0; k < 3; k++) {
        CHECK(epoll_wait(ep3, ev, 1, 0) == 1);
        seen |= 1 << ev[0].data.u64;
    }
    CHECK(seen == 0xe);

    // A failed copy-out doesn't consume ONESHOT/ET deliveries.
    int e4 = eventfd(1, 0), e5 = eventfd(1, 0);
    int ep4 = epoll_create1(0);
    CHECK(add(ep4, e4, EPOLLIN | EPOLLONESHOT, 4) == 0);
    CHECK(epoll_wait(ep4, bad, 8, 0) == -1 && errno == EFAULT);
    CHECK(epoll_wait(ep4, ev, 8, 0) == 1 && ev[0].data.u64 == 4);
    CHECK(epoll_wait(ep4, ev, 8, 0) == 0);
    int ep5 = epoll_create1(0);
    CHECK(add(ep5, e5, EPOLLIN | EPOLLET, 5) == 0);
    CHECK(epoll_wait(ep5, bad, 8, 0) == -1 && errno == EFAULT);
    CHECK(epoll_wait(ep5, ev, 8, 0) == 1 && ev[0].data.u64 == 5);
    CHECK(epoll_wait(ep5, ev, 8, 0) == 0);

    // Nested: an epoll fd is readable when its set has ready entries; loops refused.
    CHECK(add(ep2, ep3, EPOLLIN, 77) == 0);
    CHECK(epoll_wait(ep2, ev, 8, 0) == 1 && ev[0].data.u64 == 77 && ev[0].events == EPOLLIN);
    CHECK(add(ep3, ep2, EPOLLIN, 0) == -1 && errno == ELOOP);

    // Timeout, and a thread's write waking a blocked wait.
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    CHECK(epoll_wait(ep, ev, 8, 100) == 0);
    long el = ms_since(&t0);
    CHECK(el >= 90 && el < 2000);
    wfd = p[1];
    pthread_t th;
    CHECK(pthread_create(&th, NULL, writer, NULL) == 0);
    CHECK(epoll_wait(ep, ev, 8, 5000) == 1 && ev[0].data.u64 == 7);
    pthread_join(th, NULL);
    CHECK(read(p[0], b, 16) == 1);

    // Signals interrupt the wait (EINTR); epoll_pwait's mask blocks them.
    struct sigaction sa = {.sa_handler = on_usr1};
    sigaction(SIGUSR1, &sa, NULL);
    timer_t tm;
    struct sigevent se = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1};
    struct itimerspec in50 = {.it_value.tv_nsec = 50000000};
    CHECK(timer_create(CLOCK_MONOTONIC, &se, &tm) == 0 && timer_settime(tm, 0, &in50, NULL) == 0);
    CHECK(epoll_wait(ep, ev, 8, 2000) == -1 && errno == EINTR);
    sigset_t blk;
    sigemptyset(&blk);
    sigaddset(&blk, SIGUSR1);
    CHECK(timer_settime(tm, 0, &in50, NULL) == 0);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    CHECK(epoll_pwait(ep, ev, 8, 200, &blk) == 0);
    CHECK(ms_since(&t0) >= 190);
    // The signal stayed pending and is delivered once the mask is restored.
    sigset_t pend;
    sigpending(&pend);
    CHECK(!sigismember(&pend, SIGUSR1));

    // epoll_pwait2 with a timespec.
    struct timespec ts = {0, 50000000};
    CHECK(epoll_pwait2(ep, ev, 8, &ts, NULL) == 0);
    ts.tv_nsec = -1;
    CHECK(epoll_pwait2(ep, ev, 8, &ts, NULL) == -1 && errno == EINVAL);
    CHECK(epoll_wait(ep, bad, 8, 0) == 0); // nothing to copy
    CHECK(write(p[1], "y", 1) == 1);
    CHECK(epoll_wait(ep, bad, 8, 0) == -1 && errno == EFAULT);
    backlog();
    printf("TEST PASS epoll\n");
    return 0;
}
