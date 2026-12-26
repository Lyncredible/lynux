// epoll's ready list: which events edge-triggered entries tell of, how often,
// and the order of events.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/signalfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static int ep;
static char buf[1 << 20];
static void add(int fd, unsigned ev, unsigned d) {
    if (epoll_ctl(ep, EPOLL_CTL_ADD, fd, &(struct epoll_event){ev, {.u32 = d}}))
        printf(" (add %d)", errno);
}
static void mod(int fd, unsigned ev, unsigned d) { epoll_ctl(ep, EPOLL_CTL_MOD, fd, &(struct epoll_event){ev, {.u32 = d}}); }
static void take(const char *what, int max) {
    struct epoll_event e[16];
    usleep(3000);
    int n = epoll_wait(ep, e, max, 0);
    printf("  %s:", what);
    for (int i = 0; i < n; i++)
        printf(" %d/%x", e[i].data.u32, e[i].events);
    puts(n < 0 ? " error" : "");
}
// Something ready elsewhere.
static void unrelated(void) {
    int e = eventfd(0, 0), p[2];
    eventfd_write(e, 1), pipe(p), write(p[1], "x", 1), read(p[0], buf, 1), close(e), close(p[0]), close(p[1]);
}
static void et(const char *what, int rd, int wr, int n) {
    printf("case: edge, %s\n", what);
    ep = epoll_create1(0), add(rd, EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET, 1);
    take("added", 8), take("again", 8);
    write(wr, buf, n), take("written", 8), take("again", 8), unrelated(), take("something else", 8);
    write(wr, buf, n), take("written more", 8), write(wr, buf, n), write(wr, buf, n), take("twice", 8);
    read(rd, buf, 1), take("read some", 8), fcntl(rd, F_SETFL, O_NONBLOCK);
    while (read(rd, buf, sizeof buf) > 0)
        ;
    take("read all", 8), write(wr, buf, n), read(rd, buf, sizeof buf), take("written and read", 8);
    write(wr, buf, n), take("written", 8), mod(rd, EPOLLIN | EPOLLET, 2), take("MOD", 8), take("again", 8), mod(rd, EPOLLOUT | EPOLLET, 3), take("MOD, out", 8);
    mod(rd, EPOLLIN | EPOLLRDHUP | EPOLLET, 4), take("MOD, in", 8), read(rd, buf, sizeof buf), shutdown(wr, SHUT_WR), take("shut down", 8), close(wr), take("closed", 8), take("again", 8), close(ep);
}
static int ev2, got;
static void *run(void *x) {
    struct epoll_event e[4];
    for (;;) {
        int m = epoll_wait(ep, e, 4, 3000), stop = m <= 0;
        for (int i = 0; i < m; i++)
            if (e[i].data.u32 == 2)
                stop = 1;
            else
                while (read(ev2, &(long){0}, 8) == 8)
                    __atomic_add_fetch(&got, 1, __ATOMIC_SEQ_CST);
        if (stop)
            return x;
    }
}
int main(void) {
    int s[2], p[2], q[4][2];
    setvbuf(stdout, 0, _IONBF, 0), alarm(40), signal(SIGPIPE, SIG_IGN);
    pipe(p), et("a pipe", p[0], p[1], 100);
    socketpair(AF_UNIX, SOCK_STREAM, 0, s), et("a unix stream", s[0], s[1], 100);
    socketpair(AF_UNIX, SOCK_DGRAM, 0, s), et("unix datagrams", s[0], s[1], 100);
    socketpair(AF_UNIX, SOCK_SEQPACKET, 0, s), et("unix packets", s[0], s[1], 100);
    int e = eventfd(0, 0);
    memset(buf, 0, 8), buf[0] = 1, et("an eventfd", e, dup(e), 8), memset(buf, 0, 8);
    puts("case: edge, writing");
    for (int k = 0; k < 2; k++) {
        k ? pipe(p) : (socketpair(AF_UNIX, SOCK_STREAM, 0, s), p[0] = s[0], p[1] = s[1]);
        ep = epoll_create1(0), add(p[1], EPOLLOUT | EPOLLET, 1), fcntl(p[1], F_SETFL, O_NONBLOCK), printf(" %s\n", k ? "a pipe" : "a unix stream");
        take("added", 8), write(p[1], buf, 10), take("written", 8), read(p[0], buf, 5), take("read", 8);
        while (write(p[1], buf, 4096) > 0)
            ;
        take("filled", 8), read(p[0], buf, 100), take("read 100", 8), read(p[0], buf, 4096), take("read a page", 8), fcntl(p[0], F_SETFL, O_NONBLOCK);
        while (read(p[0], buf, sizeof buf) > 0)
            ;
        take("emptied", 8), take("again", 8), close(p[0]), take("closed", 8), close(p[1]), close(ep);
    }
    puts("case: order");
    for (int k = 0; k < 4; k++) {
        const char *n[] = {"level", "edge", "ONESHOT", "mixed"};
        unsigned f[] = {0, EPOLLET, EPOLLONESHOT, 0};
        ep = epoll_create1(0), printf(" %s\n", n[k]);
        for (int i = 0; i < 4; i++)
            pipe(q[i]), add(q[i][0], EPOLLIN | f[k] | (k == 3 && i & 1 ? EPOLLET : 0), i + 1);
        write(q[2][1], "x", 1), write(q[0][1], "x", 1), write(q[3][1], "x", 1), take("3, 1, 4 written", 8), take("again", 8);
        write(q[1][1], "x", 1), take("2 written", 8), take("two at most", 2), take("two at most", 2), take("two at most", 2);
        write(q[2][1], "x", 1), write(q[0][1], "x", 1), take("3, 1 written", 8), read(q[0][0], buf, 9), take("1 read", 8), write(q[0][1], "x", 1), take("1 written", 8);
        mod(q[3][0], EPOLLIN | f[k], 4), take("MOD of 4", 8), mod(q[1][0], EPOLLIN | f[k], 2), mod(q[0][0], EPOLLIN | f[k], 1), take("MOD of 2, 1", 8);
        epoll_ctl(ep, EPOLL_CTL_DEL, q[2][0], 0), take("3 deleted", 8), add(q[2][0], EPOLLIN | f[k], 3), take("added", 8);
        for (int i = 0; i < 4; i++)
            close(q[i][0]), close(q[i][1]);
        close(ep);
    }
    puts("case: ready when added");
    ep = epoll_create1(0);
    for (int i = 0; i < 4; i++)
        pipe(q[i]), write(q[i][1], "x", 1);
    add(q[3][0], EPOLLIN, 4), add(q[1][0], EPOLLIN | EPOLLET, 2), add(q[0][0], EPOLLIN, 1), add(q[2][0], EPOLLIN | EPOLLONESHOT, 3), take("4, 2, 1, 3", 8), take("again", 8), close(ep);
    puts("case: nested");
    int in = epoll_create1(0);
    epoll_ctl(in, EPOLL_CTL_ADD, q[0][0], &(struct epoll_event){EPOLLIN, {.u32 = 9}});
    ep = epoll_create1(0), add(in, EPOLLIN | EPOLLET, 1), take("added", 8), take("again", 8), write(q[0][1], "x", 1), take("written", 8), unrelated(), take("something else", 8), read(q[0][0], buf, 9), take("read", 8), write(q[0][1], "x", 1), take("written", 8);
    struct epoll_event ev;
    epoll_wait(in, &ev, 1, 0), take("the inner one waited for", 8), close(ep), close(in);
    puts("case: two that wait");
    for (int k = 0; k < 4; k++) {
        const char *n[] = {"level", "edge", "EXCLUSIVE, one file each", "level, two events"};
        int r[2], eps[2] = {epoll_create1(0), 0};
        eps[1] = k == 2 ? epoll_create1(0) : eps[0], pipe(q[0]), pipe(q[1]), pipe(r), printf("  %s:", n[k]);
        for (int i = 0; i < (k == 2 ? 2 : 1); i++)
            ep = eps[i], add(q[0][0], EPOLLIN | (k == 1 ? EPOLLET : k == 2 ? EPOLLEXCLUSIVE : 0), 1);
        k == 3 ? add(q[1][0], EPOLLIN, 2) : 0;
        for (int i = 0; i < 2; i++)
            if (!fork()) {
                usleep(20000 * i);
                char c = '0' + epoll_wait(eps[i], &ev, 1, 200);
                write(r[1], &c, 1), usleep(100000), _exit(0);
            }
        usleep(60000), write(q[0][1], "x", 1), k == 3 ? write(q[1][1], "x", 1) : 0;
        char got[2];
        read(r[0], got, 1), read(r[0], got + 1, 1), printf(" %d told\n", (got[0] == '1') + (got[1] == '1'));
        while (wait(0) > 0)
            ;
        close(eps[0]), close(r[0]), close(r[1]);
    }
    puts("case: others");
    int t = timerfd_create(CLOCK_MONOTONIC, 0);
    sigset_t m;
    sigemptyset(&m), sigaddset(&m, SIGUSR1), sigaddset(&m, SIGUSR2), sigprocmask(SIG_BLOCK, &m, 0);
    int sf = signalfd(-1, &m, 0);
    ep = epoll_create1(0), add(t, EPOLLIN | EPOLLET, 1), add(sf, EPOLLIN | EPOLLET, 2);
    timerfd_settime(t, 0, &(struct itimerspec){{0, 30000000}, {0, 30000000}}, 0), usleep(35000), take("a timer", 8), take("again", 8), usleep(30000), take("a period later", 8);
    timerfd_settime(t, 0, &(struct itimerspec){}, 0), kill(getpid(), SIGUSR1), take("a signal", 8), take("again", 8), unrelated(), take("something else", 8), kill(getpid(), SIGUSR1), take("the same signal", 8), kill(getpid(), SIGUSR2), take("another", 8), close(ep);
    int mx = posix_openpt(O_RDWR | O_NOCTTY), sl;
    grantpt(mx), unlockpt(mx), sl = open(ptsname(mx), O_RDWR | O_NOCTTY);
    ep = epoll_create1(0), add(mx, EPOLLIN | EPOLLET, 1), add(sl, EPOLLIN | EPOLLET, 2), write(sl, "abc", 3), take("a terminal's output", 8), take("again", 8), unrelated(), take("something else", 8), write(mx, "a", 1), take("part of a line", 8), write(mx, "b\n", 2), take("a line", 8), unrelated(), take("something else", 8);
    close(ep), ep = epoll_create1(0), add(mx, EPOLLOUT | EPOLLET, 1), add(sl, EPOLLOUT | EPOLLET, 2), take("both, to write", 8), write(sl, "abc", 3), read(mx, buf, 99), take("the terminal's output read", 8);
    tcflow(sl, 0), take("stopped", 8), tcflow(sl, 1), take("started", 8), close(sl), take("the terminal closed", 8), close(ep), close(mx);
    puts("case: a full datagram queue");
    struct sockaddr_un un = {AF_UNIX, "\0epollready"};
    int r = socket(AF_UNIX, SOCK_DGRAM, 0), w = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0), n = 0;
    bind(r, (void *)&un, sizeof un), connect(w, (void *)&un, sizeof un);
    ep = epoll_create1(0), add(w, EPOLLOUT | EPOLLET, 1), take("added", 8);
    while (send(w, "x", 1, 0) == 1)
        n++;
    printf("  %d sent\n", n), take("full", 8), recv(r, buf, 9, 0), take("one read", 8), send(w, "x", 1, 0), take("one sent", 8), recv(r, buf, 9, 0), recv(r, buf, 9, 0), take("two read", 8), close(r), take("closed", 8), close(w), close(ep);
    puts("case: a FIFO open for both");
    mkfifo("/tmp/epollready", 0600);
    int b = open("/tmp/epollready", O_RDWR | O_NONBLOCK);
    ep = epoll_create1(0), add(b, EPOLLIN | EPOLLOUT | EPOLLET, 1), take("added", 8), write(b, "x", 1), take("written", 8), read(b, buf, 9), take("read", 8);
    while (write(b, buf, 4096) > 0)
        ;
    take("filled", 8), read(b, buf, 4096), take("a page read", 8), fcntl(b, F_SETPIPE_SZ, 1 << 17), take("larger", 8), close(ep), close(b), unlink("/tmp/epollready");
    puts("case: one file twice");
    int p2[2], p3;
    pipe(p2), p3 = dup(p2[0]), ep = epoll_create1(0), add(p2[0], EPOLLIN, 1), add(p3, EPOLLIN | EPOLLET, 2), write(p2[1], "x", 1), take("written", 8), take("again", 8), close(p2[0]), take("the first closed", 8), write(p2[1], "x", 1), take("written", 8), epoll_ctl(ep, EPOLL_CTL_DEL, p3, 0), write(p2[1], "x", 1), take("the second deleted", 8), close(ep);
    puts("case: a bad buffer");
    struct epoll_event *bad = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    mprotect((char *)bad + 4096, 4096, PROT_NONE), bad = (void *)((char *)bad + 4096 - sizeof *bad);
    for (int k = 0; k < 3; k++) {
        ep = epoll_create1(0), printf(" %s\n", k == 0 ? "level" : k == 1 ? "edge" : "ONESHOT");
        for (int i = 0; i < 3; i++)
            pipe(q[i]), add(q[i][0], EPOLLIN | (k == 1 ? EPOLLET : k == 2 ? EPOLLONESHOT : 0), i + 1), write(q[i][1], "x", 1);
        n = epoll_wait(ep, bad, 8, 0), printf("  %d, %d\n", n, n > 0 ? bad->data.u32 : -errno), n = epoll_wait(ep, (void *)(bad + 1), 8, 0), printf("  %d, %d\n", n, -errno), take("then", 8), take("again", 8), close(ep);
        for (int i = 0; i < 3; i++)
            close(q[i][0]), close(q[i][1]);
    }
    puts("case: many threads");
    ep = epoll_create1(0);
    int st[2];
    ev2 = eventfd(0, EFD_SEMAPHORE | EFD_NONBLOCK), pipe(st), add(ev2, EPOLLIN | EPOLLET, 1), add(st[0], EPOLLIN, 2);
    pthread_t th[4];
    for (int i = 0; i < 4; i++)
        pthread_create(&th[i], 0, run, 0);
    for (int i = 0; i < 20000; i++)
        eventfd_write(ev2, 1);
    for (int i = 0; i < 200 && __atomic_load_n(&got, __ATOMIC_SEQ_CST) < 20000; i++)
        usleep(10000);
    printf("  %d read\n", __atomic_load_n(&got, __ATOMIC_SEQ_CST)), write(st[1], "x", 1);
    for (int i = 0; i < 4; i++)
        pthread_join(th[i], 0);
    puts("TEST PASS epollready");
}
