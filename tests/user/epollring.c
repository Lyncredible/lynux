// epoll on io_uring rings: overflowed completions, DEFER_TASKRUN, level-triggered and nested entries; and children reaped by themselves.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/io_uring.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define DEFER (1 << 13 | 1 << 12)
static int fd, ep, top, lev, ev, other;
static char *g;
static struct io_uring_sqe *s;
static struct io_uring_params q;
#define AT(o) ((unsigned *)(g + (o)))
static int enter(int n, int min, int fl) { int r = syscall(SYS_io_uring_enter, fd, n, min, fl, 0, 0); return r < 0 ? -errno : r; }
static void put(int op, int f, void *addr, unsigned len) {
    unsigned t = *AT(q.sq_off.tail), k = t & 7;
    memset(s + k, 0, sizeof *s), s[k].opcode = op, s[k].fd = f, s[k].addr = (long)addr, s[k].len = len;
    AT(q.sq_off.array)[k] = k, __atomic_store_n(AT(q.sq_off.tail), t + 1, __ATOMIC_RELEASE);
}
static int reap(void) { int n = *AT(q.cq_off.tail) - *AT(q.cq_off.head); *AT(q.cq_off.head) += n; return n; }
static int one(int e) { struct epoll_event x = {0}; return epoll_wait(e, &x, 1, 0) == 1 ? x.events : 0; }
static void told(const char *w) {
    usleep(20000);
    int a = one(ep), n = 0, l = one(lev), t = one(top);
    for (int i = 0; i < 4; i++) eventfd_write(other, 1), eventfd_read(other, &(eventfd_t){0}), usleep(1000), n += !!one(ep);
    eventfd_t c = 0;
    if (eventfd_read(ev, &c)) c = 0;
    printf("  %s: edge %x, %d more, level %x, nested %x, eventfd %s\n", w, a, n, l, t, c ? "told" : "-");
}
static void add(int e, int f, unsigned m) { epoll_ctl(e, EPOLL_CTL_ADD, f, &(struct epoll_event){.events = m}); }
int main(void) {
    char b[8];
    int p[2];
    setvbuf(stdout, 0, _IOLBF, 0), alarm(50), other = eventfd(0, 0);
    for (int k = 0; k < 2; k++) {
        printf("case: %s ring\n", k ? "a DEFER_TASKRUN" : "a plain");
        memset(&q, 0, sizeof q), q.flags = k ? DEFER : 0, fd = syscall(SYS_io_uring_setup, 2, &q), close(fd);
        q.flags = IORING_SETUP_CQSIZE | (k ? DEFER : 0), q.cq_entries = 8;
        int m = 8;
        fd = syscall(SYS_io_uring_setup, m, &q);
        g = mmap(0, 4096, 3, MAP_SHARED, fd, 0), s = mmap(0, 4096, 3, MAP_SHARED, fd, IORING_OFF_SQES);
        ev = eventfd(0, EFD_NONBLOCK), syscall(SYS_io_uring_register, fd, IORING_REGISTER_EVENTFD, &ev, 1);
        ep = epoll_create1(0), lev = epoll_create1(0), top = epoll_create1(0), add(ep, fd, EPOLLIN | EPOLLET), add(lev, fd, EPOLLIN), add(top, lev, EPOLLIN | EPOLLET), pipe(p);
        told("idle");
        put(IORING_OP_NOP, 0, 0, 0), printf("  enter: %d\n", enter(1, 0, 0)), told("a completion"), printf("  reaped %d\n", reap()), told("none left");
        put(IORING_OP_READ, p[0], b, 1), printf("  enter: %d\n", enter(1, 0, 0)), told("a read waits"), write(p[1], "x", 1), told("it can go on"), printf("  enter: %d\n", enter(0, 0, IORING_ENTER_GETEVENTS)), told("after getevents"), printf("  reaped %d\n", reap()), told("none left");
        for (int i = 0; i < 8; i++) put(IORING_OP_NOP, 0, 0, 0);
        printf("  enter: %d\n", enter(8, 0, 0));
        for (int i = 0; i < 5; i++) put(IORING_OP_NOP, 0, 0, 0);
        printf("  enter: %d\n", enter(5, 0, 0)), told("13 in 8"), printf("  reaped %d\n", reap()), told("5 left over");
        printf("  enter: %d\n", enter(0, 0, IORING_ENTER_GETEVENTS)), told("moved in"), printf("  reaped %d\n", reap()), told("none left");
        close(fd), close(ep), close(lev), close(top), close(ev);
    }
    puts("case: a child reaped by itself");
    signal(SIGCHLD, SIG_IGN);
    pid_t c = fork();
    if (!c) pause();
    fd = syscall(SYS_pidfd_open, c, 0), ev = eventfd(0, EFD_NONBLOCK), ep = epoll_create1(0), lev = epoll_create1(0), top = epoll_create1(0), add(ep, fd, EPOLLIN | EPOLLET), add(lev, fd, EPOLLIN), add(top, lev, EPOLLIN | EPOLLET);
    told("lives"), kill(c, SIGKILL), told("gone"), told("later");
    puts("TEST PASS epollring");
}
