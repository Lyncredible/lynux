// io_uring work that leads to more of it, many times over: chains, and
// requests that wait for the ring itself.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/io_uring.h>
#include <linux/time_types.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <sys/wait.h>
#include <unistd.h>

#define U(o) ((unsigned *)(rq + (o)))
static struct io_uring_params p;
static struct io_uring_sqe *sqes;
static char *rq, in[100];
static int ring, a[2], b[2];
static struct io_uring_sqe *next(int op, int fd, unsigned long ud) {
    unsigned t = *U(p.sq_off.tail), i = t & *U(p.sq_off.ring_mask);
    sqes[i] = (struct io_uring_sqe){.opcode = op, .fd = fd, .user_data = ud};
    U(p.sq_off.array)[i] = i, *U(p.sq_off.tail) = t + 1;
    return &sqes[i];
}
static void go(void) {
    long r = syscall(SYS_io_uring_enter, ring, *U(p.sq_off.tail) - *U(p.sq_off.head), 0, IORING_ENTER_GETEVENTS, 0, 0);
    if (r < 0)
        printf(" (enter %d)", errno);
}
static int cmp(const void *x, const void *y) { return strcmp(x, y); }
static void results(void) {
    static char s[8192][32];
    int n = 0;
    usleep(2000), go();
    for (unsigned h = *U(p.cq_off.head); h != *U(p.cq_off.tail); h++) {
        struct io_uring_cqe *c = &((struct io_uring_cqe *)(rq + p.cq_off.cqes))[h & *U(p.cq_off.ring_mask)];
        snprintf(s[n++], 32, " %llu:%d", c->user_data, c->res);
    }
    *U(p.cq_off.head) = *U(p.cq_off.tail);
    qsort(s, n, 32, cmp);
    for (int i = 0; i < n; i++)
        fputs(s[i], stdout);
    puts("");
}

static int other;
static void setup(int n) {
    memset(&p, 0, sizeof p);
    ring = syscall(SYS_io_uring_setup, n, &p);
    rq = mmap(0, 65536 + p.cq_off.cqes + p.cq_entries * 16, 3, MAP_SHARED, ring, 0), sqes = mmap(0, p.sq_entries * 64, 3, MAP_SHARED, ring, IORING_OFF_SQES);
}

static void count(const char *what, int n) {
    // Completions by result.
    int res[4] = {}, v[4], k = 0;
    for (int i = 0; i < 20; i++)
        usleep(2000), go();
    for (unsigned h = *U(p.cq_off.head); h != *U(p.cq_off.tail); h++) {
        int r = ((struct io_uring_cqe *)(rq + p.cq_off.cqes))[h & *U(p.cq_off.ring_mask)].res, j = 0;
        while (j < k && v[j] != r)
            j++;
        if (j == k && k < 4)
            v[k++] = r;
        j < 4 ? res[j]++ : 0;
    }
    *U(p.cq_off.head) = *U(p.cq_off.tail);
    printf("  %s, %d:", what, n);
    for (int j = 0; j < k; j++)
        printf(" %d of %d", res[j], v[j]);
    puts("");
}
int main(void) {
    static const int n[] = {10, 100, 1000, 4000};
    static struct __kernel_timespec far = {100, 0};
    setvbuf(stdout, 0, _IONBF, 0), alarm(50);
    struct io_uring_sqe *s;
    puts("case: a chain");
    for (int k = 0; k < 4; k++)
        for (int hard = 0; hard < 3; hard++) {
            setup(4096);
            if (hard == 2)
                s = next(IORING_OP_TIMEOUT, -1, 1), s->addr = (long)&far, s->len = 1, s->off = 1, s->flags = IOSQE_IO_LINK;
            for (int i = 0; i < n[k]; i++)
                next(hard == 1 ? IORING_OP_CLOSE : IORING_OP_NOP, hard == 1 ? 999 : -1, 2)->flags = i == n[k] - 1 ? 0 : hard == 1 ? IOSQE_IO_HARDLINK : IOSQE_IO_LINK;
            go();
            if (hard == 2)
                next(IORING_OP_NOP, -1, 3), go();
            count(hard == 0 ? "linked" : hard == 1 ? "hard linked, failing" : "behind a counted timeout", n[k]), close(ring), munmap(rq, 65536 + p.cq_off.cqes + p.cq_entries * 16), munmap(sqes, p.sq_entries * 64);
        }
    puts("case: polls of the ring itself, linked to more");
    for (int k = 0; k < 3; k++) {
        setup(4096);
        for (int i = 0; i < n[k]; i++)
            next(IORING_OP_POLL_ADD, ring, 1)->poll32_events = POLLIN;
        for (int i = 0; i < n[k]; i++)
            s = next(IORING_OP_POLL_ADD, ring, 1), s->poll32_events = POLLIN, s->flags = IOSQE_IO_LINK, next(IORING_OP_POLL_ADD, ring, 1)->poll32_events = POLLIN;
        go(), next(IORING_OP_NOP, -1, 2), go(), count("polls", n[k]), close(ring);
    }
    puts("case: waits for an epoll file with the ring");
    for (int k = 0; k < 3; k++) {
        static struct epoll_event ev[4];
        int ep = epoll_create1(0);
        setup(4096), epoll_ctl(ep, EPOLL_CTL_ADD, ring, &(struct epoll_event){EPOLLIN, {.u32 = 1}});
        for (int i = 0; i < n[k]; i++)
            s = next(59, ep, 1), s->addr = (long)ev, s->len = 4;
        go(), next(IORING_OP_NOP, -1, 2), go(), count("epoll waits", n[k]), close(ring), close(ep);
    }
    puts("TEST PASS uringdeep");
}
