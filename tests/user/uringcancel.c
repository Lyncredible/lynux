// Cancelling io_uring requests: by user data, descriptor, registered file
// and operation, with ASYNC_CANCEL and IORING_REGISTER_SYNC_CANCEL.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/io_uring.h>
#include <linux/time_types.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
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
    char s[32][32];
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
// 1 and 2 read a, 3 polls a, 4 reads b, 5 is a timeout, 6 reads registered
// file 0 (a), 7 receives from b's other end, linked to 8.
static void start(void) {
    static struct __kernel_timespec t = {100, 0};
    struct io_uring_sqe *s;
    for (int i = 1; i < 3; i++)
        s = next(IORING_OP_READ, a[0], i), s->addr = (long)in, s->len = 10, s->off = -1;
    s = next(IORING_OP_POLL_ADD, a[0], 3), s->poll32_events = POLLIN;
    s = next(IORING_OP_READ, b[0], 4), s->addr = (long)in, s->len = 10, s->off = -1;
    s = next(IORING_OP_TIMEOUT, -1, 5), s->addr = (long)&t, s->len = 1;
    s = next(IORING_OP_READ, 0, 6), s->addr = (long)in, s->len = 10, s->off = -1, s->flags = IOSQE_FIXED_FILE;
    s = next(IORING_OP_RECV, b[1], 7), s->addr = (long)in, s->len = 10, s->flags = IOSQE_IO_LINK;
    next(IORING_OP_NOP, -1, 8);
    go();
}
static void end(void) {
    next(IORING_OP_ASYNC_CANCEL, -1, 99)->cancel_flags = IORING_ASYNC_CANCEL_ANY;
    go(), printf("    left"), results();
}
enum { ALL = 1, FD = 2, ANY = 4, FIXED = 8, UD = 16, OP = 32 };
static const struct { const char *name; int fd, flags; unsigned long addr; int op; } t[] = {
    {"user data 2", -1, 0, 2, 0}, {"user data 2, said", -1, UD, 2, 0}, {"none such", -1, 0, 77, 0}, {"none such, all", -1, ALL, 77, 0},
    {"descriptor a", 'a', FD, 0, 0}, {"descriptor a, all", 'a', FD | ALL, 0, 0}, {"a and user data 2, all", 'a', FD | UD | ALL, 2, 0},
    {"registered file 0, all", 0, FD | FIXED | ALL, 0, 0}, {"registered file 0 alone", 0, FIXED, 4, 0}, {"registered file 9", 9, FD | FIXED, 0, 0},
    {"a bad descriptor", 99, FD, 0, 0}, {"reads", -1, OP, 0, IORING_OP_READ}, {"reads, all", -1, OP | ALL, 0, IORING_OP_READ},
    {"polls, all", -1, OP | ALL, 0, IORING_OP_POLL_ADD}, {"timeouts, all", -1, OP | ALL, 0, IORING_OP_TIMEOUT}, {"receives", -1, OP, 0, IORING_OP_RECV},
    {"nops", -1, OP, 0, IORING_OP_NOP}, {"operation 200", -1, OP, 0, 200}, {"operation 300", -1, OP, 0, 300}, {"reads of a, all", 'a', FD | OP | ALL, 0, IORING_OP_READ},
    {"reads with user data 4", -1, OP | UD | ALL, 4, IORING_OP_READ}, {"any", -1, ANY, 0, 0}, {"any, all", -1, ANY | ALL, 0, 0},
    {"any and descriptor", 'a', ANY | FD, 0, 0}, {"any and operation", -1, ANY | OP, 0, IORING_OP_READ}, {"any and user data", -1, ANY | UD, 2, 0},
    {"flag 64", -1, 64, 2, 0}, {"user data 5", -1, 0, 5, 0}, {"user data 7", -1, 0, 7, 0}, {"user data 8", -1, 0, 8, 0}, {"descriptor b, all", 'b', FD | ALL, 0, 0},
};
static int fdof(int k) { return t[k].fd == 'a' ? a[0] : t[k].fd == 'b' ? b[0] : t[k].fd; }
static long sync_cancel(struct io_uring_sync_cancel_reg *r, int n) {
    long x = syscall(SYS_io_uring_register, ring, IORING_REGISTER_SYNC_CANCEL, r, n);
    return x < 0 ? -errno : x;
}
// A receive (7) with a link timeout (8), and a nop (9) behind them.
static void timed(void) {
    static struct __kernel_timespec w = {0, 300000000};
    static const struct { const char *name; int op, flags; unsigned long addr; int key; } c[] = {
        {"nothing", IORING_OP_NOP, 0, 0, 0}, {"any", IORING_OP_ASYNC_CANCEL, ANY, 0, 0}, {"the receive", IORING_OP_ASYNC_CANCEL, 0, 7, 0}, {"the timeout", IORING_OP_ASYNC_CANCEL, 0, 8, 0},
        {"link timeouts, all", IORING_OP_ASYNC_CANCEL, OP | ALL, 0, IORING_OP_LINK_TIMEOUT}, {"receives, all", IORING_OP_ASYNC_CANCEL, OP | ALL, 0, IORING_OP_RECV}, {"timeouts, all", IORING_OP_ASYNC_CANCEL, OP | ALL, 0, IORING_OP_TIMEOUT},
        {"TIMEOUT_REMOVE of 8", IORING_OP_TIMEOUT_REMOVE, 0, 8, 0}, {"TIMEOUT_REMOVE of 7", IORING_OP_TIMEOUT_REMOVE, 0, 7, 0}, {"POLL_REMOVE of 7", IORING_OP_POLL_REMOVE, 0, 7, 0}, {"SYNC_CANCEL of any", -1, ANY, 0, 0},
        {"SYNC_CANCEL of 7", -1, 0, 7, 0}, {"SYNC_CANCEL of 8", -1, 0, 8, 0}, {"data", -2, 0, 0, 0},
    };
    for (int k = 0; k < (int)(sizeof c / sizeof *c); k++)
        for (int two = 0; two < 2; two++) {
            struct io_uring_sqe *s;
            for (int j = 0; j <= two; j++) {
                s = next(IORING_OP_RECV, b[j], 7 + 10 * j), s->addr = (long)in, s->len = 10, s->flags = IOSQE_IO_LINK;
                s = next(IORING_OP_LINK_TIMEOUT, -1, 8 + 10 * j), s->addr = (long)&w, s->len = 1, s->flags = IOSQE_IO_LINK;
                next(IORING_OP_NOP, -1, 9 + 10 * j);
            }
            go(), printf("  %s%s:", c[k].name, two ? ", two of them" : "");
            if (c[k].op == -1) {
                struct io_uring_sync_cancel_reg r = {.addr = c[k].addr, .fd = -1, .flags = c[k].flags, .timeout = {-1, -1}};
                printf(" (%ld)", sync_cancel(&r, 1));
            } else if (c[k].op == -2)
                write(b[1], "x", 1);
            else
                s = next(c[k].op, -1, 50), s->addr = c[k].addr, s->cancel_flags = c[k].flags, s->len = c[k].key, go();
            results(), usleep(330000), go(), printf("    later"), results();
        }
}
// What is linked behind a request that is cancelled, or a timeout that ends
// by a number of completions.
static void behind(void) {
    static struct __kernel_timespec w = {0, 100000000}, far = {100, 0}, at;
    struct io_uring_sqe *s;
    for (int k = 0; k < 6; k++) {
        const char *n[] = {"linked, cancelled", "hard linked, cancelled", "linked, timed out", "hard linked, timed out", "hard linked, SYNC_CANCEL", "hard linked, any"};
        int hard = k & 1 || k == 4 ? IOSQE_IO_HARDLINK : IOSQE_IO_LINK;
        s = next(IORING_OP_RECV, b[0], 7), s->addr = (long)in, s->len = 10, s->flags = hard;
        if (k == 2 || k == 3)
            s = next(IORING_OP_LINK_TIMEOUT, -1, 8), s->addr = (long)&w, s->len = 1, s->flags = hard;
        next(IORING_OP_NOP, -1, 9)->flags = IOSQE_IO_LINK, next(IORING_OP_NOP, -1, 10);
        go(), printf("  %s:", n[k]);
        struct io_uring_sync_cancel_reg r = {.addr = 7, .fd = -1, .timeout = {-1, -1}};
        if (k < 2 || k == 5)
            s = next(IORING_OP_ASYNC_CANCEL, -1, 50), s->addr = 7, s->cancel_flags = k == 5 ? ANY : 0, go();
        else if (k == 4)
            sync_cancel(&r, 1);
        else
            usleep(130000);
        results();
    }
    for (int k = 0; k < 4; k++) {
        const char *n[] = {"alone", "linked", "hard linked", "with a link timeout"};
        s = next(IORING_OP_TIMEOUT, -1, 7), s->addr = (long)&far, s->len = 1, s->off = 2, s->flags = k == 0 ? 0 : k == 2 ? IOSQE_IO_HARDLINK : IOSQE_IO_LINK;
        if (k == 3)
            s = next(IORING_OP_LINK_TIMEOUT, -1, 8), s->addr = (long)&w, s->len = 1, s->flags = IOSQE_IO_LINK;
        if (k)
            next(IORING_OP_NOP, -1, 9);
        go(), next(IORING_OP_NOP, -1, 50), go(), printf("  after two, %s:", n[k]), results(), next(IORING_OP_NOP, -1, 51), go(), printf("    then"), results(), usleep(k == 3 ? 130000 : 0), printf("    later"), results();
    }
    for (int k = 0; k < 3; k++) {
        clock_gettime(k == 2 ? CLOCK_REALTIME : CLOCK_MONOTONIC, (void *)&at), at.tv_sec += k == 0 ? -1 : 0, at.tv_nsec += k ? 60000000 : 0;
        if (at.tv_nsec >= 1000000000)
            at.tv_sec++, at.tv_nsec -= 1000000000;
        s = next(IORING_OP_RECV, b[0], 7), s->addr = (long)in, s->len = 10, s->flags = IOSQE_IO_LINK;
        s = next(IORING_OP_LINK_TIMEOUT, -1, 8), s->addr = (long)&at, s->len = 1, s->timeout_flags = IORING_TIMEOUT_ABS | (k == 2 ? IORING_TIMEOUT_REALTIME : 0);
        go(), printf("  absolute, %s:", k == 0 ? "past" : k == 1 ? "60 ms" : "60 ms, CLOCK_REALTIME"), results(), usleep(90000), printf("    later"), results();
    }
    for (int k = 0; k < 3; k++) {
        static struct __kernel_timespec bad = {0, -1};
        s = next(IORING_OP_RECV, b[0], 7), s->addr = (long)in, s->len = 10, s->flags = IOSQE_IO_LINK;
        s = next(IORING_OP_LINK_TIMEOUT, -1, 8), s->addr = (long)(k == 0 ? &bad : &w), s->len = k == 1 ? 2 : 1, s->timeout_flags = k == 2 ? 64 : 0;
        go(), printf("  bad %d:", k), results(), end();
    }
    s = next(IORING_OP_LINK_TIMEOUT, -1, 8), s->addr = (long)&w, s->len = 1, go(), printf("  alone:"), results();
    s = next(IORING_OP_RECV, b[0], 7), s->addr = (long)in, s->len = 10, s->flags = IOSQE_IO_LINK;
    for (int i = 0; i < 2; i++)
        s = next(IORING_OP_LINK_TIMEOUT, -1, 8 + i), s->addr = (long)&w, s->len = 1, s->flags = i ? 0 : IOSQE_IO_LINK;
    go(), printf("  two on one:"), results(), usleep(130000), printf("    later"), results(), end();
}
// IORING_TIMEOUT_ETIME_SUCCESS (32) and MULTISHOT (64).
static void more(void) {
    static struct __kernel_timespec w = {0, 40000000};
    static const struct { const char *name; int flags, off, link; } c[] = {
        {"plain", 0, 0, 1}, {"success", 32, 0, 1}, {"3 times", 64, 3, 0}, {"3 times, linked", 64, 3, 1}, {"3 times, success, linked", 96, 3, 1}, {"for ever", 64, 0, 0}, {"for ever, linked", 64, 0, 1},
        {"absolute, 3 times", 65, 3, 0}, {"two clocks", 12, 0, 0}, {"CLOCK_BOOTTIME", 4, 0, 0}, {"UPDATE", 2, 0, 0}, {"flag 16", 16, 0, 0}, {"flag 128", 128, 0, 0},
    };
    struct io_uring_sqe *s;
    for (int k = 0; k < (int)(sizeof c / sizeof *c); k++) {
        s = next(IORING_OP_TIMEOUT, -1, 7), s->addr = (long)&w, s->len = 1, s->off = c[k].off, s->timeout_flags = c[k].flags, s->flags = c[k].link ? IOSQE_IO_LINK : 0;
        if (c[k].link)
            next(IORING_OP_NOP, -1, 9);
        go(), printf("  %s:", c[k].name), results();
        for (int i = 0; i < 4; i++) {
            usleep(i ? 40000 : 20000), go(), printf("   ");
            for (unsigned h = *U(p.cq_off.head); h != *U(p.cq_off.tail); h++)
                printf(" flags %x", ((struct io_uring_cqe *)(rq + p.cq_off.cqes))[h & *U(p.cq_off.ring_mask)].flags);
            results();
        }
        end();
    }
    for (int k = 0; k < 2; k++) {
        s = next(IORING_OP_RECV, b[0], 7), s->addr = (long)in, s->len = 10, s->flags = IOSQE_IO_LINK;
        s = next(IORING_OP_LINK_TIMEOUT, -1, 8), s->addr = (long)&w, s->len = 1, s->timeout_flags = k ? 64 : 32, s->flags = IOSQE_IO_LINK, next(IORING_OP_NOP, -1, 9);
        go(), usleep(60000), printf("  link timeout, flag %d:", k ? 64 : 32), results(), end();
    }
}
int main(void) {
    setvbuf(stdout, 0, _IOFBF, 65536);
    ring = syscall(SYS_io_uring_setup, 32, &p);
    rq = mmap(0, p.cq_off.cqes + p.cq_entries * 16, 3, MAP_SHARED, ring, 0);
    sqes = mmap(0, p.sq_entries * 64, 3, MAP_SHARED, ring, IORING_OFF_SQES);
    socketpair(AF_UNIX, SOCK_STREAM, 0, a), socketpair(AF_UNIX, SOCK_STREAM, 0, b);
    syscall(SYS_io_uring_register, ring, IORING_REGISTER_FILES, &a[0], 1);
    const int N = sizeof t / sizeof *t;
    puts("case: ASYNC_CANCEL");
    for (int k = 0; k < N; k++) {
        start();
        struct io_uring_sqe *s = next(IORING_OP_ASYNC_CANCEL, fdof(k), 50);
        s->cancel_flags = t[k].flags, s->addr = t[k].addr, s->len = t[k].op;
        go(), printf("  %s:", t[k].name), results(), end();
    }
    puts("case: other fields");
    for (int k = 0; k < 5; k++) {
        start();
        struct io_uring_sqe *s = next(IORING_OP_ASYNC_CANCEL, -1, 50);
        s->addr = 2;
        k == 0 ? s->len = 5 : k == 1 ? s->off = 1 : k == 2 ? s->splice_fd_in = 1 : k == 3 ? s->ioprio = 1 : (s->flags = IOSQE_BUFFER_SELECT);
        go(), printf("  %d:", k), results(), end();
    }
    struct io_uring_sqe *q = next(IORING_OP_ASYNC_CANCEL, 0, 50);
    start(), q = next(IORING_OP_ASYNC_CANCEL, 0, 50), q->cancel_flags = FD | ALL, q->flags = IOSQE_FIXED_FILE, go(), printf("  IOSQE_FIXED_FILE:"), results(), end();
    puts("case: SYNC_CANCEL");
    for (int k = 0; k < N; k++) {
        start();
        struct io_uring_sync_cancel_reg r = {.addr = t[k].addr, .fd = fdof(k), .flags = t[k].flags, .timeout = {-1, -1}, .opcode = t[k].op};
        printf("  %s: %ld,", t[k].name, sync_cancel(&r, 1)), results(), end();
    }
    struct io_uring_sync_cancel_reg r = {.addr = 77, .fd = -1, .timeout = {-1, -1}};
    printf("  two %ld", sync_cancel(&r, 2)), printf(", none %ld", sync_cancel(&r, 0)), printf(", null %ld", sync_cancel(0, 1)), printf(", bad %ld", sync_cancel((void *)8, 1));
    r.pad[3] = 1, printf(", pad %ld", sync_cancel(&r, 1)), r.pad[3] = 0, r.pad2[1] = 1, printf(", pad2 %ld", sync_cancel(&r, 1)), r.pad2[1] = 0;
    r.timeout.tv_sec = 0, r.timeout.tv_nsec = 2000000000, printf(", bad time %ld", sync_cancel(&r, 1)), r.timeout.tv_nsec = 1000, printf(", short time %ld\n", sync_cancel(&r, 1));
    puts("case: link timeouts"), timed();
    puts("case: behind"), behind();
    puts("case: timeout flags"), more();
    puts("TEST PASS uringcancel");
}
