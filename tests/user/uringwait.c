// io_uring's FUTEX_WAIT, FUTEX_WAKE, FUTEX_WAITV, WAITID and EPOLL_WAIT.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <linux/io_uring.h>
#include <linux/time_types.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

// Not in older headers.
enum { OP_WAITID = 50, OP_FUTEX_WAIT, OP_FUTEX_WAKE, OP_FUTEX_WAITV, OP_EPOLL_WAIT = 59 };
enum { SIZE_U32 = 2, PRIVATE = 128 };
struct waitv { unsigned long val, addr; unsigned flags, pad; };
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
static int ends_wait;
static void end(void) {
    next(IORING_OP_ASYNC_CANCEL, -1, 99)->cancel_flags = IORING_ASYNC_CANCEL_ANY;
    go(), usleep(ends_wait), printf("    left"), results();
}

static unsigned f[4];
static struct io_uring_sqe *fut(int op, unsigned *at, unsigned long val, unsigned long mask, unsigned long ud) {
    struct io_uring_sqe *s = next(op, SIZE_U32 | PRIVATE, ud);
    s->addr = (long)at, s->addr2 = val, s->addr3 = mask;
    return s;
}
static long wake(unsigned *at, int n) { return syscall(SYS_futex, at, FUTEX_WAKE_PRIVATE, n, 0, 0, 0); }
static void futexes(void) {
    struct io_uring_sqe *s;
    static struct __kernel_timespec w = {0, 30000000};
    puts("case: FUTEX_WAIT");
    fut(OP_FUTEX_WAIT, f, 0, ~0u, 1), go(), printf("  waits:"), results();
    printf("  futex(2) wakes %ld:", wake(f, 9)), results();
    fut(OP_FUTEX_WAIT, f, 5, ~0u, 1), go(), printf("  another value:"), results();
    for (int i = 1; i < 5; i++)
        fut(OP_FUTEX_WAIT, f, 0, i == 2 ? 2 : i == 3 ? 4 : ~0u, i);
    go(), fut(OP_FUTEX_WAKE, f, 1, ~0u, 10), go(), printf("  wake one:"), results();
    fut(OP_FUTEX_WAKE, f, 9, 4, 11), go(), printf("  wake by mask 4:"), results();
    fut(OP_FUTEX_WAKE, f, 0, ~0u, 12), go(), printf("  wake none:"), results();
    fut(OP_FUTEX_WAKE, f, 9, 8, 13), go(), printf("  wake by mask 8:"), results();
    fut(OP_FUTEX_WAKE, f, 9, ~0u, 14), go(), printf("  wake all:"), results();
    fut(OP_FUTEX_WAKE, f + 1, 9, ~0u, 15), go(), printf("  nobody there:"), results();
    fut(OP_FUTEX_WAIT, f, 0, ~0u, 1), fut(OP_FUTEX_WAKE, f, 1, ~0u, 2), go(), printf("  both in one batch:"), results();
    fut(OP_FUTEX_WAIT, f, 0, ~0u, 1)->flags = IOSQE_IO_LINK, next(IORING_OP_NOP, -1, 2), go(), printf("  linked:"), results();
    printf("    woken %ld:", wake(f, 1)), results();
    fut(OP_FUTEX_WAIT, f, 0, ~0u, 1)->flags = IOSQE_IO_LINK, s = next(IORING_OP_LINK_TIMEOUT, -1, 2), s->addr = (long)&w, s->len = 1, go(), printf("  link timeout:"), results();
    usleep(40000), printf("    later"), results(), printf("    still there %ld\n", wake(f, 9));
    fut(OP_FUTEX_WAIT, f, 0, ~0u, 1), go(), next(IORING_OP_ASYNC_CANCEL, -1, 9)->addr = 1, go(), printf("  cancelled:"), results(), printf("    still there %ld\n", wake(f, 9));
    fut(OP_FUTEX_WAIT, f, 0, ~0u, 1), go(), s = next(IORING_OP_ASYNC_CANCEL, -1, 9), s->cancel_flags = 32, s->len = OP_FUTEX_WAIT, go(), printf("  cancelled by operation:"), results(), end();
    fut(OP_FUTEX_WAIT, f, 0, ~0u, 1), go();
    printf("  requeued %ld,", syscall(SYS_futex, f, FUTEX_REQUEUE_PRIVATE, 0, 9L, f + 1, 0)), printf(" at the first %ld,", wake(f, 9)), printf(" at the second %ld:", wake(f + 1, 9)), results(), end();
    puts("case: bad futexes");
    for (int op = OP_FUTEX_WAIT; op <= OP_FUTEX_WAKE; op++) {
        const char *n[] = {"shared", "mask 0", "mask over 32 bits", "value over 32 bits", "len", "futex_flags", "buf_index", "file_index", "u8", "u16", "u64", "flag 64", "misaligned", "null", "unmapped", "ioprio", "IOSQE_FIXED_FILE", "numa"};
        for (int k = 0; k < (int)(sizeof n / sizeof *n); k++) {
            s = fut(op, f, 7, ~0u, 1);
            switch (k) {
            case 0: s->fd = SIZE_U32; break;
            case 1: s->addr3 = 0; break;
            case 2: s->addr3 = 1UL << 32; break;
            case 3: s->addr2 = 1UL << 32; break;
            case 4: s->len = 1; break;
            case 5: s->rw_flags = 1; break;
            case 6: s->buf_index = 1; break;
            case 7: s->file_index = 1; break;
            case 8: case 9: case 10: s->fd = PRIVATE | (k == 10 ? 3 : k - 8); break;
            case 11: s->fd |= 64; break;
            case 12: s->addr += 2; break;
            case 13: s->addr = 0; break;
            case 14: s->addr = 0x1000; break;
            case 15: s->ioprio = 1; break;
            case 16: s->flags = IOSQE_FIXED_FILE; break;
            case 17: s->fd |= 4; break;
            }
            go(), printf("  %s, %s:", op == OP_FUTEX_WAIT ? "wait" : "wake", n[k]), results();
        }
    }
    puts("case: FUTEX_WAITV");
    static struct waitv v[130];
    for (int k = 0; k < 19; k++) {
        const char *n[] = {"second woken", "first woken", "first value wrong", "second value wrong", "none", "129", "fd", "addr2", "addr3", "futex_flags", "null", "bad flags in one", "pad in one", "same twice", "cancelled", "one", "freed after", "128", "both woken"};
        for (int i = 0; i < 130; i++)
            v[i] = (struct waitv){0, (long)&f[i & 1], SIZE_U32 | PRIVATE, 0};
        f[0] = f[1] = 0;
        s = next(OP_FUTEX_WAITV, 0, 1), s->addr = (long)v, s->len = 2;
        switch (k) {
        case 2: v[0].val = 1; break;
        case 3: v[1].val = 1; break;
        case 4: s->len = 0; break;
        case 5: s->len = 129; break;
        case 6: s->fd = 3; break;
        case 7: s->addr2 = 1; break;
        case 8: s->addr3 = 1; break;
        case 9: s->rw_flags = 1; break;
        case 10: s->addr = 0; break;
        case 11: v[1].flags = 64; break;
        case 12: v[1].pad = 1; break;
        case 13: v[1].addr = (long)f; break;
        case 15: s->len = 1; break;
        case 17: s->len = 128; break;
        }
        go();
        if (k == 16)
            memset(v, 0xff, sizeof v);
        if (k == 14)
            next(IORING_OP_ASYNC_CANCEL, -1, 9)->addr = 1, go();
        printf("  %s:", n[k]), results();
        if (k == 18)
            fut(OP_FUTEX_WAKE, f + 1, 1, ~0u, 5), fut(OP_FUTEX_WAKE, f, 1, ~0u, 6), go(), printf("    ->"), results();
        printf("    wakes %ld", wake(k == 0 || k == 16 ? f + 1 : f, 1)), printf(" %ld:", wake(k == 0 || k == 16 ? f : f + 1, 1)), results(), end();
    }
}
static pid_t child(int code, int ms) {
    pid_t c = fork();
    if (!c) {
        usleep(ms * 1000);
        if (code < 0)
            raise(-code), usleep(50000);
        _exit(code);
    }
    return c;
}
static siginfo_t si;
static struct io_uring_sqe *wid(int which, int id, int opt, unsigned long ud) {
    struct io_uring_sqe *s = next(OP_WAITID, id, ud);
    s->len = which, s->file_index = opt, s->addr2 = (long)&si, memset(&si, 0x55, sizeof si);
    return s;
}
static void info(pid_t c) {
    if (si.si_signo == 0x55555555)
        puts("    untouched");
    else
        printf("    signo %d errno %d code %d pid %s uid %d status %d, after %x\n", si.si_signo, si.si_errno, si.si_code, si.si_pid == c ? "right" : si.si_pid ? "other" : "0", si.si_uid, si.si_status, ((unsigned *)&si)[8]);
}
static void waits(void) {
    struct io_uring_sqe *s;
    static struct __kernel_timespec w = {0, 30000000};
    pid_t c;
    puts("case: WAITID");
    wid(P_ALL, 0, WEXITED, 1), go(), printf("  no children:"), results(), info(0);
    c = child(3, 0), usleep(20000), wid(P_ALL, 0, WEXITED, 1), go(), printf("  a dead one:"), results(), info(c);
    c = child(4, 30), wid(P_PID, c, WEXITED, 1), go(), printf("  a live one:"), results(), info(c), usleep(50000), printf("    later"), results(), info(c), printf("    waitpid %d\n", waitpid(c, 0, WNOHANG));
    c = child(-9, 30), wid(P_PID, c, WEXITED, 1), go(), usleep(50000), printf("  killed:"), results(), info(c);
    c = child(5, 60), wid(P_PID, c, WEXITED | WNOHANG, 1), go(), printf("  WNOHANG:"), results(), info(c), wid(P_PID, c, WEXITED | WNOWAIT, 1), go(), usleep(80000), printf("  WNOWAIT:"), results(), info(c), printf("    waitpid %d\n", waitpid(c, 0, WNOHANG) == c);
    c = child(-SIGSTOP, 20), wid(P_PID, c, WSTOPPED, 1), go(), usleep(40000), printf("  stopped:"), results(), info(c);
    wid(P_PID, c, WCONTINUED, 1), go(), kill(c, SIGCONT), usleep(1000), printf("  continued:"), results(), info(c), waitpid(c, 0, 0);
    c = child(6, 30), wid(P_PID, c, WEXITED, 1)->addr2 = 0, go(), usleep(50000), printf("  no siginfo:"), results(), printf("    waitpid %d\n", waitpid(c, 0, WNOHANG));
    c = child(6, 30), wid(P_PID, c, WEXITED, 1)->addr2 = 8, go(), usleep(50000), printf("  bad siginfo:"), results(), printf("    waitpid %d\n", waitpid(c, 0, WNOHANG));
    c = child(6, 60), wid(P_PID, c, WEXITED, 1), go(), next(IORING_OP_ASYNC_CANCEL, -1, 9)->addr = 1, go(), printf("  cancelled:"), results(), info(c), usleep(70000), printf("    waitpid %d\n", waitpid(c, 0, WNOHANG) == c);
    c = child(6, 80), wid(P_PID, c, WEXITED, 1)->flags = IOSQE_IO_LINK, s = next(IORING_OP_LINK_TIMEOUT, -1, 2), s->addr = (long)&w, s->len = 1, go(), usleep(40000), printf("  link timeout:"), results(), info(c), waitpid(c, 0, 0);
    c = child(7, 30), wid(P_PID, c, WEXITED, 1), wid(P_ALL, 0, WEXITED, 2), go(), usleep(50000), printf("  two for one:"), results();
    c = child(8, 30), wid(P_PID, c, WEXITED, 1), go(), printf("  waitpid first %d", waitpid(c, 0, 0) == c), printf(":"), results(), end();
    puts("case: bad waits");
    const char *n[] = {"no options", "options 1<<10", "addr", "addr3", "waitid_flags", "buf_index", "which 9", "pid 0", "pid -1", "pgid 0", "pgid -1", "pidfd 99", "another's", "ioprio", "IOSQE_FIXED_FILE"};
    c = child(0, 0), usleep(20000);
    for (int k = 0; k < (int)(sizeof n / sizeof *n); k++) {
        s = wid(P_PID, 1, WEXITED | WNOHANG | WNOWAIT, 1);
        switch (k) {
        case 0: s->file_index = WNOHANG; break;
        case 1: s->file_index |= 1 << 10; break;
        case 2: s->addr = 1; break;
        case 3: s->addr3 = 1; break;
        case 4: s->rw_flags = 1; break;
        case 5: s->buf_index = 1; break;
        case 6: s->len = 9; break;
        case 7: s->fd = 0; break;
        case 8: s->fd = -1; break;
        case 9: s->len = P_PGID, s->fd = 0; break;
        case 10: s->len = P_PGID, s->fd = -1; break;
        case 11: s->len = 3, s->fd = 99; break;
        case 13: s->ioprio = 1; break;
        case 14: s->flags = IOSQE_FIXED_FILE; break;
        }
        go(), printf("  %s:", n[k]), results(), info(c);
    }
    waitpid(c, 0, 0);
    c = child(9, 40);
    int pf = syscall(SYS_pidfd_open, c, 0);
    wid(3, pf, WEXITED, 1), go(), printf("  pidfd:"), results(), usleep(50000), printf("    later"), results(), info(c), close(pf);
    c = child(9, 40), pf = syscall(SYS_pidfd_open, c, 04000);
    wid(3, pf, WEXITED, 1), go(), printf("  pidfd, nonblocking:"), results(), info(c), usleep(50000), printf("    later"), results(), info(c), close(pf), end(), waitpid(c, 0, WNOHANG);
}
static struct epoll_event ev[4];
static struct io_uring_sqe *epw(int ep, int n, unsigned long ud) {
    struct io_uring_sqe *s = next(OP_EPOLL_WAIT, ep, ud);
    s->addr = (long)ev, s->len = n, memset(ev, 0, sizeof ev);
    return s;
}
static void evs(void) {
    printf("    events");
    // By their data: Lynux has no ready list, and so another order.
    for (int d = 1; d < 9; d++)
        for (int i = 0; i < 4; i++)
            if (ev[i].data.u32 == d)
                printf(" %x/%d", ev[i].events, d);
    puts("");
}
static void epolls(void) {
    struct io_uring_sqe *s;
    static struct __kernel_timespec w = {0, 30000000};
    int ep = epoll_create1(0);
    char c[8];
    puts("case: EPOLL_WAIT");
    epoll_ctl(ep, EPOLL_CTL_ADD, a[0], &(struct epoll_event){EPOLLIN, {.u32 = 7}}), epoll_ctl(ep, EPOLL_CTL_ADD, b[0], &(struct epoll_event){EPOLLIN | EPOLLET, {.u32 = 8}});
    epw(ep, 4, 1), go(), printf("  waits:"), results(), write(a[1], "x", 1), printf("    data"), results(), evs();
    epw(ep, 4, 1), go(), printf("  ready:"), results(), evs();
    write(b[1], "x", 1), epw(ep, 4, 1), go(), printf("  two:"), results(), evs();
    epw(ep, 1, 1), epw(ep, 1, 2), go(), printf("  room for one, twice:"), results(), read(a[0], c, 8), read(b[0], c, 8);
    epw(ep, 4, 1), go(), next(IORING_OP_ASYNC_CANCEL, -1, 9)->addr = 1, go(), printf("  cancelled:"), results();
    epw(ep, 4, 1), go(), s = next(IORING_OP_ASYNC_CANCEL, ep, 9), s->cancel_flags = 2, go(), printf("  cancelled by descriptor:"), results(), end();
    epw(ep, 4, 1)->flags = IOSQE_IO_LINK, s = next(IORING_OP_LINK_TIMEOUT, -1, 2), s->addr = (long)&w, s->len = 1, go(), usleep(40000), printf("  link timeout:"), results();
    epw(ep, 4, 1), epw(ep, 4, 2), go(), write(a[1], "x", 1), printf("  two waiting:"), results(), evs(), end(), read(a[0], c, 8);
    write(a[1], "x", 1);
    const char *n[] = {"none", "-1", "too many", "off", "rw_flags", "buf_index", "splice_fd_in", "bad buffer", "null buffer", "a socket", "99", "ioprio", "registered", "registered, missing"};
    syscall(SYS_io_uring_register, ring, IORING_REGISTER_FILES, &ep, 1);
    for (int k = 0; k < (int)(sizeof n / sizeof *n); k++) {
        s = epw(ep, 4, 1);
        switch (k) {
        case 0: s->len = 0; break;
        case 1: s->len = -1; break;
        case 2: s->len = 0x7fffffff / 12 + 1; break;
        case 3: s->off = 1; break;
        case 4: s->rw_flags = 1; break;
        case 5: s->buf_index = 1; break;
        case 6: s->splice_fd_in = 1; break;
        case 7: s->addr = 8; break;
        case 8: s->addr = 0; break;
        case 9: s->fd = a[0]; break;
        case 10: s->fd = 99; break;
        case 11: s->ioprio = 1; break;
        case 12: s->fd = 0, s->flags = IOSQE_FIXED_FILE; break;
        case 13: s->fd = 5, s->flags = IOSQE_FIXED_FILE; break;
        }
        go(), printf("  %s:", n[k]), results();
    }
    epw(ep, 4, 1)->flags = IOSQE_ASYNC, go(), printf("  IOSQE_ASYNC:"), results(), end();
}
// Three futex waits, a FUTEX_WAITV, two WAITIDs, two EPOLL_WAITs and a read.
static void many(void) {
    static struct waitv v[2];
    int ep = epoll_create1(0);
    struct io_uring_sqe *s;
    puts("case: cancelling many");
    epoll_ctl(ep, EPOLL_CTL_ADD, a[0], &(struct epoll_event){EPOLLIN, {.u32 = 7}});
    static const struct { const char *name; int flags, op; unsigned long ud; } c[] = {
        {"any", 4, 0, 0}, {"all", 5, 0, 0}, {"futex waits", 32, OP_FUTEX_WAIT, 0}, {"futex waits, all", 33, OP_FUTEX_WAIT, 0}, {"FUTEX_WAITV, all", 33, OP_FUTEX_WAITV, 0}, {"WAITID", 32, OP_WAITID, 0}, {"WAITID, all", 33, OP_WAITID, 0},
        {"EPOLL_WAIT, all", 33, OP_EPOLL_WAIT, 0}, {"user data 2", 0, 0, 2}, {"user data 2, all", 1, 0, 2}, {"user data 5, all", 1, 0, 5}, {"descriptor 0, all", 3, 0, 0},
    };
    for (int sync = 0; sync < 2; sync++)
        for (int k = 0; k < (int)(sizeof c / sizeof *c); k++) {
            pid_t p = child(0, 10000);
            for (int i = 0; i < 2; i++)
                v[i] = (struct waitv){0, (long)&f[i], SIZE_U32 | PRIVATE, 0};
            for (int i = 1; i < 4; i++)
                fut(OP_FUTEX_WAIT, f, 0, ~0u, i);
            s = next(OP_FUTEX_WAITV, 0, 4), s->addr = (long)v, s->len = 2;
            wid(P_PID, p, WEXITED, 5), wid(P_ALL, 0, WEXITED, 6), epw(ep, 4, 7), epw(ep, 4, 8);
            s = next(IORING_OP_READ, a[0], 2), s->addr = (long)in, s->len = 10, s->off = -1;
            go();
            struct io_uring_sync_cancel_reg r = {.addr = c[k].ud, .fd = 0, .flags = c[k].flags, .timeout = {-1, -1}, .opcode = c[k].op};
            printf("  %s%s:", sync ? "SYNC_CANCEL, " : "", c[k].name);
            if (sync) {
                long x = syscall(SYS_io_uring_register, ring, IORING_REGISTER_SYNC_CANCEL, &r, 1);
                printf(" %ld,", x < 0 ? -errno : x);
            } else
                s = next(IORING_OP_ASYNC_CANCEL, 0, 9), s->addr = c[k].ud, s->cancel_flags = c[k].flags, s->len = c[k].op;
            go(), results(), printf("  "), s = next(IORING_OP_ASYNC_CANCEL, -1, 99), s->cancel_flags = 5, go(), results(), kill(p, SIGKILL), waitpid(p, 0, 0);
        }
    // The order of a wake, and which of two woken a FUTEX_WAITV tells.
    s = next(OP_FUTEX_WAITV, 0, 4), s->addr = (long)v, s->len = 2, go();
    fut(OP_FUTEX_WAKE, f, 1, ~0u, 5), fut(OP_FUTEX_WAKE, f + 1, 1, ~0u, 6), go(), printf("  first, then second:"), results(), end();
}
static void *waker(void *x) {
    usleep(30000), wake(x, 1);
    return 0;
}
static void waiting(void) {
    static struct __kernel_timespec far = {100, 0};
    struct io_uring_sqe *s;
    fut(OP_FUTEX_WAIT, f, 0, ~0u, 1)->flags = IOSQE_IO_LINK, next(IORING_OP_NOP, -1, 2);
    s = next(IORING_OP_READ, a[0], 3), s->addr = (long)in, s->len = 10, s->off = -1;
    s = next(IORING_OP_TIMEOUT, -1, 4), s->addr = (long)&far, s->len = 1, s->flags = IOSQE_IO_HARDLINK, next(IORING_OP_NOP, -1, 5);
    s = next(IORING_OP_POLL_ADD, a[0], 6), s->poll32_events = 1;
    wid(P_ALL, 0, WEXITED, 7);
    syscall(SYS_io_uring_enter, ring, *U(p.sq_off.tail) - *U(p.sq_off.head), 0, 0, 0, 0);
}
static void *submitter(void *x) {
    waiting();
    return 0;
}
static void make(void) {
    memset(&p, 0, sizeof p), ring = syscall(SYS_io_uring_setup, 32, &p);
    rq = mmap(0, p.cq_off.cqes + p.cq_entries * 16 + 4 * p.sq_entries + 4096, 3, MAP_SHARED, ring, 0), sqes = mmap(0, p.sq_entries * 64, 3, MAP_SHARED, ring, IORING_OFF_SQES);
}
// The requests of a thread, a process and a program that end.
static void ends(void) {
    pthread_t t;
    puts("case: the submitter ends");
    recv(a[0], in, 8, MSG_DONTWAIT);
    for (int k = 0; k < 3; k++) {
        int all[2];
        pipe(all), fcntl(all[1], F_SETFD, FD_CLOEXEC), fflush(stdout);
        pid_t x = fork();
        if (x) {
            // Until whoever looks has ended.
            close(all[1]), waitpid(x, 0, 0), read(all[0], in, 1), close(all[0]);
            continue;
        }
        pid_t c = fork();
        if (!c)
            close(all[1]), usleep(300000), _exit(0);
        make();
        if (k == 0) {
            pthread_create(&t, 0, submitter, 0), pthread_join(t, 0), usleep(20000);
            printf("  a thread:"), results(), ends_wait = 20000, end();
        } else {
            int pf[2], q[2];
            pipe(pf), pipe(q);
            pid_t m = getpid();
            if (!fork()) {
                // Sees what is told of the other's requests.
                close(pf[1]), close(q[0]), read(pf[0], in, 1), usleep(20000), printf(k == 1 ? "  a process:" : "  a program:");
                for (unsigned h = *U(p.cq_off.head), u = 1; u < 8; u++)
                    for (unsigned i = h; i != *U(p.cq_off.tail); i++) {
                        struct io_uring_cqe *e = &((struct io_uring_cqe *)(rq + p.cq_off.cqes))[i & *U(p.cq_off.ring_mask)];
                        if (e->user_data == u)
                            printf(" %u:%d", u, e->res);
                    }
                puts("");
                _exit(0);
            }
            close(q[1]), fcntl(pf[1], F_SETFD, FD_CLOEXEC), waiting();
            if (k == 2)
                execl("/proc/self/exe", "uringwait", "wait", (char *)0);
            _exit(0);
        }
        kill(c, SIGKILL), _exit(0);
    }
    usleep(100000);
}
// Told of from elsewhere while io_uring_enter waits; and left behind.
static void inside(void) {
    pthread_t t;
    puts("case: waiting in io_uring_enter");
    fut(OP_FUTEX_WAIT, f, 0, ~0u, 1), pthread_create(&t, 0, waker, f);
    printf("  futex %ld:", syscall(SYS_io_uring_enter, ring, 1, 1, IORING_ENTER_GETEVENTS, 0, 0)), results(), pthread_join(t, 0);
    pid_t c = child(5, 30);
    wid(P_PID, c, WEXITED, 1), printf("  child %ld:", syscall(SYS_io_uring_enter, ring, 1, 1, IORING_ENTER_GETEVENTS, 0, 0)), results(), info(c);
    fut(OP_FUTEX_WAIT, f, 0, ~0u, 1), go(), close(ring), munmap(sqes, p.sq_entries * 64), munmap(rq, p.cq_off.cqes + p.cq_entries * 16 + 4 * p.sq_entries + 4096), usleep(500000), printf("  ring closed, still waiting %ld\n", wake(f, 9));
}
int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "wait"))
        usleep(50000), _exit(0);
    setvbuf(stdout, 0, _IONBF, 0), alarm(60);
    ring = syscall(SYS_io_uring_setup, 32, &p);
    rq = mmap(0, p.cq_off.cqes + p.cq_entries * 16 + 4 * p.sq_entries + 4096, 3, MAP_SHARED, ring, 0), sqes = mmap(0, p.sq_entries * 64, 3, MAP_SHARED, ring, IORING_OFF_SQES);
    socketpair(AF_UNIX, SOCK_STREAM, 0, a), socketpair(AF_UNIX, SOCK_STREAM, 0, b);
    futexes(), waits(), epolls(), many(), ends(), inside();
    puts("TEST PASS uringwait");
}
