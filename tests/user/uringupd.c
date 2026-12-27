// IORING_OP_TIMEOUT_REMOVE with IORING_TIMEOUT_UPDATE: timeouts and link timeouts given new times.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <linux/time_types.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
static int fd;
static char *g;
static struct io_uring_sqe *s;
static struct io_uring_params q;
#define AT(o) ((unsigned *)(g + (o)))
static int enter(int n, int min) { int r = syscall(SYS_io_uring_enter, fd, n, min, IORING_ENTER_GETEVENTS, 0, 0); return r < 0 ? -errno : r; }
static struct io_uring_sqe *put(int op, int f, void *addr, unsigned len, long off, unsigned fl, long ud) {
    unsigned t = *AT(q.sq_off.tail), k = t & 15;
    memset(s + k, 0, sizeof *s), s[k].opcode = op, s[k].fd = f, s[k].addr = (long)addr, s[k].len = len, s[k].off = off, s[k].timeout_flags = fl, s[k].user_data = ud;
    AT(q.sq_off.array)[k] = k, __atomic_store_n(AT(q.sq_off.tail), t + 1, __ATOMIC_RELEASE);
    return s + k;
}
static void got(const char *w) {
    printf("  %s:", w);
    struct io_uring_cqe *c = (void *)(g + q.cq_off.cqes);
    for (; *AT(q.cq_off.head) != *AT(q.cq_off.tail); ++*AT(q.cq_off.head)) {
        struct io_uring_cqe *e = c + (*AT(q.cq_off.head) & (q.cq_entries - 1));
        printf(" %d=%d%s", (int)e->user_data, e->res, e->flags & IORING_CQE_F_MORE ? "+" : "");
    }
    puts("");
}
static void each(void) { while (*AT(q.sq_off.head) != *AT(q.sq_off.tail)) enter(1, 0); }
static struct __kernel_timespec T(int ms) { return (struct __kernel_timespec){ms / 1000, ms % 1000 * 1000000L}; }
static void after(int ms) { usleep(ms * 1000), enter(0, 0); }
int main(void) {
    struct __kernel_timespec far = T(20000), t60 = T(60), t0 = T(0), bad = {0, 2000000000}, neg = {-1, 0}, abs;
    char b[8];
    int p[2];
    struct timespec now;
    setvbuf(stdout, 0, _IOLBF, 0), alarm(50), pipe(p);
    fd = syscall(SYS_io_uring_setup, 16, &q), g = mmap(0, 8192, 3, MAP_SHARED, fd, 0), s = mmap(0, 4096, 3, MAP_SHARED, fd, IORING_OFF_SQES);
#define UPD(ts, fl, target, ud) put(IORING_OP_TIMEOUT_REMOVE, 0, (void *)(long)(target), 0, (long)(ts), IORING_TIMEOUT_UPDATE | (fl), ud)
    puts("case: sooner"), put(IORING_OP_TIMEOUT, -1, &far, 1, 0, 0, 1), enter(1, 0), UPD(&t60, 0, 1, 2), enter(1, 0), got("updated"), after(30), got("not yet"), after(60), got("fired");
    puts("case: later"), put(IORING_OP_TIMEOUT, -1, &t60, 1, 0, 0, 1), enter(1, 0), UPD(&far, 0, 1, 2), enter(1, 0), after(100), got("not fired"), put(IORING_OP_TIMEOUT_REMOVE, 0, (void *)1, 0, 0, 0, 3), enter(1, 0), got("removed");
    puts("case: at once"), put(IORING_OP_TIMEOUT, -1, &far, 1, 0, 0, 1), enter(1, 0), UPD(&t0, 0, 1, 2), enter(1, 0), after(20), got("fired");
    puts("case: absolute"), put(IORING_OP_TIMEOUT, -1, &far, 1, 0, 0, 1), enter(1, 0), clock_gettime(CLOCK_MONOTONIC, &now), now.tv_nsec += 60000000, abs = (struct __kernel_timespec){now.tv_sec + now.tv_nsec / 1000000000, now.tv_nsec % 1000000000}, UPD(&abs, IORING_TIMEOUT_ABS, 1, 2), enter(1, 0), after(30), got("not yet"), after(60), got("fired");
    puts("case: of the real time"), put(IORING_OP_TIMEOUT, -1, &far, 1, 0, 0, 1), enter(1, 0), clock_gettime(CLOCK_REALTIME, &now), now.tv_nsec += 60000000, abs = (struct __kernel_timespec){now.tv_sec + now.tv_nsec / 1000000000, now.tv_nsec % 1000000000}, UPD(&abs, IORING_TIMEOUT_ABS | IORING_TIMEOUT_REALTIME, 1, 2), enter(1, 0), after(100), got("fired"), put(IORING_OP_TIMEOUT_REMOVE, 0, (void *)1, 0, 0, 0, 4), enter(1, 0), got("removed");
    puts("case: refused"), put(IORING_OP_TIMEOUT, -1, &far, 1, 0, 0, 1), enter(1, 0);
    UPD(&t60, 0, 9, 2), UPD(&bad, 0, 1, 3), UPD(&neg, 0, 1, 4), UPD(8, 0, 1, 5), UPD(&t60, IORING_TIMEOUT_BOOTTIME | IORING_TIMEOUT_REALTIME, 1, 6), UPD(&t60, IORING_TIMEOUT_ETIME_SUCCESS, 1, 7), UPD(&t60, IORING_TIMEOUT_MULTISHOT, 1, 8), UPD(&t60, 1 << 7, 1, 9), UPD(&t60, 0, 1, 10)->len = 1, UPD(&t60, 0, 1, 11)->buf_index = 1, UPD(&t60, 0, 1, 12)->splice_fd_in = 1, put(IORING_OP_TIMEOUT_REMOVE, 0, (void *)1, 0, (long)&t60, IORING_TIMEOUT_ABS, 13), put(IORING_OP_TIMEOUT_REMOVE, 0, (void *)1, 0, (long)&t60, 0, 14);
    each(), got("each"), enter(0, 0), got("left"), put(IORING_OP_TIMEOUT_REMOVE, 0, (void *)1, 0, 0, 0, 15), enter(1, 0), got("removed");
    puts("case: one that counts completions"), put(IORING_OP_TIMEOUT, -1, &far, 1, 2, 0, 1), enter(1, 0), UPD(&far, 0, 1, 2), enter(1, 0), got("updated"), put(IORING_OP_NOP, 0, 0, 0, 0, 0, 3), enter(1, 0), got("a nop"), put(IORING_OP_NOP, 0, 0, 0, 0, 0, 4), enter(1, 0), got("a nop"), put(IORING_OP_NOP, 0, 0, 0, 0, 0, 5), enter(1, 0), got("a nop"), UPD(&t60, 0, 1, 6), enter(1, 0), after(100), got("now");
    puts("case: multishot"), put(IORING_OP_TIMEOUT, -1, &far, 1, 0, IORING_TIMEOUT_MULTISHOT, 1), enter(1, 0), UPD(&t60, 0, 1, 2), enter(1, 0), after(90), got("one"), after(60), got("another?"), UPD(&far, 0, 1, 3), enter(1, 0), after(100), got("later"), put(IORING_OP_TIMEOUT_REMOVE, 0, (void *)1, 0, 0, 0, 4), enter(1, 0), got("removed");
    puts("case: a multishot one of 2"), put(IORING_OP_TIMEOUT, -1, &far, 1, 2, IORING_TIMEOUT_MULTISHOT, 1), enter(1, 0), UPD(&t60, 0, 1, 2), enter(1, 0), after(90), got("one"), after(60), got("another?"), after(60), got("a third?"), put(IORING_OP_TIMEOUT_REMOVE, 0, (void *)1, 0, 0, 0, 4), enter(1, 0), got("removed");
    puts("case: a link timeout"), put(IORING_OP_READ, p[0], b, 1, 0, 0, 1)->flags = IOSQE_IO_LINK, put(IORING_OP_LINK_TIMEOUT, -1, &far, 1, 0, 0, 2), enter(2, 0), UPD(&t60, 0, 2, 3), UPD(&t60, IORING_LINK_TIMEOUT_UPDATE, 9, 4), UPD(&t60, IORING_LINK_TIMEOUT_UPDATE, 2, 5), each(), got("updated"), after(100), got("fired");
    puts("case: a link timeout, later"), put(IORING_OP_READ, p[0], b, 1, 0, 0, 1)->flags = IOSQE_IO_LINK, put(IORING_OP_LINK_TIMEOUT, -1, &t60, 1, 0, 0, 2), enter(2, 0), UPD(&far, IORING_LINK_TIMEOUT_UPDATE, 2, 5), enter(1, 0), after(100), got("not fired"), write(p[1], "x", 1), after(20), got("read");
    puts("case: a timeout by the link's flag"), put(IORING_OP_TIMEOUT, -1, &far, 1, 0, 0, 1), enter(1, 0), UPD(&t60, IORING_LINK_TIMEOUT_UPDATE, 1, 2), enter(1, 0), got("updated"), after(100), got("fired?"), put(IORING_OP_TIMEOUT_REMOVE, 0, (void *)1, 0, 0, 0, 4), enter(1, 0), got("removed");
    puts("case: one that is over"), put(IORING_OP_TIMEOUT, -1, &t0, 1, 0, 0, 1), enter(1, 0), after(20), UPD(&t60, 0, 1, 2), enter(1, 0), got("late");
    puts("case: two of a name"), put(IORING_OP_TIMEOUT, -1, &far, 1, 0, 0, 1), put(IORING_OP_TIMEOUT, -1, &far, 1, 0, 0, 1), enter(2, 0), UPD(&t60, 0, 1, 2), enter(1, 0), after(100), got("one"), put(IORING_OP_TIMEOUT_REMOVE, 0, (void *)1, 0, 0, 0, 4), enter(1, 0), got("removed");
    puts("case: odd times");
    struct __kernel_timespec odd[] = {{0, 1050000000}, {-1, 0}, {0, -1}, {-1, 1050000000}, {1, -950000000}, {0x7fffffffffffffff, 0}, {0, 0x7fffffffffffffff}};
    for (int k = 0; k < 7; k++) {
        printf("  %lld, %lld:\n", odd[k].tv_sec, odd[k].tv_nsec);
        put(IORING_OP_TIMEOUT, -1, odd + k, 1, 0, 0, 1), each(), after(5), got("timeout"), after(1100), got("later"), put(IORING_OP_TIMEOUT_REMOVE, 0, (void *)1, 0, 0, 0, 4), each(), got("removed");
        put(IORING_OP_READ, p[0], b, 1, 0, 0, 1)->flags = IOSQE_IO_LINK, put(IORING_OP_LINK_TIMEOUT, -1, odd + k, 1, 0, 0, 2), enter(2, 0), after(5), got("link"), each(), after(1100), got("later"), write(p[1], "x", 1), after(5), got("read");
        read(p[0], b, fcntl(p[0], F_SETFL, O_NONBLOCK) + 1), fcntl(p[0], F_SETFL, 0);
        if (k < 5) {
            struct io_uring_getevents_arg a = {.sigmask_sz = 8, .ts = (long)(odd + k)};
            struct timespec t, u;
            clock_gettime(CLOCK_MONOTONIC, &t);
            int r = syscall(SYS_io_uring_enter, fd, 0, 1, IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG, &a, sizeof a);
            r = r < 0 ? errno : r, clock_gettime(CLOCK_MONOTONIC, &u);
            printf("  enter: %d after %s\n", r, u.tv_sec * 1000 + u.tv_nsec / 1000000 - t.tv_sec * 1000 - t.tv_nsec / 1000000 > 500 ? "a second" : "no time");
        }
    }
    static const char *chains[] = {"NBNn", "BNn", "Nbn", "NNBBn", "HBHn", "NB", "Bt", "NBt", "BNt", "BTt", "NTt", "Tn", "t", "SBn", "QNn", "NSBSn", "ndn", "FNn", "Ftn", "GNn", "NFNn", "Gt", "Qt", "STb", "SBt", "QTb", "NStb", "Kn", "KNn", "HKn"};
    for (int all = 0; all < 2; all++) {
        printf("case: chains with a bad request%s\n", all ? ", SUBMIT_ALL" : "");
        close(fd), memset(&q, 0, sizeof q), q.flags = all ? IORING_SETUP_SUBMIT_ALL : 0;
        fd = syscall(SYS_io_uring_setup, 16, &q), g = mmap(0, 8192, 3, MAP_SHARED, fd, 0), s = mmap(0, 4096, 3, MAP_SHARED, fd, IORING_OFF_SQES);
        for (int k = 0; k < sizeof chains / sizeof *chains; k++) {
            // n: a nop, N: linked, b: bad, B: bad and linked, H: hard-linked, t: a link timeout, T: linked, S: linked, silent on success, Q: bad and so, F: linked, fails when run, G: and silent, K: hard-linked, fails when run, d: an index out of range
            const char **t = chains;
            int n = 0;
            for (; t[k][n]; n++) {
                char c = t[k][n];
                put(IORING_OP_NOP, 0, 0, 0, 0, 0, n + 1);
                struct io_uring_sqe *e = s + ((*AT(q.sq_off.tail) - 1) & 15);
                e->flags = c == 'N' || c == 'B' ? IOSQE_IO_LINK : c == 'H' || c == 'K' ? IOSQE_IO_HARDLINK : 0;
                if (strchr("TSQFG", c)) e->flags = IOSQE_IO_LINK | (c == 'T' || c == 'F' ? 0 : IOSQE_CQE_SKIP_SUCCESS);
                if (strchr("bBQ", c)) e->opcode = 200;
                if (strchr("tT", c)) e->opcode = IORING_OP_LINK_TIMEOUT, e->fd = -1, e->addr = (long)&far, e->len = 1;
                if (strchr("FGK", c)) e->opcode = IORING_OP_READ, e->fd = 77;
                if (c == 'd') AT(q.sq_off.array)[(*AT(q.sq_off.tail) - 1) & 15] = 99;
            }
            put(IORING_OP_NOP, 0, 0, 0, 0, 0, 9), printf("  submitted %d of %d\n", enter(n + 1, 0), n + 1), got(t[k]), each(), got("the rest");
        }
    }
    puts("case: due, but not told"), close(fd), memset(&q, 0, sizeof q), q.flags = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN;
    fd = syscall(SYS_io_uring_setup, 16, &q), g = mmap(0, 8192, 3, MAP_SHARED, fd, 0), s = mmap(0, 4096, 3, MAP_SHARED, fd, IORING_OFF_SQES);
    put(IORING_OP_TIMEOUT, -1, &t60, 1, 0, 0, 1), enter(1, 0), usleep(100000), UPD(&far, 0, 1, 2), enter(1, 0), got("updated"), after(20), got("then");
    put(IORING_OP_TIMEOUT, -1, &t60, 1, 0, 0, 1), enter(1, 0), usleep(100000), put(IORING_OP_TIMEOUT_REMOVE, 0, (void *)1, 0, 0, 0, 2), enter(1, 0), got("removed"), after(20), got("then");
    put(IORING_OP_TIMEOUT, -1, &t60, 1, 0, 0, 1), enter(1, 0), usleep(100000), put(IORING_OP_ASYNC_CANCEL, 0, (void *)1, 0, 0, 0, 2), enter(1, 0), got("cancelled"), after(20), got("then");
    puts("case: a silent one cancelled"), put(IORING_OP_READ, p[0], b, 1, 0, 0, 1)->flags = IOSQE_IO_LINK | IOSQE_CQE_SKIP_SUCCESS, put(IORING_OP_NOP, 0, 0, 0, 0, 0, 2), enter(2, 0), put(IORING_OP_ASYNC_CANCEL, 0, (void *)1, 0, 0, 0, 3), enter(1, 0), after(5), got("cancelled");
    puts("case: a silent one timed out"), put(IORING_OP_READ, p[0], b, 1, 0, 0, 1)->flags = IOSQE_IO_LINK | IOSQE_CQE_SKIP_SUCCESS, put(IORING_OP_LINK_TIMEOUT, -1, &t60, 1, 0, 0, 2)->flags = IOSQE_IO_LINK, put(IORING_OP_NOP, 0, 0, 0, 0, 0, 3), enter(3, 0), after(100), after(5), got("over");
    puts("case: two of a name, twice"), put(IORING_OP_TIMEOUT, -1, &far, 1, 0, 0, 1), put(IORING_OP_TIMEOUT, -1, &far, 1, 0, 0, 1), enter(2, 0), UPD(&t60, 0, 1, 2), UPD(&t60, 0, 1, 3), enter(2, 0), after(100), got("both?"), put(IORING_OP_TIMEOUT_REMOVE, 0, (void *)1, 0, 0, 0, 4), enter(1, 0), got("removed");
    puts("TEST PASS uringupd");
}
