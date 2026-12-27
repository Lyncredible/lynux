// io_uring: which of the requests waiting for one file goes first.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <linux/perf_event.h>
#include <linux/time_types.h>
#include <stdio.h>
#include <string.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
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
static void kind(int k, int *p) {
    if (k == 0) { pipe(p); return; }
    if (k == 1) { p[0] = p[1] = eventfd(0, EFD_SEMAPHORE); return; }
    if (k < 4) { socketpair(AF_UNIX, k == 2 ? SOCK_STREAM : SOCK_DGRAM, 0, p); return; }
    struct sockaddr_in a = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
    socklen_t n = sizeof a;
    if (k == 5) { p[0] = socket(AF_INET, SOCK_DGRAM, 0), p[1] = socket(AF_INET, SOCK_DGRAM, 0), bind(p[0], (void *)&a, n), getsockname(p[0], (void *)&a, &n), connect(p[1], (void *)&a, n); return; }
    int l = socket(AF_INET, SOCK_STREAM, 0);
    bind(l, (void *)&a, n), listen(l, 1), getsockname(l, (void *)&a, &n), p[0] = socket(AF_INET, SOCK_STREAM, 0), connect(p[0], (void *)&a, n), p[1] = accept(l, 0, 0), close(l); setsockopt(p[1], IPPROTO_TCP, 1, &(int){1}, 4);
}
int main(void) {
    static const char *const names[] = {"pipe", "eventfd", "unix stream", "unix datagram", "tcp", "udp"};
    static char b[8][8];
    int p[2], o[2];
    setvbuf(stdout, 0, _IOLBF, 0), alarm(50);
    for (int fl = 0; fl < 2; fl++) {
        memset(&q, 0, sizeof q), q.flags = fl ? IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN : 0;
        fd = syscall(SYS_io_uring_setup, 16, &q), g = mmap(0, 8192, 3, MAP_SHARED, fd, 0), s = mmap(0, 4096, 3, MAP_SHARED, fd, IORING_OFF_SQES);
        for (int k = 0; k < 6; k++) {
            printf("case: %s%s\n", names[k], fl ? ", DEFER_TASKRUN" : ""), kind(k, p), pipe(o);
            long one = 1;
            int n = k == 1 ? 8 : 1, op = k > 1 ? IORING_OP_RECV : IORING_OP_READ;
            for (int i = 1; i < 5; i++) put(op, p[0], b[i], n, 0, 0, i), enter(1, 0);
            got("wait");
            for (int i = 0; i < 2; i++) write(p[1], &one, n), after(5), got("one came");
            put(op, p[0], b[5], n, 0, 0, 5), enter(1, 0);
            write(p[1], &one, n), write(p[1], &one, n), write(p[1], &one, n), after(5), got("three came");
            for (int i = 1; i < 4; i++) put(IORING_OP_POLL_ADD, p[0], 0, 0, 0, POLLIN, i), enter(1, 0);
            put(op, p[0], b[4], n, 0, 0, 4), put(op, o[0], b[5], 1, 0, 0, 5)->opcode = IORING_OP_READ, put(op, p[0], b[6], n, 0, 0, 6), enter(3, 0), got("polls and more");
            write(p[1], &one, n), write(o[1], "x", 1), after(5), got("came"), write(p[1], &one, n), after(5), got("one more");
            for (int i = 1; i < 4; i++) put(op, p[0], b[i], n, 0, 0, i), enter(1, 0);
            put(IORING_OP_ASYNC_CANCEL, 0, (void *)2, 0, 0, 0, 7), enter(1, 0), got("2 cancelled");
            if (k != 1) close(p[1]), after(20), got("closed");
            put(IORING_OP_ASYNC_CANCEL, p[0], 0, 0, 0, IORING_ASYNC_CANCEL_FD | IORING_ASYNC_CANCEL_ALL, 8), enter(1, 0), after(5), got("all cancelled"), close(p[0]);
        }
    }
    for (int k = 0; k < 6; k++) {
        printf("case: a perf event%s%s\n", (char *[]){"", ", multishot", ", two polls"}[k % 3], k > 2 ? ", DEFER_TASKRUN" : "");
        close(fd), memset(&q, 0, sizeof q), q.flags = k > 2 ? IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN : 0;
        fd = syscall(SYS_io_uring_setup, 16, &q), g = mmap(0, 8192, 3, MAP_SHARED, fd, 0), s = mmap(0, 4096, 3, MAP_SHARED, fd, IORING_OFF_SQES);
        struct perf_event_attr a = {.type = PERF_TYPE_SOFTWARE, .size = sizeof a, .config = PERF_COUNT_SW_PAGE_FAULTS, .sample_period = 1, .sample_type = PERF_SAMPLE_IP, .wakeup_events = 1, .disabled = 1, .exclude_kernel = 1, .exclude_hv = 1};
        int e = syscall(SYS_perf_event_open, &a, 0, -1, -1, 0);
        void *m = mmap(0, 3 * 4096, 3, MAP_SHARED, e, 0);
        printf("  open %d map %d\n", e >= 0, m != MAP_FAILED);
        for (int i = 1; i < 2 + (k % 3 == 2); i++) put(IORING_OP_POLL_ADD, e, 0, k % 3 == 1 ? IORING_POLL_ADD_MULTI : 0, 0, POLLIN, i), enter(1, 0);
        got("wait");
        for (int i = 0; i < 2; i++) {
            char *f = mmap(0, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            ioctl(e, PERF_EVENT_IOC_ENABLE, 0), *f = 1, ioctl(e, PERF_EVENT_IOC_DISABLE, 0), after(5), got("a fault");
        }
        close(e), munmap(m, 3 * 4096);
    }
    puts("case: a poll and a multishot one of a perf event without its buffer");
    close(fd), memset(&q, 0, sizeof q), fd = syscall(SYS_io_uring_setup, 16, &q), g = mmap(0, 8192, 3, MAP_SHARED, fd, 0), s = mmap(0, 4096, 3, MAP_SHARED, fd, IORING_OFF_SQES);
    struct perf_event_attr a = {.type = PERF_TYPE_SOFTWARE, .size = sizeof a, .config = PERF_COUNT_SW_PAGE_FAULTS, .sample_period = 1, .sample_type = PERF_SAMPLE_IP, .wakeup_events = 1, .disabled = 1, .exclude_kernel = 1, .exclude_hv = 1};
    int e = syscall(SYS_perf_event_open, &a, 0, -1, -1, 0);
    void *m = mmap(0, 3 * 4096, 3, MAP_SHARED, e, 0);
    put(IORING_OP_POLL_ADD, e, 0, 0, 0, POLLIN, 1), put(IORING_OP_POLL_ADD, e, 0, IORING_POLL_ADD_MULTI, 0, POLLIN, 2), enter(2, 0), got("wait"), munmap(m, 3 * 4096);
    int n = 0;
    for (int i = 0; i < 5; i++) enter(0, 0);
    for (; *AT(q.cq_off.head) != *AT(q.cq_off.tail); ++*AT(q.cq_off.head)) n++;
    printf("  %s\n", n < 12 ? "few completions" : "many completions"), close(e);
    puts("case: polls of a perf event by two processes");
    close(fd), memset(&q, 0, sizeof q), fd = syscall(SYS_io_uring_setup, 16, &q), g = mmap(0, 8192, 3, MAP_SHARED, fd, 0), s = mmap(0, 4096, 3, MAP_SHARED, fd, IORING_OFF_SQES);
    e = syscall(SYS_perf_event_open, &a, 0, -1, -1, 0), m = mmap(0, 3 * 4096, 3, MAP_SHARED, e, 0), pipe(p), pipe(o), strcpy(b[7], "none");
    int go[2];
    pipe(go), write(p[1], "data", 5), put(IORING_OP_POLL_ADD, e, 0, 0, 0, POLLIN, 1), enter(1, 0);
    fflush(stdout);
    if (!fork()) {
        put(IORING_OP_POLL_ADD, e, 0, 0, 0, POLLIN, 2)->flags = IOSQE_IO_LINK, put(IORING_OP_READ, p[0], b[7], 5, 0, 0, 3), enter(2, 0), write(o[1], "x", 1);
        read(go[0], b[0], 1), after(20), write(o[1], b[7], 1), _exit(0);
    }
    read(o[0], b[0], 1);
    char *f = mmap(0, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    ioctl(e, PERF_EVENT_IOC_ENABLE, 0), *f = 1, ioctl(e, PERF_EVENT_IOC_DISABLE, 0), after(5), write(go[1], "x", 1), read(o[0], b[0], 1), n = 0;
    // Whichever looks first is told, and its own READ follows.
    struct io_uring_cqe *cq = (void *)(g + q.cq_off.cqes);
    for (; *AT(q.cq_off.head) != *AT(q.cq_off.tail); ++*AT(q.cq_off.head)) n |= 1 << cq[*AT(q.cq_off.head) & (q.cq_entries - 1)].user_data;
    int child = b[0][0] == 'd';
    printf("  one is told: %s\n  the parent has %s\n", n == (child ? 12 : 2) ? "yes" : "no", b[7]), close(e);
    puts("case: a poll of what changes while others run");
    for (int multi = 0; multi < 2; multi++) {
        kind(2, p);
        put(IORING_OP_POLL_ADD, p[0], 0, multi ? IORING_POLL_ADD_MULTI : 0, 0, POLLIN | POLLRDHUP, 1), enter(1, 0);
        put(IORING_OP_RECV, p[0], b[1], 8, 0, 0, 2)->flags = IOSQE_IO_LINK, put(IORING_OP_SHUTDOWN, p[1], 0, SHUT_WR, 0, 0, 3), enter(2, 0), got("wait");
        // Linux shuts down in a worker thread.
        write(p[1], "x", 1), after(20);
        int all = 0;
        for (int i = 0; i < 5; i++) enter(0, 0);
        struct io_uring_cqe *c = (void *)(g + q.cq_off.cqes);
        for (; *AT(q.cq_off.head) != *AT(q.cq_off.tail); ++*AT(q.cq_off.head)) if (c[*AT(q.cq_off.head) & (q.cq_entries - 1)].user_data == 1) all |= c[*AT(q.cq_off.head) & (q.cq_entries - 1)].res;
        printf("  %s: %x\n", multi ? "multishot" : "once", all);
    }
    puts("TEST PASS uringorder");
}
