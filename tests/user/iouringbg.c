// io_uring: requests that wait (a read on an empty pipe, a timeout)
// complete in the background while the submitter does something else:
// busy-polls the CQ ring, sleeps, blocks in read/epoll/poll on another
// fd or on the ring's eventfd.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <linux/time_types.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int ring;
static unsigned *sq_tail, *sq_mask, *sq_array, *cq_head, *cq_tail, *cq_mask;
static struct io_uring_sqe *sqes;
static struct io_uring_cqe *cqes;

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static struct io_uring_sqe *get(void) {
    unsigned t = *sq_tail;
    struct io_uring_sqe *e = &sqes[t & *sq_mask];
    memset(e, 0, sizeof *e);
    sq_array[t & *sq_mask] = t & *sq_mask;
    __atomic_store_n(sq_tail, t + 1, __ATOMIC_RELEASE);
    return e;
}
static int submit(void) { return syscall(SYS_io_uring_enter, ring, 1, 0, 0, NULL, 0); }
static int ready(void) { return *cq_head != __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE); }
static int reaped;
static void reap(const char *what) {
    reaped += ready();
    if (!ready())
        printf("%s: no completion\n", what);
    while (ready()) {
        struct io_uring_cqe *c = &cqes[*cq_head & *cq_mask];
        printf("%s: data %llu res %d\n", what, (unsigned long long)c->user_data, c->res);
        __atomic_store_n(cq_head, *cq_head + 1, __ATOMIC_RELEASE);
    }
}
static char buf[64];
static volatile sig_atomic_t got_usr1;
static void on_usr1(int s) { got_usr1 = s == SIGUSR1; }
// A read of pipe `fd` (empty now), user_data `d`.
static void read_pipe(int fd, int d) {
    struct io_uring_sqe *e = get();
    e->opcode = IORING_OP_READ;
    e->fd = fd;
    e->addr = (unsigned long)buf;
    e->len = sizeof buf;
    e->user_data = d;
    if (submit() != 1)
        printf("submit failed\n");
}
// A child that writes `msg` to `fd` after `ms`, then `msg2` to `fd2`.
static void writer(int fd, const char *msg, int ms, int fd2, const char *msg2) {
    if (fork() == 0) {
        usleep(ms * 1000);
        if (write(fd, msg, strlen(msg)) < 0)
            _exit(1);
        if (fd2 >= 0) {
            usleep(50000);
            if (write(fd2, msg2, strlen(msg2)) < 0)
                _exit(1);
        }
        _exit(0);
    }
}

static void mkring(unsigned flags) {
    struct io_uring_params p;
    memset(&p, 0, sizeof p);
    p.flags = flags;
    ring = syscall(SYS_io_uring_setup, 8, &p);
    size_t sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    char *sq = mmap(0, sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ring, IORING_OFF_SQ_RING);
    sqes = mmap(0, p.sq_entries * sizeof *sqes, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ring,
                IORING_OFF_SQES);
    sq_tail = (unsigned *)(sq + p.sq_off.tail);
    sq_mask = (unsigned *)(sq + p.sq_off.ring_mask);
    sq_array = (unsigned *)(sq + p.sq_off.array);
    cq_head = (unsigned *)(sq + p.cq_off.head);
    cq_tail = (unsigned *)(sq + p.cq_off.tail);
    cq_mask = (unsigned *)(sq + p.cq_off.ring_mask);
    cqes = (struct io_uring_cqe *)(sq + p.cq_off.cqes);

}

int main(void) {
    printf("first\n");
    mkring(0);
    int a[2], b[2];
    if (pipe(a) || pipe(b))
        return 1;

    // 1. Busy-poll the CQ ring, no syscalls.
    read_pipe(a[0], 1);
    writer(a[1], "abc", 50, -1, NULL);
    long t0 = now_ms();
    while (!ready() && now_ms() - t0 < 3000)
        ;
    reap("busy-poll");
    wait(NULL);

    // 2. Sleep: the completion is there on waking; the sleep is whole.
    read_pipe(a[0], 2);
    writer(a[1], "defg", 50, -1, NULL);
    t0 = now_ms();
    struct timespec ts = {0, 300000000};
    int r = nanosleep(&ts, NULL);
    printf("nanosleep: %d slept>=300 %d\n", r, now_ms() - t0 >= 300);
    reap("after sleep");
    wait(NULL);

    // 3. Blocked reading another pipe, written after the ring's one.
    read_pipe(a[0], 3);
    writer(a[1], "h", 50, b[1], "ij");
    r = read(b[0], buf + 32, 8);
    printf("read other: %d\n", r);
    reap("after read");
    wait(NULL);

    // 4. The ring's eventfd: read blocks until a completion.
    int efd = eventfd(0, 0);
    printf("register eventfd: %d\n", (int)syscall(SYS_io_uring_register, ring, IORING_REGISTER_EVENTFD, &efd, 1));
    read_pipe(a[0], 4);
    writer(a[1], "klmno", 50, -1, NULL);
    unsigned long long v = 0;
    r = read(efd, &v, 8);
    printf("eventfd read: %d value %llu\n", r, v);
    reap("after eventfd");
    wait(NULL);

    // 5. epoll on the eventfd.
    int ep = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN, .data.u32 = 7};
    epoll_ctl(ep, EPOLL_CTL_ADD, efd, &ev);
    read_pipe(a[0], 5);
    writer(a[1], "pq", 50, -1, NULL);
    struct epoll_event out;
    r = epoll_wait(ep, &out, 1, 3000);
    printf("epoll: %d %s data %u\n", r, r < 0 ? strerrorname_np(errno) : "", r > 0 ? out.data.u32 : 0);
    if (read(efd, &v, 8) < 0)
        return 1;
    reap("after epoll");
    wait(NULL);

    // 6. A timeout request, waited for with poll on the eventfd.
    struct __kernel_timespec kt = {0, 50000000};
    struct io_uring_sqe *e = get();
    e->opcode = IORING_OP_TIMEOUT;
    e->addr = (unsigned long)&kt;
    e->len = 1;
    e->user_data = 6;
    submit();
    struct pollfd pf = {.fd = efd, .events = POLLIN};
    t0 = now_ms();
    r = poll(&pf, 1, 3000);
    long dt = now_ms() - t0;
    printf("poll: %d revents %x in time %d\n", r, pf.revents, dt >= 40 && dt < 1000);
    reap("after timeout");

    // 7. A child process doesn't run the parent's requests: the parent
    // reaps them later.
    read_pipe(a[0], 8);
    if (fork() == 0) {
        if (write(a[1], "rs", 2) < 0)
            _exit(1);
        usleep(100000);
        _exit(0);
    }
    wait(NULL);
    t0 = now_ms();
    while (!ready() && now_ms() - t0 < 3000)
        ;
    reap("after child");

    // 7b. pause/sigsuspend: a request completing runs task work but
    // doesn't end the wait; only the SIGUSR1 handler does.
    struct sigaction sa = {.sa_handler = on_usr1};
    sigaction(SIGUSR1, &sa, NULL);
    for (int k = 0; k < 2; k++) {
        const char *name = k ? "sigsuspend" : "pause";
        got_usr1 = 0;
        read_pipe(a[0], 12 + k);
        if (fork() == 0) {
            usleep(50000);
            if (write(a[1], "pz", 2) < 0)
                _exit(1);
            usleep(250000);
            kill(getppid(), SIGUSR1);
            _exit(0);
        }
        t0 = now_ms();
        if (k) {
            sigset_t none;
            sigemptyset(&none);
            r = sigsuspend(&none);
        } else {
            r = pause();
        }
        printf("%s: %d %s usr1 %d waited %d\n", name, r, strerrorname_np(errno), got_usr1,
               now_ms() - t0 >= 250);
        char what[64];
        snprintf(what, sizeof what, "after %s", name);
        reap(what);
        wait(NULL);
    }

    // 8. COOP_TASKRUN: no interrupting sleeps, but the work runs on the
    // way back to user mode. DEFER_TASKRUN: only io_uring_enter runs it.
    static const struct {
        const char *name;
        unsigned flags;
    } modes[] = {{"coop", IORING_SETUP_COOP_TASKRUN},
                 {"defer", IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_SINGLE_ISSUER}};
    for (int m = 0; m < 2; m++) {
        close(ring);
        mkring(modes[m].flags);
        char what[64];
        reaped = 0;
        read_pipe(a[0], 10 + m);
        writer(a[1], "tu", 50, -1, NULL);
        t0 = now_ms();
        while (!ready() && now_ms() - t0 < 400)
            ;
        snprintf(what, sizeof what, "%s busy-poll", modes[m].name);
        reap(what);
        wait(NULL);
        r = nanosleep(&(struct timespec){0, 100000000}, NULL);
        snprintf(what, sizeof what, "%s after sleep %d", modes[m].name, r);
        reap(what);
        if (!reaped) {
            r = syscall(SYS_io_uring_enter, ring, 0, 1, IORING_ENTER_GETEVENTS, NULL, 0);
            snprintf(what, sizeof what, "%s after enter %d", modes[m].name, r);
            reap(what);
        }
    }
    printf("TEST PASS iouringbg\n");
    return 0;
}
