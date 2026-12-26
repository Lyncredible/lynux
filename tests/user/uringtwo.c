// A thread that waits for one io_uring ring does its others' work meanwhile.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/io_uring.h>
#include <linux/time_types.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define U(r, o) ((unsigned *)((r)->q + (r)->p.o))
struct ring {
    int fd;
    struct io_uring_params p;
    char *q;
    struct io_uring_sqe *s;
};
static void setup(struct ring *r, unsigned flags) {
    memset(r, 0, sizeof *r), r->p.flags = flags;
    r->fd = syscall(SYS_io_uring_setup, 8, &r->p);
    if (r->fd < 0)
        printf("  setup %d\n", errno);
    r->q = mmap(0, 8192, 3, MAP_SHARED, r->fd, 0), r->s = mmap(0, 4096, 3, MAP_SHARED, r->fd, IORING_OFF_SQES);
}
static struct io_uring_sqe *next(struct ring *r, int op, int fd, long ud) {
    unsigned t = *U(r, sq_off.tail), i = t & *U(r, sq_off.ring_mask);
    memset(&r->s[i], 0, 64), r->s[i].opcode = op, r->s[i].fd = fd, r->s[i].user_data = ud;
    U(r, sq_off.array)[i] = i;
    __atomic_store_n(U(r, sq_off.tail), t + 1, __ATOMIC_RELEASE);
    return &r->s[i];
}
static int enter(struct ring *r, int n, int want) {
    int k = syscall(SYS_io_uring_enter, r->fd, n, want, want ? IORING_ENTER_GETEVENTS : 0, 0, 0);
    return k < 0 ? -errno : k;
}
static void look(const char *what, struct ring *r) {
    printf(" %s", what);
    unsigned h = *U(r, cq_off.head);
    for (; h != __atomic_load_n(U(r, cq_off.tail), __ATOMIC_ACQUIRE); h++) {
        struct io_uring_cqe *c = &((struct io_uring_cqe *)(r->q + r->p.cq_off.cqes))[h & *U(r, cq_off.ring_mask)];
        printf(" %llu:%d", c->user_data, c->res);
    }
    *U(r, cq_off.head) = h;
}
static long ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static void tick(int s) { (void)s, write(1, "  too long\n", 11); }
// A timeout of a DEFER_TASKRUN ring is due: the wait goes on, asleep.
static void idle(void) {
    static struct __kernel_timespec t10 = {0, 10000000};
    struct ring a, b;
    struct timespec c0, c1;
    int s[2];
    static char c[8];
    setup(&a, 0), setup(&b, IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN), socketpair(AF_UNIX, SOCK_STREAM, 0, s);
    struct io_uring_sqe *q = next(&b, IORING_OP_TIMEOUT, -1, 1);
    q->addr = (long)&t10, q->len = 1, enter(&b, 1, 0);
    q = next(&a, IORING_OP_RECV, s[0], 5), q->addr = (long)c, q->len = 8;
    if (!fork())
        usleep(300000), write(s[1], "x", 1), _exit(0);
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &c0);
    int n = enter(&a, 1, 1);
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &c1);
    long us = (c1.tv_sec - c0.tv_sec) * 1000000 + (c1.tv_nsec - c0.tv_nsec) / 1000;
    printf("case: its timeout due\n  %d%s,", n, us > 100000 ? " busy" : ""), look("this", &a), look("the other", &b);
    struct pollfd p = {b.fd, POLLIN};
    printf(", poll %d", poll(&p, 1, 0)), printf(" %x,", p.revents), look("still", &b), enter(&b, 0, 1), look("then", &b), printf(", poll %d\n", poll(&p, 1, 0)), wait(0);
}
#define DEFER (IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN)
static void says(const char *what, struct ring *r) {
    struct pollfd p = {r->fd, POLLIN};
    int n = poll(&p, 1, 0);
    printf(" %s: poll %d %x, flags %x;", what, n, p.revents, *U(r, sq_off.flags));
}
static int closer(void *fd) { return usleep(50000), close(*(int *)fd); }
// What polls of a DEFER_TASKRUN ring and its flags tell.
static void tells(void) {
    static struct __kernel_timespec t30 = {0, 30000000};
    static char c[8], d[8];
    struct io_uring_sqe *q;
    struct ring a, b;
    int s[2], v[2];
    for (int flag = 0; flag < 2; flag++) {
        printf("case: a DEFER_TASKRUN ring%s\n ", flag ? " with TASKRUN_FLAG" : "");
        socketpair(AF_UNIX, SOCK_STREAM, 0, s), setup(&b, DEFER | (flag ? IORING_SETUP_TASKRUN_FLAG : 0));
        q = next(&b, IORING_OP_RECV, s[0], 1), q->addr = (long)c, q->len = 8, enter(&b, 1, 0), says("new", &b), write(s[1], "x", 1), says("written", &b);
        syscall(SYS_io_uring_enter, b.fd, 0, 0, IORING_ENTER_GETEVENTS, 0, 0), says("run", &b), look("", &b), says(" read", &b), puts("");
        printf("  multishot poll:"), q = next(&b, IORING_OP_POLL_ADD, s[0], 2), q->poll32_events = POLLIN, q->len = IORING_POLL_ADD_MULTI, enter(&b, 1, 0), says("new", &b), write(s[1], "x", 1), says("written", &b), enter(&b, 0, 1), look("", &b), puts("");
        printf("  without polls:"), write(s[1], "x", 1), usleep(20000), printf(" flags %x\n", *U(&b, sq_off.flags));
        close(b.fd), close(s[0]), close(s[1]);
        setup(&b, DEFER | (flag ? IORING_SETUP_TASKRUN_FLAG : 0)), printf("  overflow:");
        for (int k = 0; k < 3; k++) {
            for (int j = 0; j < 8; j++)
                next(&b, IORING_OP_NOP, -1, k * 8 + j);
            enter(&b, 8, 0);
        }
        says("full", &b), look("", &b), says(" read", &b), enter(&b, 0, 1), look("", &b), says(" read", &b), puts(""), close(b.fd);
    }
    puts("case: the other is closed during the wait");
    socketpair(AF_UNIX, SOCK_STREAM, 0, s), setup(&a, 0), setup(&b, 0);
    q = next(&b, IORING_OP_RECV, s[0], 1), q->addr = (long)c, q->len = 8, enter(&b, 1, 0), close(s[0]), munmap(b.q, 8192), munmap(b.s, 4096);
    q = next(&a, IORING_OP_RECV, s[1], 4), q->addr = (long)d, q->len = 8;
    static char stack[65536] __attribute__((aligned(16)));
    clone(closer, stack + sizeof stack, CLONE_FILES | SIGCHLD, &b.fd);
    alarm(1);
    int n = enter(&a, 1, 1);
    alarm(0), printf("  %d,", n), look("this", &a), puts(""), close(a.fd), close(s[1]), waitpid(-1, 0, __WALL);
    puts("case: a timeout that the wait begins");
    for (int other = 0; other < 2; other++) {
        socketpair(AF_UNIX, SOCK_STREAM, 0, s), socketpair(AF_UNIX, SOCK_STREAM, 0, v), setup(&a, 0), setup(&b, 0);
        struct ring *r = other ? &b : &a;
        q = next(r, IORING_OP_RECV, s[0], 1), q->addr = (long)c, q->len = 8, q->flags = IOSQE_IO_LINK;
        q = next(r, IORING_OP_TIMEOUT, -1, 2), q->addr = (long)&t30, q->len = 1;
        if (other)
            enter(&b, 2, 0), next(&a, IORING_OP_POLL_ADD, b.fd, 5)->poll32_events = POLLIN | EPOLLET, enter(&a, 1, 0);
        pid_t pid = fork();
        if (!pid)
            usleep(40000), write(s[1], "x", 1), usleep(600000), _exit(0);
        long t = ms();
        alarm(1), n = enter(&a, other ? 0 : 2, other ? 1 : 2), alarm(0), t = ms() - t;
        printf("  %d%s,", n, t > 500 ? " late" : ""), look("this", &a), other ? look("the other", &b) : (void)0, puts(""), waitpid(pid, 0, 0), close(a.fd), close(b.fd), close(s[0]), close(s[1]), close(v[0]), close(v[1]);
    }
}
static long cpu(void) {
    struct timespec t;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
// A child polls the ring that its parent has work on, and waits.
static void shared(void) {
    static char c[8], d[8];
    struct ring a, b;
    int s[2], v[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, s), socketpair(AF_UNIX, SOCK_STREAM, 0, v), setup(&a, 0), setup(&b, DEFER | IORING_SETUP_TASKRUN_FLAG);
    struct io_uring_sqe *q = next(&b, IORING_OP_RECV, s[0], 1);
    q->addr = (long)c, q->len = 8, enter(&b, 1, 0), q = next(&a, IORING_OP_RECV, v[0], 2), q->addr = (long)d, q->len = 8;
    pid_t pid = fork();
    if (!pid) {
        struct pollfd p = {b.fd, POLLIN};
        long t = ms(), used = cpu();
        int n = poll(&p, 1, 700);
        used = cpu() - used, t = ms() - t, printf("  the child: poll %d %x%s%s\n", n, p.revents, t > 400 ? " late" : "", used > 100 ? " busy" : "");
        poll(&p, 1, 0), usleep(500000), write(v[1], "x", 1), _exit(0);
    }
    if (!fork())
        usleep(100000), write(s[1], "x", 1), usleep(900000), _exit(0);
    long used = cpu();
    int n = enter(&a, 1, 1);
    used = cpu() - used, printf("  the parent: %d%s,", n, used > 100 ? " busy" : ""), look("this", &a), printf(", flags %x\n", *U(&b, sq_off.flags)), wait(0), wait(0);
}
static int get(struct ring *r) { return syscall(SYS_io_uring_enter, r->fd, 0, 0, IORING_ENTER_GETEVENTS, 0, 0) < 0 ? -errno : 0; }
static int reg(struct ring *r, int op) { return syscall(SYS_io_uring_register, r->fd, op, 0, 0) < 0 ? -errno : 0; }
static void *tries(void *p) {
    struct ring *r = p;
    next(r, IORING_OP_NOP, -1, 1);
    int k = enter(r, 1, 0), g = get(r);
    return printf(" submits %d, gets events %d, registers %d %d;", k, g, reg(r, IORING_UNREGISTER_FILES), reg(r, IORING_REGISTER_ENABLE_RINGS)), look("has", r), puts(""), (void *)0;
}
// Who may use a ring with SINGLE_ISSUER.
static void issuers(void) {
    static const unsigned f[] = {0, IORING_SETUP_SINGLE_ISSUER, DEFER, IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_R_DISABLED};
    for (int k = 0; k < 4; k++) {
        struct ring r;
        pthread_t t;
        setup(&r, f[k]), printf("case: flags %x\n  a thread", f[k]), pthread_create(&t, 0, tries, &r), pthread_join(t, 0);
        if (!fork())
            printf("  a child"), tries(&r), _exit(0);
        wait(0), printf("  the maker"), tries(&r), close(r.fd);
    }
}
// The submitter goes, with work waiting that others were told of.
static void gone(int how) {
    static char c[8];
    struct ring b;
    int s[2];
    struct pollfd p = {.events = POLLIN};
    pid_t pid = fork();
    if (pid) {
        waitpid(pid, 0, 0), usleep(600000);
        return;
    }
    socketpair(AF_UNIX, SOCK_STREAM, 0, s), setup(&b, DEFER | IORING_SETUP_TASKRUN_FLAG), p.fd = b.fd;
    struct io_uring_sqe *q = next(&b, IORING_OP_RECV, s[0], 1);
    q->addr = (long)c, q->len = 8, enter(&b, 1, 0);
    if (!fork()) {
        usleep(200000), printf("  polls %d,", poll(&p, 1, 0)), look("has", &b), printf(", polls %d\n", poll(&p, 1, 0)), _exit(0);
    }
    write(s[1], "x", 1), poll(&p, 1, 0);
    how ? execl("/proc/self/exe", "uringtwo", "sleep", (char *)0) : 0;
    _exit(0);
}
// What is linked behind what is done as it executes a program may not sleep.
static void linked(void) {
    static char c[8];
    struct ring b;
    int s[2], v[2], w[2];
    pid_t pid = fork();
    if (pid) {
        waitpid(pid, 0, 0);
        return;
    }
    socketpair(AF_UNIX, SOCK_STREAM, 0, s), pipe(v), pipe(w), setup(&b, DEFER);
    struct io_uring_sqe *q = next(&b, IORING_OP_RECV, s[0], 1);
    q->addr = (long)c, q->len = 8, q->flags = IOSQE_IO_LINK;
    q = next(&b, IORING_OP_SPLICE, w[1], 2), q->splice_fd_in = v[0], q->len = 8, q->off = -1, q->splice_off_in = -1;
    enter(&b, 2, 0), write(s[1], "x", 1), signal(SIGALRM, SIG_DFL), alarm(2), execl("/proc/self/exe", "uringtwo", "say", (char *)0);
    _exit(0);
}
// Only who asks for events has deferred work done.
static void asks(void) {
    static char c[8];
    struct ring b;
    int s[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, s), setup(&b, DEFER);
    struct io_uring_sqe *q = next(&b, IORING_OP_RECV, s[0], 1);
    q->addr = (long)c, q->len = 8, enter(&b, 1, 0), write(s[1], "x", 1), enter(&b, 0, 0), look(" entered", &b), next(&b, IORING_OP_NOP, -1, 2), enter(&b, 1, 0), look(", submitted", &b), get(&b), look(", asked", &b), puts(""), close(b.fd);
}
static long count(int e) {
    unsigned long v = 0;
    return read(e, &v, 8) == 8 ? (long)v : 0;
}
// The eventfd of a ring tells of deferred work, before it is done.
static void told(void) {
    static char c[8];
    static struct __kernel_timespec ts = {0, 300000000};
    for (int k = 0; k < 4; k++) {
        struct ring b;
        int s[2], e = eventfd(0, EFD_NONBLOCK);
        socketpair(AF_UNIX, SOCK_STREAM, 0, s), setup(&b, DEFER);
        syscall(SYS_io_uring_register, b.fd, IORING_REGISTER_EVENTFD, &e, 1);
        struct io_uring_sqe *q = next(&b, k == 2 ? IORING_OP_TIMEOUT : IORING_OP_RECV, s[0], 1);
        q->addr = k == 2 ? (long)&ts : (long)c, q->len = 1, enter(&b, 1, 0);
        printf("  %s: submitted %ld,", (char *[]){"entered", "asleep", "asleep, a timeout", "disabled"}[k], count(e));
        if (k == 3)
            *U(&b, cq_off.flags) |= IORING_CQ_EVENTFD_DISABLED;
        pid_t pid = k == 1 ? fork() : 0;
        if (k == 1 && !pid)
            usleep(300000), write(s[1], "x", 1), _exit(0);
        if (k != 1 && k != 2)
            write(s[1], "x", 1), enter(&b, 0, 0);
        struct pollfd f = {e, POLLIN};
        int p = poll(&f, 1, k == 3 ? 100 : 1000);
        printf(" polls %d,", p);
        long v = count(e);
        enter(&b, 0, 0);
        long w = count(e);
        get(&b);
        long x = count(e);
        printf(" counts %ld, again %ld, asked %ld;", v, w, x), look("has", &b), puts("");
        if (k == 1)
            waitpid(pid, 0, 0);
        close(b.fd), close(e), close(s[0]), close(s[1]);
    }
}
static volatile int pausing, stop, stale;
static struct ring busy;
static void *watches(void *p) {
    struct pollfd f = {busy.fd, POLLIN};
    while (!stop) {
        poll(&f, 1, 20);
        // `pausing` counts the rounds; 0 outside of pauses.
        int was = pausing;
        if (was && (usleep(1000), pausing == was) && poll(&f, 1, 0) && pausing == was)
            stale++;
    }
    return p;
}
static void raced(void) {
    static char c[8];
    int s[2];
    pthread_t t;
    socketpair(AF_UNIX, SOCK_STREAM, 0, s), setup(&busy, DEFER), pthread_create(&t, 0, watches, 0);
    for (int i = 0; i < 150; i++) {
        struct io_uring_sqe *q = next(&busy, IORING_OP_RECV, s[0], 1);
        q->addr = (long)c, q->len = 1;
        if (i % 50 == 0 && !fork()) {
            for (int j = 0; j < 50; j++)
                usleep(7000), write(s[1], "x", 1);
            _exit(0);
        }
        enter(&busy, 1, 1), __atomic_store_n(U(&busy, cq_off.head), *U(&busy, cq_off.tail), __ATOMIC_RELEASE), pausing = i + 1, usleep(4000), pausing = 0;
    }
    stop = 1, pthread_join(t, 0), printf("  another thread's polls with nothing there: %s\n", stale ? "some" : "none"), close(busy.fd);
    while (wait(0) > 0)
        ;
}
int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "sleep"))
        return usleep(500000);
    if (argc > 1 && !strcmp(argv[1], "say"))
        return puts("  the program runs");
    static const struct {
        const char *name;
        unsigned a, b;
    } k[] = {{"plain", 0, 0}, {"the other COOP_TASKRUN", 0, IORING_SETUP_COOP_TASKRUN}, {"the other DEFER_TASKRUN", 0, IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN}, {"this one DEFER_TASKRUN", IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN, 0}};
    static struct __kernel_timespec t30 = {0, 30000000};
    setvbuf(stdout, 0, _IONBF, 0), sigaction(SIGALRM, &(struct sigaction){.sa_handler = tick}, 0);
    for (unsigned i = 0; i < sizeof k / sizeof *k; i++)
        for (int how = 0; how < 5; how++) {
            static const char *what[] = {"a poll of the other", "an epoll file with the other", "the other's timeout", "its chain writes what this reads", "a message from the other"};
            struct ring a, b;
            int s[2], e = eventfd(0, 0), ep = epoll_create1(0);
            static char c[8], d[8];
            static struct epoll_event ev;
            static long one = 1;
            struct io_uring_sqe *q;
            how ? 0 : printf("case: %s\n", k[i].name);
            setup(&a, k[i].a), setup(&b, k[i].b), socketpair(AF_UNIX, SOCK_STREAM, 0, s);
            if (how == 2)
                q = next(&b, IORING_OP_TIMEOUT, -1, 1), q->addr = (long)&t30, q->len = 1;
            else
                q = next(&b, IORING_OP_RECV, s[0], 1), q->addr = (long)c, q->len = 8, q->flags = how > 2 ? IOSQE_IO_LINK : 0;
            if (how == 3)
                q = next(&b, IORING_OP_WRITE, e, 2), q->addr = (long)&one, q->len = 8;
            if (how == 4)
                q = next(&b, IORING_OP_MSG_RING, a.fd, 2), q->off = 7, q->len = 5;
            enter(&b, how > 2 ? 2 : 1, 0);
            if (how == 1)
                epoll_ctl(ep, EPOLL_CTL_ADD, b.fd, &(struct epoll_event){EPOLLIN, {.u32 = 9}}), next(&a, IORING_OP_POLL_ADD, ep, 5)->poll32_events = POLLIN;
            else if (how == 3)
                q = next(&a, IORING_OP_READ, e, 5), q->addr = (long)d, q->len = 8;
            else if (how != 4)
                next(&a, IORING_OP_POLL_ADD, b.fd, 5)->poll32_events = POLLIN;
            pid_t pid = fork();
            if (!pid)
                usleep(40000), write(s[1], "x", 1), usleep(400000), _exit(0);
            long t = ms();
            alarm(1);
            int n = enter(&a, how == 4 ? 0 : 1, 1);
            alarm(0), t = ms() - t, printf("  %s: %d%s,", what[how], n, t > 500 ? " late" : ""), look("this", &a), look("the other", &b), puts("");
            (void)ev, waitpid(pid, 0, 0), close(a.fd), close(b.fd), close(s[0]), close(s[1]), close(e), close(ep), munmap(a.q, 8192), munmap(b.q, 8192), munmap(a.s, 4096), munmap(b.s, 4096);
        }
    idle(), tells(), puts("case: a ring shared with a child"), shared(), issuers(), puts("case: the submitter exits"), gone(0), puts("case: it executes a program"), gone(1), linked(), puts("case: entered without IORING_ENTER_GETEVENTS"), asks(), puts("case: its eventfd"), told(), puts("case: a look as the work runs"), raced();
    puts("TEST PASS uringtwo");
}
