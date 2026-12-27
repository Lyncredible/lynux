// Multishot polls fire when something happens to the file, not while it stays ready.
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
        printf(" %llu:%d%s", c->user_data, c->res, c->flags & IORING_CQE_F_MORE ? "+" : "");
    }
    *U(r, cq_off.head) = h;
}

#include <netinet/in.h>
#include <sys/timerfd.h>
static int get(struct ring *r) { return syscall(SYS_io_uring_enter, r->fd, 0, 0, IORING_ENTER_GETEVENTS, 0, 0) < 0 ? -errno : 0; }
static void watch(struct ring *r, int fd, unsigned ev, unsigned len) {
    struct io_uring_sqe *q = next(r, IORING_OP_POLL_ADD, fd, 1);
    q->len = len, q->poll32_events = ev, enter(r, 1, 0);
}
static void calm(struct ring *r) {
    int e = eventfd(0, 0);
    for (int i = 0; i < 5; i++)
        eventfd_write(e, 1), read(e, &(long){0}, 8), get(r), usleep(2000);
    close(e);
}
static void tcp(int *s) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t n = sizeof a;
    int l = socket(AF_INET, SOCK_STREAM, 0);
    bind(l, (void *)&a, n), listen(l, 1), getsockname(l, (void *)&a, &n), s[0] = socket(AF_INET, SOCK_STREAM, 0), connect(s[0], (void *)&a, n), s[1] = accept(l, 0, 0), close(l);
}
static void one(int kind, unsigned flags, unsigned len) {
    static const char *names[] = {"unix", "tcp", "pipe", "eventfd", "udp"};
    struct ring r;
    int s[2], in, out;
    char b[8];
    printf("case: %s, flags %x\n", names[kind], flags), setup(&r, flags);
    if (kind == 0) socketpair(AF_UNIX, SOCK_STREAM, 0, s);
    if (kind == 1) tcp(s);
    if (kind == 2) pipe(s);
    if (kind == 3) s[0] = s[1] = eventfd(0, 0);
    if (kind == 4) {
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        socklen_t n = sizeof a;
        s[0] = socket(AF_INET, SOCK_DGRAM, 0), s[1] = socket(AF_INET, SOCK_DGRAM, 0), bind(s[0], (void *)&a, n), getsockname(s[0], (void *)&a, &n), connect(s[1], (void *)&a, n);
    }
    in = s[0], out = s[1], memset(b, 1, 8);
    watch(&r, in, POLLIN, len), look("idle", &r), puts("");
    write(out, b, 8), usleep(20000), get(&r), look(" written", &r), calm(&r), look(", unread", &r);
    write(out, b, 8), usleep(20000), get(&r), look(", again", &r), calm(&r), look(", still", &r), puts("");
    read(in, b, 8), usleep(20000), get(&r), look(" read", &r), calm(&r), look(", then", &r);
    if (kind != 3)
        read(in, b, 8), usleep(20000), get(&r), look(", all", &r), memset(b, 1, 8);
    write(out, b, 8), usleep(20000), get(&r), look(", written", &r), calm(&r), look(", then", &r), puts("");
    if (kind != 3)
        close(out), usleep(50000), get(&r), look(" closed", &r), calm(&r), look(", then", &r), puts("");
    close(in), close(r.fd);
}
int main(void) {
    static const unsigned f[] = {0, IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN};
    setvbuf(stdout, 0, _IOFBF, 0), alarm(50);
    for (int k = 0; k < 5; k++)
        for (int i = 0; i < 2; i++)
            one(k, f[i], IORING_POLL_ADD_MULTI), fflush(stdout);
    puts("case: room"), fflush(stdout);
    for (int i = 0; i < 2; i++) {
        struct ring r;
        int s[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, s), setup(&r, f[i]), watch(&r, s[0], POLLOUT, IORING_POLL_ADD_MULTI), look(" at first", &r), calm(&r), look(", then", &r), write(s[0], "x", 1), get(&r), look(", written", &r), read(s[1], &(int){0}, 1), usleep(20000), get(&r), look(", read", &r), calm(&r), look(", then", &r), puts(""), close(r.fd);
        // A socket whose reader finds data with its last receive.
        tcp(s), setup(&r, f[i]), shutdown(s[0], SHUT_WR), write(s[1], (char[100]){0}, 100), close(s[1]), usleep(200000);
        static char b[200];
        struct io_uring_sqe *q = next(&r, IORING_OP_RECV, s[0], 9);
        q->addr = (long)b, q->len = 200, enter(&r, 1, 1);
        struct io_uring_cqe *c = (void *)(r.q + r.p.cq_off.cqes);
        printf("  received %d, flags %x\n", c->res, c->flags), close(r.fd), close(s[0]);
    }
    for (int i = 0; i < 2; i++) {
        struct ring r;
        int s[2], e = eventfd(0, EFD_NONBLOCK), ep, t;
        printf("case: others, flags %x\n", f[i]);
        setup(&r, f[i]), syscall(SYS_io_uring_register, r.fd, IORING_REGISTER_EVENTFD, &e, 1), watch(&r, e, POLLIN, 1);
        next(&r, IORING_OP_NOP, -1, 2), enter(&r, 1, 0), usleep(150000), get(&r), look(" its own eventfd", &r);
        for (int k = 0; k < 4; k++) usleep(20000), get(&r);
        look(", then", &r), eventfd_write(e, 1), usleep(20000), get(&r), look(", written", &r), puts(""), close(r.fd);
        for (int multi = 0; multi < 2; multi++)
            socketpair(AF_UNIX, SOCK_STREAM, 0, s), setup(&r, f[i]), watch(&r, s[0], POLLPRI, multi), shutdown(s[1], SHUT_WR), usleep(20000), get(&r), look(multi ? ", many" : " half closed", &r), close(r.fd), close(s[0]), close(s[1]);
        tcp(s), setup(&r, f[i]), watch(&r, s[0], POLLPRI, 1), shutdown(s[1], SHUT_WR), usleep(20000), get(&r), look(", tcp", &r), puts(""), close(r.fd), close(s[0]), close(s[1]);
        pipe(s), ep = epoll_create1(0), epoll_ctl(ep, EPOLL_CTL_ADD, s[0], &(struct epoll_event){.events = EPOLLIN});
        setup(&r, f[i]), watch(&r, ep, POLLIN, 1), look(" epoll", &r), write(s[1], "x", 1), usleep(20000), get(&r), look(", written", &r), write(s[1], "x", 1), usleep(20000), get(&r), look(", again", &r), puts(""), close(r.fd), close(ep), close(s[0]), close(s[1]);
        t = timerfd_create(CLOCK_MONOTONIC, 0), setup(&r, f[i]), watch(&r, t, POLLIN, 1), timerfd_settime(t, 0, &(struct itimerspec){{0, 0}, {0, 50000000}}, 0), look(" timerfd", &r), usleep(150000), get(&r), look(", expired", &r), get(&r), look(", then", &r), puts(""), close(r.fd), close(t);
        // An eventfd that another ring signals.
        struct ring q;
        e = eventfd(0, EFD_NONBLOCK), setup(&q, f[i]), syscall(SYS_io_uring_register, q.fd, IORING_REGISTER_EVENTFD, &e, 1), next(&q, IORING_OP_NOP, -1, 2), enter(&q, 1, 0), get(&q);
        setup(&r, f[i]), watch(&r, e, POLLIN, 1), get(&r), look(" signalled before", &r), eventfd_write(e, 1), usleep(20000), get(&r), look(", written", &r), next(&q, IORING_OP_NOP, -1, 2), enter(&q, 1, 0), get(&q), usleep(20000), get(&r), look(", signalled", &r), eventfd_write(e, 1), get(&r), look(", then", &r), puts("");
        watch(&r, e, POLLOUT, 1), get(&r), look(" room", &r), next(&q, IORING_OP_NOP, -1, 2), enter(&q, 1, 0), get(&q), read(e, &(long){0}, 8), usleep(20000), get(&r), look(", read", &r), puts(""), close(r.fd), close(q.fd);
        // While it sleeps, and with more to tell than there is room for.
        socketpair(AF_UNIX, SOCK_STREAM, 0, s), setup(&r, f[i]), watch(&r, s[0], POLLIN, 1);
        pid_t p = fork();
        if (!p) {
            for (int k = 0; k < 3; k++) usleep(100000), write(s[1], "x", 1);
            _exit(0);
        }
        for (struct timespec d = {0, 500000000}; nanosleep(&d, &d);)
            ;
        look(" asleep", &r), get(&r), look(", awake", &r), waitpid(p, 0, 0);
        for (int k = 0; k < 20; k++) write(s[1], "x", 1), usleep(2000), get(&r);
        look(", many", &r), get(&r), look(", then", &r), write(s[1], "x", 1), get(&r), look(", written", &r), puts(""), close(r.fd), close(s[0]), close(s[1]), close(e), fflush(stdout);
    }
    puts("TEST PASS uringpoll");
}
