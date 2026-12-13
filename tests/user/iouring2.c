// io_uring: links, link timeouts, cancellation, registered files and
// buffers, eventfd, requests that wait for a stream, counted timeouts,
// multishot poll, MSG_RING, EXT_ARG timeouts and CQ overflow.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <linux/time_types.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

struct ring {
    int fd;
    unsigned *sq_tail, *sq_mask, *sq_array, *cq_head, *cq_tail, *cq_mask, *sq_flags, *cq_flags, *cq_overflow;
    struct io_uring_sqe *sqes;
    struct io_uring_cqe *cqes;
};

static void show(const char *what, long r) {
    if (r < 0)
        printf("%s: -1 %s\n", what, strerrorname_np(errno));
    else
        printf("%s: %ld\n", what, r);
}

static int mk(struct ring *r, unsigned n, unsigned flags, unsigned cq) {
    struct io_uring_params p;
    memset(&p, 0, sizeof p);
    p.flags = flags;
    p.cq_entries = cq;
    r->fd = syscall(SYS_io_uring_setup, n, &p);
    if (r->fd < 0)
        return -1;
    size_t sz = p.sq_off.array + p.sq_entries * 4;
    size_t csz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    if (csz > sz)
        sz = csz;
    char *m = mmap(0, sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_SQ_RING);
    r->sqes = mmap(0, p.sq_entries * sizeof(struct io_uring_sqe), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
                   r->fd, IORING_OFF_SQES);
    r->sq_tail = (unsigned *)(m + p.sq_off.tail);
    r->sq_mask = (unsigned *)(m + p.sq_off.ring_mask);
    r->sq_array = (unsigned *)(m + p.sq_off.array);
    r->sq_flags = (unsigned *)(m + p.sq_off.flags);
    r->cq_head = (unsigned *)(m + p.cq_off.head);
    r->cq_tail = (unsigned *)(m + p.cq_off.tail);
    r->cq_mask = (unsigned *)(m + p.cq_off.ring_mask);
    r->cq_flags = (unsigned *)(m + p.cq_off.flags);
    r->cq_overflow = (unsigned *)(m + p.cq_off.overflow);
    r->cqes = (struct io_uring_cqe *)(m + p.cq_off.cqes);
    return 0;
}
static struct io_uring_sqe *get(struct ring *r, int op, unsigned long long ud) {
    unsigned t = *r->sq_tail;
    struct io_uring_sqe *e = &r->sqes[t & *r->sq_mask];
    memset(e, 0, sizeof *e);
    r->sq_array[t & *r->sq_mask] = t & *r->sq_mask;
    __atomic_store_n(r->sq_tail, t + 1, __ATOMIC_RELEASE);
    e->opcode = op;
    e->user_data = ud;
    return e;
}
static int enter(struct ring *r, unsigned sub, unsigned min) {
    return syscall(SYS_io_uring_enter, r->fd, sub, min, min ? IORING_ENTER_GETEVENTS : 0, NULL, 0);
}
static int reap(struct ring *r, const char *what) {
    int n = 0;
    while (*r->cq_head != __atomic_load_n(r->cq_tail, __ATOMIC_ACQUIRE)) {
        struct io_uring_cqe *c = &r->cqes[*r->cq_head & *r->cq_mask];
        if (c->res < 0)
            printf("%s: %llu -%s f%u\n", what, (unsigned long long)c->user_data, strerrorname_np(-c->res), c->flags);
        else
            printf("%s: %llu %d f%u\n", what, (unsigned long long)c->user_data, c->res, c->flags);
        __atomic_store_n(r->cq_head, *r->cq_head + 1, __ATOMIC_RELEASE);
        n++;
    }
    return n;
}

int main(void) {
    printf("first\n");
    struct ring r;
    mk(&r, 8, 0, 0);
    int pp[2];
    pipe(pp);
    static char buf[64];

    // A link chain: the failing read cancels the rest.
    struct io_uring_sqe *e = get(&r, IORING_OP_NOP, 1);
    e->flags = IOSQE_IO_LINK;
    e = get(&r, IORING_OP_READ, 2);
    e->fd = 999;
    e->addr = (unsigned long)buf;
    e->len = 1;
    e->flags = IOSQE_IO_LINK;
    get(&r, IORING_OP_NOP, 3);
    show("enter link", enter(&r, 3, 3));
    reap(&r, "link");
    // Hard links keep going.
    e = get(&r, IORING_OP_READ, 4);
    e->fd = 999;
    e->addr = (unsigned long)buf;
    e->len = 1;
    e->flags = IOSQE_IO_HARDLINK;
    get(&r, IORING_OP_NOP, 5);
    enter(&r, 2, 2);
    reap(&r, "hardlink");
    // CQE_SKIP_SUCCESS.
    e = get(&r, IORING_OP_NOP, 6);
    e->flags = IOSQE_CQE_SKIP_SUCCESS;
    get(&r, IORING_OP_NOP, 7);
    enter(&r, 2, 1);
    reap(&r, "skip");

    // A read on an empty pipe waits; the write completes it.
    e = get(&r, IORING_OP_READ, 10);
    e->fd = pp[0];
    e->addr = (unsigned long)buf;
    e->len = sizeof buf;
    show("enter pipe read", enter(&r, 1, 0));
    printf("early: %d\n", reap(&r, "early"));
    write(pp[1], "data", 4);
    show("wait", enter(&r, 0, 1));
    reap(&r, "pipe read");
    printf("got: %.4s\n", buf);

    // Linked timeout fires on a read that never completes.
    struct __kernel_timespec ts = {0, 30 * 1000 * 1000};
    e = get(&r, IORING_OP_READ, 11);
    e->fd = pp[0];
    e->addr = (unsigned long)buf;
    e->len = 1;
    e->flags = IOSQE_IO_LINK;
    e = get(&r, IORING_OP_LINK_TIMEOUT, 12);
    e->addr = (unsigned long)&ts;
    e->len = 1;
    enter(&r, 2, 2);
    reap(&r, "link timeout");
    // ... and is cancelled when the request completes first.
    write(pp[1], "z", 1);
    e = get(&r, IORING_OP_READ, 13);
    e->fd = pp[0];
    e->addr = (unsigned long)buf;
    e->len = 1;
    e->flags = IOSQE_IO_LINK;
    e = get(&r, IORING_OP_LINK_TIMEOUT, 14);
    e->addr = (unsigned long)&ts;
    e->len = 1;
    enter(&r, 2, 2);
    reap(&r, "link timeout beaten");

    // Cancel a waiting read; cancel something unknown.
    e = get(&r, IORING_OP_READ, 15);
    e->fd = pp[0];
    e->addr = (unsigned long)buf;
    e->len = 1;
    enter(&r, 1, 0);
    e = get(&r, IORING_OP_ASYNC_CANCEL, 16);
    e->addr = 15;
    e = get(&r, IORING_OP_ASYNC_CANCEL, 17);
    e->addr = 12345;
    enter(&r, 2, 3);
    reap(&r, "cancel");

    // Timeout counting completions.
    struct __kernel_timespec long_ts = {5, 0};
    e = get(&r, IORING_OP_TIMEOUT, 20);
    e->addr = (unsigned long)&long_ts;
    e->len = 1;
    e->off = 2;
    get(&r, IORING_OP_NOP, 21);
    get(&r, IORING_OP_NOP, 22);
    enter(&r, 3, 3);
    reap(&r, "count timeout");
    // Timeout removed.
    e = get(&r, IORING_OP_TIMEOUT, 23);
    e->addr = (unsigned long)&long_ts;
    e->len = 1;
    enter(&r, 1, 0);
    e = get(&r, IORING_OP_TIMEOUT_REMOVE, 24);
    e->addr = 23;
    enter(&r, 1, 2);
    reap(&r, "timeout remove");

    // Multishot poll: one completion per write, until removed.
    e = get(&r, IORING_OP_POLL_ADD, 30);
    e->fd = pp[0];
    e->poll32_events = POLLIN;
    e->len = IORING_POLL_ADD_MULTI;
    enter(&r, 1, 0);
    write(pp[1], "a", 1);
    enter(&r, 0, 1);
    reap(&r, "multishot");
    read(pp[0], buf, sizeof buf);
    write(pp[1], "b", 1);
    enter(&r, 0, 1);
    reap(&r, "multishot again");
    read(pp[0], buf, sizeof buf);
    e = get(&r, IORING_OP_POLL_REMOVE, 31);
    e->addr = 30;
    enter(&r, 1, 2);
    reap(&r, "poll remove");

    // Registered files and buffers.
    int fd = open("/tmp/f2", O_RDWR | O_CREAT | O_TRUNC, 0644);
    write(fd, "0123456789", 10);
    int fds[2] = {-1, fd};
    show("register files", syscall(SYS_io_uring_register, r.fd, IORING_REGISTER_FILES, fds, 2));
    show("register files again", syscall(SYS_io_uring_register, r.fd, IORING_REGISTER_FILES, fds, 2));
    static char fixed[32];
    struct iovec iv = {fixed, sizeof fixed};
    show("register buffers", syscall(SYS_io_uring_register, r.fd, IORING_REGISTER_BUFFERS, &iv, 1));
    e = get(&r, IORING_OP_READ_FIXED, 40);
    e->fd = 1;
    e->flags = IOSQE_FIXED_FILE;
    e->addr = (unsigned long)fixed;
    e->len = 4;
    e->off = 3;
    e->buf_index = 0;
    e = get(&r, IORING_OP_READ_FIXED, 41);
    e->fd = 1;
    e->flags = IOSQE_FIXED_FILE;
    e->addr = (unsigned long)buf;
    e->len = 4;
    e = get(&r, IORING_OP_READ, 42);
    e->fd = 0;
    e->flags = IOSQE_FIXED_FILE;
    e->addr = (unsigned long)buf;
    e->len = 1;
    enter(&r, 3, 3);
    reap(&r, "fixed");
    printf("fixed got: %.4s\n", fixed);
    show("unregister files", syscall(SYS_io_uring_register, r.fd, IORING_UNREGISTER_FILES, 0, 0));
    show("unregister files again", syscall(SYS_io_uring_register, r.fd, IORING_UNREGISTER_FILES, 0, 0));

    // Eventfd notification.
    int efd = eventfd(0, EFD_NONBLOCK);
    show("register eventfd", syscall(SYS_io_uring_register, r.fd, IORING_REGISTER_EVENTFD, &efd, 1));
    get(&r, IORING_OP_NOP, 50);
    get(&r, IORING_OP_NOP, 51);
    enter(&r, 2, 2);
    reap(&r, "eventfd nop");
    unsigned long long cnt = 0;
    read(efd, &cnt, 8);
    printf("eventfd count: %llu\n", cnt);

    // Sockets: recv waits for data, then send.
    int sv[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    e = get(&r, IORING_OP_RECV, 60);
    e->fd = sv[0];
    e->addr = (unsigned long)buf;
    e->len = sizeof buf;
    enter(&r, 1, 0);
    e = get(&r, IORING_OP_SEND, 61);
    e->fd = sv[1];
    e->addr = (unsigned long)"ping";
    e->len = 4;
    enter(&r, 1, 2);
    reap(&r, "sock");
    e = get(&r, IORING_OP_RECV, 62);
    e->fd = sv[0];
    e->addr = (unsigned long)buf;
    e->len = 4;
    e->msg_flags = MSG_DONTWAIT;
    enter(&r, 1, 1);
    reap(&r, "dontwait");

    // MSG_RING to another ring.
    struct ring r2;
    mk(&r2, 4, 0, 0);
    e = get(&r, IORING_OP_MSG_RING, 70);
    e->fd = r2.fd;
    e->len = 77;
    e->off = 7777;
    enter(&r, 1, 1);
    reap(&r, "msg_ring");
    reap(&r2, "msg_ring target");

    // EXT_ARG timeout with nothing to complete.
    struct io_uring_getevents_arg ga = {0};
    struct __kernel_timespec t2 = {0, 20 * 1000 * 1000};
    ga.ts = (unsigned long)&t2;
    show("ext_arg timeout", syscall(SYS_io_uring_enter, r.fd, 0, 1, IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG, &ga, sizeof ga));
    show("ext_arg bad size", syscall(SYS_io_uring_enter, r.fd, 0, 1, IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG, &ga, 8));

    // epoll on the ring fd.
    int ep = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN};
    epoll_ctl(ep, EPOLL_CTL_ADD, r.fd, &ev);
    show("epoll empty", epoll_wait(ep, &ev, 1, 0));
    get(&r, IORING_OP_NOP, 80);
    enter(&r, 1, 0);
    show("epoll ready", epoll_wait(ep, &ev, 1, 0));
    reap(&r, "epoll");

    // CQ overflow: 4 SQ entries, 8 CQ entries, 12 completions.
    struct ring r3;
    mk(&r3, 4, 0, 0);
    for (int k = 0; k < 3; k++) {
        for (int j = 0; j < 4; j++)
            get(&r3, IORING_OP_NOP, 100 + k * 4 + j);
        enter(&r3, 4, 0);
    }
    printf("overflow flag: %d\n", !!(*r3.sq_flags & IORING_SQ_CQ_OVERFLOW));
    int n = reap(&r3, "ovf");
    show("flush", enter(&r3, 0, 1));
    n += reap(&r3, "ovf2");
    printf("overflow total %d flag %d\n", n, !!(*r3.sq_flags & IORING_SQ_CQ_OVERFLOW));
    printf("TEST PASS iouring2\n");
    return 0;
}
