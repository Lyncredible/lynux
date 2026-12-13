// io_uring: setup parameters and ring layout, mmap of the rings, and a
// set of common opcodes executed through io_uring_enter.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <linux/time_types.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

static int setup(unsigned n, struct io_uring_params *p) { return syscall(SYS_io_uring_setup, n, p); }
static int enter(int fd, unsigned sub, unsigned min, unsigned fl) {
    return syscall(SYS_io_uring_enter, fd, sub, min, fl, NULL, 0);
}
static void show(const char *what, long r) {
    if (r < 0)
        printf("%s: -1 %s\n", what, strerrorname_np(errno));
    else
        printf("%s: %ld\n", what, r);
}

static int ring;
static unsigned *sq_tail, *sq_mask, *sq_array, *cq_head, *cq_tail, *cq_mask;
static struct io_uring_sqe *sqes;
static struct io_uring_cqe *cqes;

static struct io_uring_sqe *get(void) {
    unsigned t = *sq_tail;
    struct io_uring_sqe *e = &sqes[t & *sq_mask];
    memset(e, 0, sizeof *e);
    sq_array[t & *sq_mask] = t & *sq_mask;
    __atomic_store_n(sq_tail, t + 1, __ATOMIC_RELEASE);
    return e;
}
static void reap(const char *what) {
    while (*cq_head != __atomic_load_n(cq_tail, __ATOMIC_ACQUIRE)) {
        struct io_uring_cqe *c = &cqes[*cq_head & *cq_mask];
        if (c->res < 0)
            printf("%s: data %llu res -%s flags %u\n", what, (unsigned long long)c->user_data,
                   strerrorname_np(-c->res), c->flags);
        else
            printf("%s: data %llu res %d flags %u\n", what, (unsigned long long)c->user_data, c->res,
                   c->flags);
        __atomic_store_n(cq_head, *cq_head + 1, __ATOMIC_RELEASE);
    }
}

int main(void) {
    printf("first\n");
    struct io_uring_params p;
    memset(&p, 0, sizeof p);
    show("setup 0", setup(0, &p));
    show("setup 40000", setup(40000, &p));
    memset(&p, 0, sizeof p);
    p.flags = IORING_SETUP_CLAMP;
    int c = setup(40000, &p);
    printf("clamp: %d sq %u cq %u\n", c >= 0, p.sq_entries, p.cq_entries);
    close(c);
    memset(&p, 0, sizeof p);
    p.flags = 1U << 31;
    show("bad flag", setup(4, &p));
    memset(&p, 0, sizeof p);
    p.resv[0] = 1;
    show("resv set", setup(4, &p));
    memset(&p, 0, sizeof p);
    p.flags = IORING_SETUP_CQSIZE;
    p.cq_entries = 100;
    c = setup(5, &p);
    printf("cqsize: sq %u cq %u\n", p.sq_entries, p.cq_entries);
    close(c);

    memset(&p, 0, sizeof p);
    ring = setup(5, &p);
    printf("setup 5: %d sq %u cq %u flags %x features %x\n", ring >= 3, p.sq_entries, p.cq_entries, p.flags,
           p.features);
    printf("sq_off: head %u tail %u mask %u entries %u flags %u dropped %u array %u\n", p.sq_off.head,
           p.sq_off.tail, p.sq_off.ring_mask, p.sq_off.ring_entries, p.sq_off.flags, p.sq_off.dropped,
           p.sq_off.array);
    printf("cq_off: head %u tail %u mask %u entries %u overflow %u cqes %u flags %u\n", p.cq_off.head,
           p.cq_off.tail, p.cq_off.ring_mask, p.cq_off.ring_entries, p.cq_off.overflow, p.cq_off.cqes,
           p.cq_off.flags);
    char link[64] = "";
    char path[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", ring);
    readlink(path, link, sizeof link - 1);
    printf("link: %s\n", link);
    size_t sqsz = p.sq_off.array + p.sq_entries * 4;
    size_t cqsz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    size_t sz = sqsz > cqsz ? sqsz : cqsz;
    char *sq = mmap(0, sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ring, IORING_OFF_SQ_RING);
    char *cq = mmap(0, sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ring, IORING_OFF_CQ_RING);
    sqes = mmap(0, p.sq_entries * sizeof(struct io_uring_sqe), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
                ring, IORING_OFF_SQES);
    printf("mmap: %d %d %d\n", sq != MAP_FAILED, cq != MAP_FAILED, sqes != MAP_FAILED);
    show("mmap bad offset", (long)mmap(0, 4096, PROT_READ, MAP_SHARED, ring, 0x1234000) == -1 ? -1 : 0);
    show("mmap too big", (long)mmap(0, 1 << 20, PROT_READ, MAP_SHARED, ring, IORING_OFF_SQES) == -1 ? -1 : 0);
    printf("same ring: %d\n", *(unsigned *)(sq + p.sq_off.ring_entries) == p.sq_entries &&
                                  *(unsigned *)(cq + p.cq_off.ring_entries) == p.cq_entries);
    sq_tail = (unsigned *)(sq + p.sq_off.tail);
    sq_mask = (unsigned *)(sq + p.sq_off.ring_mask);
    sq_array = (unsigned *)(sq + p.sq_off.array);
    cq_head = (unsigned *)(cq + p.cq_off.head);
    cq_tail = (unsigned *)(cq + p.cq_off.tail);
    cq_mask = (unsigned *)(cq + p.cq_off.ring_mask);
    cqes = (struct io_uring_cqe *)(cq + p.cq_off.cqes);
    printf("masks: sq %u cq %u\n", *sq_mask, *cq_mask);

    struct io_uring_sqe *e = get();
    e->opcode = IORING_OP_NOP;
    e->user_data = 1;
    show("enter nop", enter(ring, 1, 1, IORING_ENTER_GETEVENTS));
    reap("nop");

    int fd = open("/tmp/u", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        mkdir("/tmp", 01777);
        fd = open("/tmp/u", O_RDWR | O_CREAT | O_TRUNC, 0644);
    }
    e = get();
    e->opcode = IORING_OP_WRITE;
    e->fd = fd;
    e->addr = (unsigned long)"hello ring";
    e->len = 10;
    e->off = 0;
    e->user_data = 2;
    static char rb[32];
    e = get();
    e->opcode = IORING_OP_READ;
    e->fd = fd;
    e->addr = (unsigned long)rb;
    e->len = sizeof rb;
    e->off = 6;
    e->user_data = 3;
    e->flags = 0;
    show("enter write+read", enter(ring, 2, 2, IORING_ENTER_GETEVENTS));
    reap("rw");
    printf("read back: %s\n", rb);

    static char a[4], b[8];
    struct iovec iov[2] = {{a, 3}, {b, 7}};
    e = get();
    e->opcode = IORING_OP_READV;
    e->fd = fd;
    e->addr = (unsigned long)iov;
    e->len = 2;
    e->off = 0;
    e->user_data = 4;
    e = get();
    e->opcode = IORING_OP_FSYNC;
    e->fd = fd;
    e->user_data = 5;
    show("enter readv+fsync", enter(ring, 2, 2, IORING_ENTER_GETEVENTS));
    reap("readv");
    printf("iov: %.3s|%.7s\n", a, b);

    // Current-position I/O (off -1) advances the file offset.
    lseek(fd, 0, SEEK_SET);
    e = get();
    e->opcode = IORING_OP_READ;
    e->fd = fd;
    e->addr = (unsigned long)rb;
    e->len = 5;
    e->off = -1ULL;
    e->user_data = 6;
    enter(ring, 1, 1, IORING_ENTER_GETEVENTS);
    reap("cur pos");
    printf("offset now: %ld\n", (long)lseek(fd, 0, SEEK_CUR));

    e = get();
    e->opcode = IORING_OP_OPENAT;
    e->fd = AT_FDCWD;
    e->addr = (unsigned long)"/tmp/u";
    e->open_flags = O_RDONLY;
    e->user_data = 7;
    enter(ring, 1, 1, IORING_ENTER_GETEVENTS);
    int ofd = cqes[(*cq_head) & *cq_mask].res;
    reap("openat");
    static struct statx stx;
    e = get();
    e->opcode = IORING_OP_STATX;
    e->fd = AT_FDCWD;
    e->addr = (unsigned long)"/tmp/u";
    e->len = STATX_SIZE;
    e->off = (unsigned long)&stx;
    e->user_data = 8;
    e = get();
    e->opcode = IORING_OP_CLOSE;
    e->fd = ofd;
    e->user_data = 9;
    enter(ring, 2, 2, IORING_ENTER_GETEVENTS);
    reap("statx+close");
    printf("statx size %llu, closed fd valid %d\n", (unsigned long long)stx.stx_size, fcntl(ofd, F_GETFD) >= 0);

    e = get();
    e->opcode = IORING_OP_READ;
    e->fd = 999;
    e->addr = (unsigned long)rb;
    e->len = 1;
    e->user_data = 10;
    e = get();
    e->opcode = 250;
    e->user_data = 11;
    show("enter bad", enter(ring, 2, 0, 0));
    reap("bad");

    // Timeout: relative, expires.
    struct __kernel_timespec ts = {0, 20 * 1000 * 1000};
    e = get();
    e->opcode = IORING_OP_TIMEOUT;
    e->addr = (unsigned long)&ts;
    e->len = 1;
    e->user_data = 12;
    show("enter timeout", enter(ring, 1, 1, IORING_ENTER_GETEVENTS));
    reap("timeout");

    // Poll on a pipe: completes once written.
    int pp[2];
    pipe(pp);
    e = get();
    e->opcode = IORING_OP_POLL_ADD;
    e->fd = pp[0];
    e->poll32_events = POLLIN;
    e->user_data = 13;
    show("enter poll", enter(ring, 1, 0, 0));
    reap("poll early");
    write(pp[1], "x", 1);
    show("enter wait", enter(ring, 0, 1, IORING_ENTER_GETEVENTS));
    reap("poll");

    // Probe: how many ops are known.
    struct io_uring_probe *pr = calloc(1, sizeof *pr + 256 * sizeof(struct io_uring_probe_op));
    show("register probe", syscall(SYS_io_uring_register, ring, IORING_REGISTER_PROBE, pr, 256));
    printf("probe: last_op %u ops_len %u nop %d read %d\n", pr->last_op, pr->ops_len,
           pr->ops[IORING_OP_NOP].flags & IO_URING_OP_SUPPORTED, pr->ops[IORING_OP_READ].flags & IO_URING_OP_SUPPORTED);
    show("enter non-ring fd", syscall(SYS_io_uring_enter, fd, 0, 0, 0, NULL, 0));
    show("enter bad flags", syscall(SYS_io_uring_enter, ring, 0, 0, 1U << 30, NULL, 0));
    close(ring);
    printf("TEST PASS iouring\n");
    return 0;
}
