// io_uring provided buffers: IORING_OP_PROVIDE_BUFFERS / REMOVE_BUFFERS,
// IOSQE_BUFFER_SELECT, buffer rings (user and kernel memory, incremental),
// multishot recv, read and accept, and registered files on socket requests.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

// Newer than some distros' <linux/io_uring.h>: struct io_uring_buf_reg with
// min_left, IOU_PBUF_RING_INC and IORING_ACCEPT_DONTWAIT.
struct buf_reg {
    __u64 ring_addr;
    __u32 ring_entries;
    __u16 bgid;
    __u16 flags;
    __u32 min_left;
    __u32 resv[5];
};
#define PBUF_INC 2
#define ACCEPT_DONTWAIT 2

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

static struct ring r;
static char pool[8][16];

static long reg(int op, void *arg, unsigned nr) {
    return syscall(SYS_io_uring_register, r.fd, op, arg, nr);
}
static void go(const char *what, unsigned sub, unsigned min) {
    int n = enter(&r, sub, min);
    if (n != (int)sub)
        show(what, n);
    reap(&r, what);
}
static struct io_uring_sqe *provide(int n, void *addr, int len, int bgid, int bid, int ud) {
    struct io_uring_sqe *e = get(&r, IORING_OP_PROVIDE_BUFFERS, ud);
    e->fd = n;
    e->addr = (unsigned long)addr;
    e->len = len;
    e->buf_group = bgid;
    e->off = bid;
    return e;
}
static struct io_uring_sqe *sel(int op, int fd, int len, int bgid, int ud) {
    struct io_uring_sqe *e = get(&r, op, ud);
    e->fd = fd;
    e->len = len;
    e->buf_group = bgid;
    e->flags = IOSQE_BUFFER_SELECT;
    return e;
}
static struct io_uring_sqe *remove_(int n, int bgid, int ud) {
    struct io_uring_sqe *e = get(&r, IORING_OP_REMOVE_BUFFERS, ud);
    e->fd = n;
    e->buf_group = bgid;
    return e;
}
static void add(struct io_uring_buf_ring *br, int mask, void *addr, int len, int bid) {
    struct io_uring_buf *b = &br->bufs[br->tail & mask];
    b->addr = (unsigned long)addr;
    b->len = len;
    b->bid = bid;
    __atomic_store_n(&br->tail, br->tail + 1, __ATOMIC_RELEASE);
}
static void status(const char *what, int bgid) {
    struct io_uring_buf_status s = {.buf_group = bgid};
    long k = reg(IORING_REGISTER_PBUF_STATUS, &s, 1);
    if (k < 0)
        show(what, k);
    else
        printf("%s: head %u\n", what, s.head);
}

static void legacy(void) {
    int pp[2], sv[2];
    pipe(pp);
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    provide(0, pool, 16, 1, 0, 1);
    go("provide 0", 1, 1);
    provide(65537, pool, 16, 1, 0, 2);
    go("provide 65537", 1, 1);
    provide(1, pool, 16, 1, 65536, 3);
    go("provide bid 65536", 1, 1);
    provide(2, pool, 16, 1, 65535, 4);
    go("provide past 65536", 1, 1);
    provide(1, (void *)-4096ul, 16, 1, 0, 5);
    go("provide kernel address", 1, 1);
    provide(1, pool, 0, 1, 0, 6);
    go("provide len 0", 1, 1);
    provide(1, pool, 16, 1, 0, 7)->rw_flags = 1;
    go("provide flags", 1, 1);
    provide(1, pool, 16, 1, 0, 8)->splice_fd_in = 1;
    go("provide splice_fd", 1, 1);
    provide(1, pool, 16, 1, 0, 9)->flags = IOSQE_BUFFER_SELECT;
    go("provide with select", 1, 1);
    remove_(1, 77, 10);
    go("remove unknown group", 1, 1);
    remove_(0, 1, 11);
    go("remove 0", 1, 1);
    remove_(1, 1, 12)->len = 1;
    go("remove len", 1, 1);
    get(&r, IORING_OP_NOP, 13)->flags = IOSQE_BUFFER_SELECT;
    go("nop with select", 1, 1);
    sel(IORING_OP_WRITE, pp[1], 1, 1, 14);
    go("write with select", 1, 1);
    sel(IORING_OP_READ, pp[0], 16, 1, 15);
    go("read no group", 1, 1);

    provide(3, pool, 16, 1, 5, 20);
    go("provide 3", 1, 1);
    write(pp[1], "hello", 5);
    sel(IORING_OP_READ, pp[0], 16, 1, 21);
    go("read", 1, 1);
    printf("pool0 %.5s\n", pool[0]);
    // A waiting read takes its buffer when data comes.
    sel(IORING_OP_READ, pp[0], 3, 1, 22);
    go("read waits", 1, 0);
    write(pp[1], "abcdef", 6);
    go("read woken", 0, 1);
    printf("pool1 %.6s\n", pool[1]);
    // Length 0 means the buffer's.
    sel(IORING_OP_READ, pp[0], 0, 1, 23);
    go("read len 0", 1, 1);
    printf("pool2 %.6s\n", pool[2]);
    write(pp[1], "x", 1);
    sel(IORING_OP_READ, pp[0], 1, 1, 24);
    go("read empty group", 1, 1);
    // Added at the tail, taken from the head.
    provide(1, pool[3], 16, 1, 30, 25);
    provide(1, pool[4], 16, 1, 31, 26);
    go("provide two", 2, 2);
    sel(IORING_OP_READ, pp[0], 1, 1, 27);
    go("read fifo", 1, 1);
    remove_(10, 1, 28);
    go("remove 10", 1, 1);
    remove_(10, 1, 29);
    go("remove again", 1, 1);

    provide(4, pool, 16, 2, 0, 30);
    go("provide group 2", 1, 1);
    struct iovec iv = {(void *)1, 4};
    write(pp[1], "readv!", 6);
    struct io_uring_sqe *e = sel(IORING_OP_READV, pp[0], 1, 2, 31);
    e->addr = (unsigned long)&iv;
    go("readv", 1, 1);
    printf("pool0 %.4s\n", pool[0]);
    struct iovec iv2[2] = {{0, 4}, {0, 4}};
    e = sel(IORING_OP_READV, pp[0], 2, 2, 32);
    e->addr = (unsigned long)iv2;
    go("readv 2", 1, 1);
    int fd = open("/tmp/pb", O_RDWR | O_CREAT | O_TRUNC, 0644);
    write(fd, "file data", 9);
    sel(IORING_OP_READ, fd, 16, 2, 33);
    go("read file", 1, 1);
    sel(IORING_OP_READ, fd, 16, 2, 34)->off = 100;
    go("read file eof", 1, 1);
    sel(IORING_OP_READ, 999, 16, 2, 35);
    go("read bad fd", 1, 1);
    sel(IORING_OP_READ, pp[1], 16, 2, 36);
    go("read write end", 1, 1);
    remove_(10, 2, 37);
    go("remove left", 1, 1);

    provide(4, pool, 16, 3, 0, 40);
    go("provide group 3", 1, 1);
    write(sv[1], "sock", 4);
    sel(IORING_OP_RECV, sv[0], 16, 3, 41);
    go("recv", 1, 1);
    write(sv[1], "0123456789", 10);
    sel(IORING_OP_RECV, sv[0], 4, 3, 42);
    go("recv more left", 1, 1);
    struct msghdr m = {0};
    struct iovec mv = {(void *)1, 3};
    m.msg_iov = &mv;
    m.msg_iovlen = 1;
    sel(IORING_OP_RECVMSG, sv[0], 1, 3, 43)->addr = (unsigned long)&m;
    go("recvmsg", 1, 1);
    m.msg_iovlen = 0;
    m.msg_iov = 0;
    sel(IORING_OP_RECVMSG, sv[0], 1, 3, 44)->addr = (unsigned long)&m;
    go("recvmsg no iov", 1, 1);
    sel(IORING_OP_RECV, sv[0], 4, 3, 45)->msg_flags = MSG_DONTWAIT;
    go("recv none left", 1, 1);
    provide(1, pool, 16, 3, 9, 46);
    go("provide one", 1, 1);
    sel(IORING_OP_RECV, sv[0], 4, 3, 47)->msg_flags = MSG_DONTWAIT;
    go("recv dontwait", 1, 1);
    close(sv[1]);
    sel(IORING_OP_RECV, sv[0], 4, 3, 48);
    go("recv eof", 1, 1);
    remove_(10, 3, 49);
    go("remove left", 1, 1);
    close(sv[0]);
    close(pp[0]);
    close(pp[1]);
    close(fd);
}

static void rings(void) {
    int pp[2];
    pipe(pp);
    struct io_uring_buf_ring *br = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    struct buf_reg q = {.ring_addr = (unsigned long)br, .ring_entries = 4, .bgid = 10};
    show("pbuf nr 2", reg(IORING_REGISTER_PBUF_RING, &q, 2));
    show("pbuf null", reg(IORING_REGISTER_PBUF_RING, 0, 1));
    q.ring_entries = 3;
    show("pbuf 3 entries", reg(IORING_REGISTER_PBUF_RING, &q, 1));
    q.ring_entries = 0;
    show("pbuf 0 entries", reg(IORING_REGISTER_PBUF_RING, &q, 1));
    q.ring_entries = 65536;
    show("pbuf 65536 entries", reg(IORING_REGISTER_PBUF_RING, &q, 1));
    q.ring_entries = 4;
    q.flags = 8;
    show("pbuf bad flag", reg(IORING_REGISTER_PBUF_RING, &q, 1));
    q.flags = 0;
    q.resv[1] = 1;
    show("pbuf resv", reg(IORING_REGISTER_PBUF_RING, &q, 1));
    q.resv[1] = 0;
    q.min_left = 1;
    show("pbuf min_left without inc", reg(IORING_REGISTER_PBUF_RING, &q, 1));
    show("  unregister", reg(IORING_UNREGISTER_PBUF_RING, &(struct buf_reg){.bgid = 10}, 1));
    q.min_left = 0;
    q.ring_addr += 16;
    show("pbuf unaligned", reg(IORING_REGISTER_PBUF_RING, &q, 1));
    q.ring_addr = 0;
    show("pbuf no address", reg(IORING_REGISTER_PBUF_RING, &q, 1));
    q.ring_addr = 0x10000;
    show("pbuf unmapped", reg(IORING_REGISTER_PBUF_RING, &q, 1));
    q.ring_addr = (unsigned long)br;
    status("status unknown", 10);
    show("pbuf", reg(IORING_REGISTER_PBUF_RING, &q, 1));
    show("pbuf again", reg(IORING_REGISTER_PBUF_RING, &q, 1));
    status("status", 10);
    provide(1, pool, 16, 10, 0, 50);
    go("provide to ring", 1, 1);
    remove_(1, 10, 51);
    go("remove from ring", 1, 1);
    write(pp[1], "ringdata", 8);
    sel(IORING_OP_READ, pp[0], 0, 10, 52);
    go("ring empty", 1, 1);
    memset(pool, 0, sizeof pool);
    add(br, 3, pool[0], 4, 100);
    add(br, 3, pool[1], 16, 200);
    sel(IORING_OP_READ, pp[0], 0, 10, 53);
    go("ring read", 1, 1);
    sel(IORING_OP_READ, pp[0], 2, 10, 54);
    go("ring read 2", 1, 1);
    printf("pool %.4s %.4s\n", pool[0], pool[1]);
    status("status", 10);
    q.flags = 1;
    show("unregister flags", reg(IORING_UNREGISTER_PBUF_RING, &q, 1));
    q.flags = 0;
    show("unregister", reg(IORING_UNREGISTER_PBUF_RING, &q, 1));
    show("unregister again", reg(IORING_UNREGISTER_PBUF_RING, &q, 1));
    status("status gone", 10);
    provide(1, pool, 16, 11, 0, 55);
    go("legacy group", 1, 1);
    q.bgid = 11;
    show("pbuf over buffers", reg(IORING_REGISTER_PBUF_RING, &q, 1));
    status("status legacy", 11);
    show("unregister legacy", reg(IORING_UNREGISTER_PBUF_RING, &q, 1));
    remove_(1, 11, 56);
    go("remove legacy", 1, 1);
    br->tail = 0;
    show("pbuf over empty group", reg(IORING_REGISTER_PBUF_RING, &q, 1));

    // Kernel memory, incremental.
    struct buf_reg k = {.ring_entries = 8, .bgid = 12, .flags = IOU_PBUF_RING_MMAP | PBUF_INC};
    show("pbuf mmap", reg(IORING_REGISTER_PBUF_RING, &k, 1));
    struct io_uring_buf_ring *kb = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, r.fd,
                                        IORING_OFF_PBUF_RING | (12ull << IORING_OFF_PBUF_SHIFT));
    printf("mapped %d\n", kb != MAP_FAILED);
    void *no = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, r.fd,
                    IORING_OFF_PBUF_RING | (13ull << IORING_OFF_PBUF_SHIFT));
    show("mmap unknown group", no == MAP_FAILED ? -1 : 0);
    no = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, r.fd,
              IORING_OFF_PBUF_RING | (11ull << IORING_OFF_PBUF_SHIFT));
    show("mmap user ring", no == MAP_FAILED ? -1 : 0);
    no = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, r.fd,
              IORING_OFF_PBUF_RING | (12ull << IORING_OFF_PBUF_SHIFT));
    show("mmap too long", no == MAP_FAILED ? -1 : 0);
    memset(pool, 0, sizeof pool);
    add(kb, 7, pool[0], 10, 7);
    add(kb, 7, pool[1], 16, 8);
    for (int i = 0; i < 3; i++) {
        write(pp[1], "inc!", 4);
        sel(IORING_OP_READ, pp[0], 0, 12, 60 + i);
        go("inc read", 1, 1);
        printf("  buf len %u off %ld\n", kb->bufs[0].len, (long)(kb->bufs[0].addr - (unsigned long)pool[0]));
        status("  status", 12);
    }
    printf("pool %.10s\n", pool[0]);
    show("unregister mmap", reg(IORING_UNREGISTER_PBUF_RING, &(struct buf_reg){.bgid = 12}, 1));
    show("unregister 11", reg(IORING_UNREGISTER_PBUF_RING, &(struct buf_reg){.bgid = 11}, 1));
    close(pp[0]);
    close(pp[1]);
}

static void multishot(void) {
    int pp[2], sv[2];
    pipe(pp);
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    struct io_uring_sqe *e = get(&r, IORING_OP_RECV, 70);
    e->fd = sv[0];
    e->ioprio = IORING_RECV_MULTISHOT;
    go("mshot recv no select", 1, 1);
    e = sel(IORING_OP_RECV, sv[0], 0, 20, 71);
    e->ioprio = IORING_RECV_MULTISHOT;
    e->msg_flags = MSG_WAITALL;
    go("mshot recv waitall", 1, 1);
    e = sel(IORING_OP_RECV, sv[0], 0, 20, 72);
    e->ioprio = 1 << 10;
    go("recv bad ioprio", 1, 1);
    e = sel(IORING_OP_RECV, sv[0], 0, 20, 73);
    e->ioprio = IORING_RECV_MULTISHOT;
    go("mshot recv no buffers", 1, 1);
    provide(3, pool, 16, 20, 0, 74);
    go("provide", 1, 1);
    e = sel(IORING_OP_RECV, sv[0], 0, 20, 75);
    e->ioprio = IORING_RECV_MULTISHOT;
    go("mshot recv armed", 1, 0);
    write(sv[1], "one", 3);
    go("mshot recv 1", 0, 1);
    write(sv[1], "two", 3);
    go("mshot recv 2", 0, 1);
    write(sv[1], "three", 5);
    go("mshot recv 3", 0, 1);
    write(sv[1], "four", 4);
    go("mshot recv out", 0, 1);
    printf("pool %.3s %.3s %.5s\n", pool[0], pool[1], pool[2]);
    provide(3, pool, 16, 20, 0, 76);
    go("provide", 1, 1);
    e = sel(IORING_OP_RECV, sv[0], 0, 20, 77);
    e->ioprio = IORING_RECV_MULTISHOT;
    go("mshot recv again", 1, 1);
    e = get(&r, IORING_OP_ASYNC_CANCEL, 78);
    e->addr = 77;
    go("mshot recv cancel", 1, 2);
    e = sel(IORING_OP_RECV, sv[0], 0, 20, 79);
    e->ioprio = IORING_RECV_MULTISHOT;
    go("mshot recv rearmed", 1, 0);
    close(sv[1]);
    go("mshot recv eof", 0, 1);
    close(sv[0]);
    remove_(10, 20, 80);
    go("remove left", 1, 1);

    // recvmsg: a header, the name and control before the payload.
    static char big[2][128];
    socketpair(AF_UNIX, SOCK_DGRAM, 0, sv);
    provide(2, big, 128, 21, 0, 81);
    go("provide big", 1, 1);
    struct msghdr m = {.msg_namelen = 8, .msg_controllen = 16};
    e = sel(IORING_OP_RECVMSG, sv[0], 1, 21, 82);
    e->addr = (unsigned long)&m;
    e->ioprio = IORING_RECV_MULTISHOT;
    go("mshot recvmsg", 1, 0);
    write(sv[1], "datagram", 8);
    go("mshot recvmsg 1", 0, 1);
    struct io_uring_recvmsg_out *o = (void *)big[0];
    printf("  name %u control %u payload %u flags %x: %.8s\n", o->namelen, o->controllen, o->payloadlen, o->flags,
           big[0] + sizeof *o + 8 + 16);
    static char lng[200];
    memset(lng, 'L', sizeof lng);
    write(sv[1], lng, sizeof lng);
    go("mshot recvmsg 2", 0, 1);
    o = (void *)big[1];
    printf("  name %u control %u payload %u flags %x\n", o->namelen, o->controllen, o->payloadlen, o->flags);
    close(sv[0]);
    close(sv[1]);

    // Multishot read.
    e = get(&r, IORING_OP_READ_MULTISHOT, 90);
    e->fd = pp[0];
    go("mshot read no select", 1, 1);
    sel(IORING_OP_READ_MULTISHOT, pp[0], 4, 22, 91);
    go("mshot read len", 1, 1);
    int fd = open("/tmp/pb", O_RDWR);
    provide(2, pool, 16, 22, 0, 92);
    go("provide", 1, 1);
    sel(IORING_OP_READ_MULTISHOT, fd, 0, 22, 93);
    go("mshot read file", 1, 1);
    sel(IORING_OP_READ_MULTISHOT, pp[0], 0, 22, 94);
    go("mshot read armed", 1, 0);
    write(pp[1], "rd1", 3);
    go("mshot read 1", 0, 1);
    write(pp[1], "rd2", 3);
    go("mshot read 2", 0, 1);
    write(pp[1], "rd3", 3);
    go("mshot read out", 0, 1);
    provide(2, pool, 16, 22, 0, 95);
    go("provide", 1, 1);
    sel(IORING_OP_READ_MULTISHOT, pp[0], 0, 22, 96);
    go("mshot read again", 1, 1);
    close(pp[1]);
    go("mshot read eof", 0, 1);
    close(pp[0]);
    close(fd);
}

static void sockets(void) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(4567)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int l = socket(AF_INET, SOCK_STREAM, 0);
    bind(l, (void *)&a, sizeof a);
    listen(l, 8);
    struct io_uring_sqe *e = get(&r, IORING_OP_ACCEPT, 100);
    e->fd = l;
    e->ioprio = 1 << 8;
    go("accept bad ioprio", 1, 1);
    e = get(&r, IORING_OP_ACCEPT, 101);
    e->fd = l;
    e->ioprio = ACCEPT_DONTWAIT;
    go("accept dontwait", 1, 1);
    e = get(&r, IORING_OP_ACCEPT, 102);
    e->fd = l;
    e->ioprio = IORING_ACCEPT_MULTISHOT;
    go("mshot accept", 1, 0);
    int c[2];
    for (int i = 0; i < 2; i++) {
        c[i] = socket(AF_INET, SOCK_STREAM, 0);
        connect(c[i], (void *)&a, sizeof a);
        enter(&r, 0, 1);
        struct io_uring_cqe *q = &r.cqes[*r.cq_head & *r.cq_mask];
        printf("accepted %d: ok %d flags %u\n", i, q->res >= 0, q->flags);
        int s = q->res;
        ++*r.cq_head;
        write(c[i], "tcp data", 8);
        usleep(20000);
        struct io_uring_sqe *x = get(&r, IORING_OP_RECV, 103);
        static char buf[16];
        x->fd = s;
        x->addr = (unsigned long)buf;
        x->len = i ? 16 : 3;
        go("tcp recv", 1, 1);
        close(s);
    }
    e = get(&r, IORING_OP_ASYNC_CANCEL, 104);
    e->addr = 102;
    go("mshot accept cancel", 1, 2);

    // Registered files on socket requests.
    int sv[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    show("register files", reg(IORING_REGISTER_FILES, sv, 2));
    static char buf[16];
    e = get(&r, IORING_OP_SEND, 110);
    e->fd = 1;
    e->flags = IOSQE_FIXED_FILE;
    e->addr = (unsigned long)"fixed";
    e->len = 5;
    go("fixed send", 1, 1);
    e = get(&r, IORING_OP_RECV, 111);
    e->fd = 0;
    e->flags = IOSQE_FIXED_FILE;
    e->addr = (unsigned long)buf;
    e->len = 16;
    go("fixed recv", 1, 1);
    struct iovec iv = {"message", 7};
    struct msghdr m = {.msg_iov = &iv, .msg_iovlen = 1};
    e = get(&r, IORING_OP_SENDMSG, 112);
    e->fd = 1;
    e->flags = IOSQE_FIXED_FILE;
    e->addr = (unsigned long)&m;
    go("fixed sendmsg", 1, 1);
    iv.iov_base = buf;
    e = get(&r, IORING_OP_RECVMSG, 113);
    e->fd = 0;
    e->flags = IOSQE_FIXED_FILE;
    e->addr = (unsigned long)&m;
    go("fixed recvmsg", 1, 1);
    printf("buf %.7s\n", buf);
    e = get(&r, IORING_OP_SHUTDOWN, 114);
    e->fd = 1;
    e->flags = IOSQE_FIXED_FILE;
    e->len = SHUT_WR;
    go("fixed shutdown", 1, 1);
    printf("eof %ld\n", (long)read(sv[0], buf, 1));
    e = get(&r, IORING_OP_SHUTDOWN, 115);
    e->fd = 9;
    e->flags = IOSQE_FIXED_FILE;
    go("fixed bad slot", 1, 1);
}

static void sends(void) {
    int sv[2];
    char got[32] = {0};
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    memcpy(pool[0], "provided-send", 13);
    provide(2, pool, 13, 30, 4, 120);
    go("provide", 1, 1);
    sel(IORING_OP_SEND, sv[0], 8, 30, 121);
    go("send select", 1, 1);
    printf("got %ld", (long)read(sv[1], got, sizeof got));
    printf(" %s\n", got);
    close(sv[1]);
    sel(IORING_OP_SEND, sv[0], 0, 30, 122);
    go("send broken", 1, 1);
    remove_(9, 30, 123);
    go("remove left", 1, 1);
    struct io_uring_sqe *e = get(&r, IORING_OP_SEND, 124);
    e->fd = sv[0];
    e->addr = (unsigned long)"x";
    e->len = 1;
    e->ioprio = 1 << 9;
    go("send bad ioprio", 1, 1);
    // A destination address.
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(4568)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int u = socket(AF_INET, SOCK_DGRAM, 0), v = socket(AF_INET, SOCK_DGRAM, 0);
    bind(u, (void *)&a, sizeof a);
    e = get(&r, IORING_OP_SEND, 125);
    e->fd = v;
    e->addr = (unsigned long)"to";
    e->len = 2;
    go("send no address", 1, 1);
    e = get(&r, IORING_OP_SEND, 126);
    e->fd = v;
    e->addr = (unsigned long)"to";
    e->len = 2;
    e->addr2 = (unsigned long)&a;
    e->addr_len = sizeof a;
    go("send to", 1, 1);
    // recvmsg with a source address, multishot.
    static char big[2][128];
    provide(2, big, 128, 31, 0, 127);
    go("provide", 1, 1);
    struct msghdr m = {.msg_namelen = sizeof a};
    e = sel(IORING_OP_RECVMSG, u, 1, 31, 128);
    e->addr = (unsigned long)&m;
    e->ioprio = IORING_RECV_MULTISHOT;
    go("mshot udp recvmsg", 1, 1);
    struct io_uring_recvmsg_out *o = (void *)big[0];
    struct sockaddr_in *from = (void *)(o + 1);
    printf("  name %u family %d control %u payload %u flags %x: %.2s\n", o->namelen, from->sin_family, o->controllen,
           o->payloadlen, o->flags, (char *)(from + 1));
    e = get(&r, IORING_OP_ASYNC_CANCEL, 129);
    e->addr = 128;
    go("cancel", 1, 2);
    // A name and control area larger than the buffer.
    m.msg_controllen = 200;
    e = sel(IORING_OP_RECVMSG, u, 1, 31, 130);
    e->addr = (unsigned long)&m;
    e->ioprio = IORING_RECV_MULTISHOT;
    sendto(v, "hi", 2, 0, (void *)&a, sizeof a);
    go("mshot header too big", 1, 1);
    struct buf_reg k = {.ring_entries = 8, .bgid = 32, .flags = IOU_PBUF_RING_MMAP | PBUF_INC, .min_left = 1};
    k.min_left = 4;
    show("pbuf min_left", reg(IORING_REGISTER_PBUF_RING, &k, 1));
    struct io_uring_buf_ring *kb = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, r.fd,
                                        IORING_OFF_PBUF_RING | (32ull << IORING_OFF_PBUF_SHIFT));
    int pp[2];
    pipe(pp);
    write(pp[1], "abcdefghijklmnopqrstuvwxyz", 26);
    add(kb, 7, pool[0], 10, 1);
    add(kb, 7, pool[1], 10, 2);
    int lens[] = {6, 1, 7, 0};
    for (int i = 0; i < 4; i++) {
        sel(IORING_OP_READ, pp[0], lens[i], 32, 131 + i);
        go("min_left read", 1, 1);
        printf("  len %u %u\n", kb->bufs[0].len, kb->bufs[1].len);
        status("  status", 32);
    }
    // Sends and failures with a ring.
    struct buf_reg q = {.ring_entries = 8, .bgid = 33, .flags = IOU_PBUF_RING_MMAP};
    show("pbuf", reg(IORING_REGISTER_PBUF_RING, &q, 1));
    struct io_uring_buf_ring *qb = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, r.fd,
                                        IORING_OFF_PBUF_RING | (33ull << IORING_OFF_PBUF_SHIFT));
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    for (int i = 0; i < 4; i++)
        add(qb, 7, pool[i], 16, 10 + i);
    sel(IORING_OP_SEND, sv[0], 8, 33, 140);
    go("ring send", 1, 1);
    printf("  len %u\n", qb->bufs[0].len);
    status("  status", 33);
    close(sv[1]);
    sel(IORING_OP_SEND, sv[0], 0, 33, 141);
    go("ring send broken", 1, 1);
    status("  status", 33);
    sel(IORING_OP_READ, pp[1], 0, 33, 142);
    go("ring read write end", 1, 1);
    status("  status", 33);
    int fd = open("/tmp/pb", O_RDWR);
    sel(IORING_OP_READ, fd, 0, 33, 143)->off = 1000;
    go("ring read eof", 1, 1);
    status("  status", 33);
    sel(IORING_OP_RECV, fd, 0, 33, 144);
    go("ring recv not a socket", 1, 1);
    status("  status", 33);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    printf("start\n");
    mk(&r, 8, 0, 0);
    legacy();
    rings();
    multishot();
    sockets();
    sends();
    printf("TEST PASS iouringbuf\n");
    return 0;
}
