// io_uring sends and receives over several provided buffers (IORING_RECVSEND_BUNDLE).
#define _GNU_SOURCE
#include <errno.h>
#include <linux/time_types.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
// Not in older headers.
#ifndef IORING_RECVSEND_BUNDLE
#define IORING_RECVSEND_BUNDLE (1U << 4)
#define IORING_FEAT_RECVSEND_BUNDLE (1U << 14)
#endif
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
static struct io_uring_buf_ring *r;
static char *mem;
static unsigned short tail;
// Completions: result, first buffer, + more to come, ~ buffer not used up, ! more to read; then what receives put in the buffers.
static void got(const char *w) {
    enter(0, 0);
    printf("  %s:", w);
    struct io_uring_cqe *c = (void *)(g + q.cq_off.cqes);
    for (; *AT(q.cq_off.head) != *AT(q.cq_off.tail); ++*AT(q.cq_off.head)) {
        struct io_uring_cqe *e = c + (*AT(q.cq_off.head) & (q.cq_entries - 1));
        printf(" %d=%d", (int)e->user_data, e->res);
        if (e->flags & IORING_CQE_F_BUFFER) printf("#%d", e->flags >> 16);
        printf("%s%s%s", e->flags & IORING_CQE_F_MORE ? "+" : "", e->flags & 16 ? "~" : "", e->flags & IORING_CQE_F_SOCK_NONEMPTY ? "!" : "");
    }
    unsigned short h = 0;
    struct io_uring_buf_status st = {.buf_group = 1};
    if (!syscall(SYS_io_uring_register, fd, IORING_REGISTER_PBUF_STATUS, &st, 1)) h = st.head, printf(" head %d of %d", h, tail);
    puts("");
}
static void have(void) {
    printf("  buffers:");
    for (int i = 0; i < 16; i++) if (mem[i * 256]) printf(" %d:%.256s", i, mem + i * 256);
    puts(""), memset(mem, 0, 8192);
}
static void add(int bid, int len) {
    struct io_uring_buf *b = &r->bufs[tail & 15];
    b->addr = (long)(mem + bid * 256), b->len = len, b->bid = bid, __atomic_store_n(&r->tail, ++tail, __ATOMIC_RELEASE);
}
static void fresh(int inc) {
    struct io_uring_buf_reg a = {.ring_addr = (long)r, .ring_entries = 16, .bgid = 1, .flags = inc ? 2 : 0};
    if (fd > 0) close(fd);
    memset(&q, 0, sizeof q), fd = syscall(SYS_io_uring_setup, 16, &q), g = mmap(0, 8192, 3, MAP_SHARED, fd, 0), s = mmap(0, 4096, 3, MAP_SHARED, fd, IORING_OFF_SQES);
    memset(r, 0, 4096), memset(mem, 0, 8192), tail = 0;
    if (syscall(SYS_io_uring_register, fd, IORING_REGISTER_PBUF_RING, &a, 1)) perror("ring");
}
static void text(int bid, int len) { for (int i = 0; i < len; i++) mem[bid * 256 + i] = 'a' + (bid * 5 + i) % 26; add(bid, len); }
static void each(void) { while (*AT(q.sq_off.head) != *AT(q.sq_off.tail)) enter(1, 0); }
#define B(op, f, len, more, ud) ({ struct io_uring_sqe *e = put(op, f, 0, len, 0, 0, ud); e->flags = IOSQE_BUFFER_SELECT, e->buf_group = 1, e->ioprio = IORING_RECVSEND_BUNDLE | (more); e; })
static void pair(int kind, int *p) {
    if (kind < 2) { socketpair(AF_UNIX, kind ? SOCK_DGRAM : SOCK_STREAM, 0, p); return; }
    struct sockaddr_in a = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
    socklen_t n = sizeof a;
    int l = socket(AF_INET, SOCK_STREAM, 0);
    bind(l, (void *)&a, n), listen(l, 1), getsockname(l, (void *)&a, &n), p[0] = socket(AF_INET, SOCK_STREAM, 0), connect(p[0], (void *)&a, n), p[1] = accept(l, 0, 0), close(l);
}
static void in(int f) { char b[4000]; int n; usleep(20000); while ((n = recv(f, b, sizeof b, MSG_DONTWAIT)) >= 0) { printf("  peer: %d %.*s\n", n, n > 60 ? 60 : n, b); if (!n) break; } }
int main(void) {
    int p[2];
    setvbuf(stdout, 0, _IOLBF, 0), alarm(55);
    r = mmap(0, 4096, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0), mem = mmap(0, 8192, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    fresh(0), printf("bundles: %d\n", !!(q.features & IORING_FEAT_RECVSEND_BUNDLE));
    static const char *const kinds[] = {"unix stream", "unix datagram", "tcp"};
    for (int k = 0; k < 3; k++) for (int inc = 0; inc < 2; inc++) {
        printf("case: send, %s%s\n", kinds[k], inc ? ", incremental" : "");
        pair(k, p), fresh(inc);
        text(0, 10), text(1, 10), text(2, 10), B(IORING_OP_SEND, p[0], 0, 0, 1), each(), got("all"), in(p[1]);
        text(3, 10), text(4, 10), text(5, 10), B(IORING_OP_SEND, p[0], 15, 0, 2), each(), got("15"), in(p[1]);
        B(IORING_OP_SEND, p[0], 0, 0, 3), each(), got("the rest"), in(p[1]);
        B(IORING_OP_SEND, p[0], 0, 0, 4), each(), got("none"), in(p[1]);
        text(6, 10), put(IORING_OP_SEND, p[0], 0, 0, 0, 0, 5)->flags = IOSQE_BUFFER_SELECT, s[(*AT(q.sq_off.tail) - 1) & 15].buf_group = 1, each(), got("one, no bundle"), in(p[1]);
        text(7, 10), text(8, 0), text(9, 10), B(IORING_OP_SEND, p[0], 0, 0, 6), each(), got("an empty one between"), in(p[1]);
        printf("case: receive, %s%s\n", kinds[k], inc ? ", incremental" : "");
        fresh(inc);
        for (int i = 0; i < 4; i++) add(i, 10);
        send(p[1], "abcdefghijklmnopqrstuvwxy", 25, 0), usleep(20000), B(IORING_OP_RECV, p[0], 0, 0, 1), each(), got("25"), have();
        send(p[1], "0123456789ABCDEFGHIJ", 20, 0), usleep(20000), B(IORING_OP_RECV, p[0], 0, 0, 2), each(), got("20"), have();
        B(IORING_OP_RECV, p[0], 0, 0, 3)->msg_flags = MSG_DONTWAIT, each(), got("no more"), have();
        while (recv(p[0], (char[100]){0}, 100, MSG_DONTWAIT) > 0);
        for (int i = 4; i < 10; i++) add(i, 10);
        B(IORING_OP_RECV, p[0], 0, 0, 4), each(), got("waits"), send(p[1], "abcdefghijklmno", 15, 0), usleep(20000), got("15 came"), have();
        send(p[1], "abcdefghijklmnopqrstuvwxy", 25, 0), usleep(20000), B(IORING_OP_RECV, p[0], 12, 0, 5), each(), got("12 of 25"), have();
        while (recv(p[0], (char[100]){0}, 100, MSG_DONTWAIT) > 0);
        for (int i = 10; i < 16; i++) add(i, 10);
        send(p[1], "abcdefghijklmno", 15, 0), usleep(20000), B(IORING_OP_RECV, p[0], 25, 0, 6)->msg_flags = MSG_WAITALL, each(), got("15 of 25, WAITALL"), send(p[1], "0123456789ABCDEFG", 17, 0), usleep(20000), got("17 more"), have();
        close(p[0]), close(p[1]), pair(k, p);
        printf("case: multishot receive, %s%s\n", kinds[k], inc ? ", incremental" : "");
        fresh(inc);
        for (int i = 0; i < 12; i++) add(i, 10);
        B(IORING_OP_RECV, p[0], 0, IORING_RECV_MULTISHOT, 1), each(), got("armed");
        send(p[1], "abcdefghijklmnopqrstuvwxy", 25, 0), usleep(20000), got("25"), have();
        send(p[1], "abcde", 5, 0), usleep(20000), got("5"), have();
        send(p[1], "0123456789", 10, 0), send(p[1], "ABCDEFGHIJKLMNO", 15, 0), usleep(20000), got("10 and 15"), have();
        send(p[1], "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz", 78, 0), usleep(20000), got("78"), have();
        shutdown(p[1], SHUT_WR), usleep(20000), got("the end"), have();
        close(p[0]), close(p[1]);
    }
    puts("case: refused"), pair(0, p), fresh(0), text(0, 10), text(1, 10);
    struct iovec v = {mem + 1024, 5};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1};
    B(IORING_OP_SEND, p[0], 0, 0, 1)->flags = 0, each(), got("a send without buffers to pick");
    B(IORING_OP_RECV, p[0], 0, 0, 2)->flags = 0, each(), got("a receive without");
    B(IORING_OP_SENDMSG, p[0], 0, 0, 3)->addr = (long)&m, each(), got("sendmsg");
    B(IORING_OP_RECVMSG, p[0], 0, 0, 4)->addr = (long)&m, each(), got("recvmsg");
    B(IORING_OP_SEND, p[0], 0, IORING_RECV_MULTISHOT, 5), each(), got("a multishot send"), in(p[1]);
    B(IORING_OP_SEND, p[0], 0, 0, 6)->msg_flags = MSG_WAITALL, each(), got("a send, WAITALL"), in(p[1]);
    B(IORING_OP_SEND, p[0], 0, 0, 7)->buf_group = 9, each(), got("no such group");
    B(IORING_OP_READ, p[0], 0, 0, 8), each(), got("a read");
    puts("case: provided the old way"), fresh(0);
    put(IORING_OP_PROVIDE_BUFFERS, 3, mem, 10, 0, 0, 1)->buf_group = 2, each(), got("given"), memcpy(mem, "0123456789abcdefghijABCDEFGHIJ", 30);
    B(IORING_OP_SEND, p[0], 0, 0, 2)->buf_group = 2, each(), got("a send"), in(p[1]);
    send(p[1], "abcdefghijklmnopqrstuvwxy", 25, 0), B(IORING_OP_RECV, p[0], 0, 0, 3)->buf_group = 2, each(), got("a receive"), printf("  buffers: %.30s\n", mem);
    puts("case: more buffers than room"), close(p[0]), close(p[1]), pair(0, p), fresh(0);
    char *big = mmap(0, 1 << 24, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memset(big, 'x', 1 << 24);
    for (int i = 0; i < 4; i++) r->bufs[i] = (struct io_uring_buf){(long)(big + (i << 22)), 1 << 22, i};
    tail = 4, __atomic_store_n(&r->tail, 4, __ATOMIC_RELEASE);
    B(IORING_OP_SEND, p[0], 0, 0, 1), each();
    long sum = 0;
    for (int n, z = 0; z < 20;) if ((n = recv(p[1], big, 1 << 20, MSG_DONTWAIT)) > 0) sum += n, z = 0; else z++, usleep(2000), enter(0, 0);
    printf("  came: %ld\n", sum), got("a stream takes");
    puts("case: a receive, provided the old way");
    close(p[0]), close(p[1]), pair(0, p), fresh(0);
    put(IORING_OP_PROVIDE_BUFFERS, 8, mem, 10, 0, 0, 1)->buf_group = 2, each(), got("given");
    send(p[1], "abcdefghijklmnopqrstuvwxy", 25, 0), B(IORING_OP_RECV, p[0], 0, 0, 2)->buf_group = 2, each(), got("25"), printf("  buffers: %.80s\n", mem);
    send(p[1], "ABCDEFGHIJKLMNO", 15, 0), B(IORING_OP_RECV, p[0], 12, 0, 3)->buf_group = 2, each(), got("12"), printf("  buffers: %.80s\n", mem);
    B(IORING_OP_RECV, p[0], 0, IORING_RECV_MULTISHOT, 4)->buf_group = 2, each(), got("multishot"), printf("  buffers: %.80s\n", mem);
    send(p[1], "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJ", 46, 0), usleep(20000), got("46"), printf("  buffers: %.80s\n", mem);
    puts("case: ends and errors");
    for (int inc = 0; inc < 2; inc++) {
        close(p[0]), close(p[1]), pair(0, p), fresh(inc);
        for (int i = 0; i < 6; i++) add(i, 10);
        B(IORING_OP_RECV, p[0], 0, IORING_RECV_MULTISHOT, 1), each(), send(p[1], "abcdefghijklmno", 15, 0), shutdown(p[1], SHUT_WR), usleep(20000), got("15 and the end"), have();
        B(IORING_OP_RECV, p[0], 0, 0, 2), each(), got("the end"), have();
        B(IORING_OP_RECV, p[0], 0, IORING_RECV_MULTISHOT, 3), each(), got("the end, multishot"), have();
        fresh(inc), text(0, 10), text(1, 10), text(2, 10), close(p[1]);
        B(IORING_OP_SEND, p[0], 15, 0, 4), each(), got("nobody there");
        B(IORING_OP_SEND, p[0], 0, 0, 5), each(), got("again");
        p[1] = dup(0);
    }
    for (int inc = 0; inc < 2; inc++) {
        printf("case: no room%s\n", inc ? ", incremental" : "");
        close(p[0]), close(p[1]), pair(1, p), fresh(inc);
        int n = 0;
        while (send(p[0], "full", 4, MSG_DONTWAIT) == 4) n++;
        text(0, 10), text(1, 10), text(2, 10), text(3, 10), text(4, 10);
        B(IORING_OP_SEND, p[0], 0, 0, 1)->msg_flags = MSG_DONTWAIT, each(), got("DONTWAIT");
        text(5, 10), text(6, 10), text(7, 10), text(8, 10);
        B(IORING_OP_SEND, p[0], 20, 0, 2), each(), got("20 wait");
        for (int i = 0; i < n + 6; i++) {
            char b[100];
            int k = recv(p[1], b, 100, MSG_DONTWAIT);
            if (k > 0 && memcmp(b, "full", 4)) printf("  peer: %d %.*s\n", k, k, b);
            enter(0, 0);
        }
        got("room"), in(p[1]), got("room"), in(p[1]);
    }
    for (int inc = 0; inc < 2; inc++) for (int len = 0; len < 2; len++) {
        printf("case: a stream without room%s%s\n", inc ? ", incremental" : "", len ? ", with a length" : "");
        close(p[0]), close(p[1]), pair(0, p), fresh(inc);
        for (int i = 0; i < 4; i++) r->bufs[i] = (struct io_uring_buf){(long)(big + (i << 20)), 1 << 20, i};
        tail = 3, __atomic_store_n(&r->tail, 3, __ATOMIC_RELEASE);
        B(IORING_OP_SEND, p[0], len ? 3 << 19 : 0, 0, 1), each(), got("waits");
        tail = 4, __atomic_store_n(&r->tail, 4, __ATOMIC_RELEASE), got("another buffer");
        sum = 0;
        for (int n, z = 0; z < 20;) if ((n = recv(p[1], big + (8 << 20), 1 << 20, MSG_DONTWAIT)) > 0) sum += n, z = 0; else z++, usleep(2000), enter(0, 0);
        printf("  came: %ld\n", sum), got("done");
    }
    puts("case: 600 buffers");
    close(p[0]), close(p[1]), pair(0, p), fresh(0);
    struct io_uring_buf_ring *l = mmap(0, 1 << 14, 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    struct io_uring_buf_reg a = {.ring_addr = (long)l, .ring_entries = 1024, .bgid = 3};
    printf("  ring %d\n", (int)syscall(SYS_io_uring_register, fd, IORING_REGISTER_PBUF_RING, &a, 1));
    for (int i = 0; i < 1024; i++) l->bufs[i].addr = (long)(big + i * 8), l->bufs[i].len = 8, l->bufs[i].bid = i;
    __atomic_store_n(&l->tail, 600, __ATOMIC_RELEASE), B(IORING_OP_SEND, p[0], 0, 0, 1)->buf_group = 3, each(), got("sent");
    fresh(0), memset(l, 0, 1 << 14), printf("  ring %d\n", (int)syscall(SYS_io_uring_register, fd, IORING_REGISTER_PBUF_RING, &a, 1));
    for (int i = 0; i < 1024; i++) l->bufs[i].addr = (long)(big + i * 8), l->bufs[i].len = 8, l->bufs[i].bid = i;
    __atomic_store_n(&l->tail, 1000, __ATOMIC_RELEASE), B(IORING_OP_RECV, p[1], 0, 0, 2)->buf_group = 3, each(), got("received"), B(IORING_OP_RECV, p[1], 4000, 0, 3)->buf_group = 3, each(), got("with a length");
    puts("case: a first buffer without a length"), fresh(0), add(0, 0), add(1, 10), B(IORING_OP_SEND, p[0], 0, 0, 1), each(), got("send"), send(p[0], "hello", 5, 0), B(IORING_OP_RECV, p[1], 0, 0, 2), each(), got("receive"), B(IORING_OP_RECV, p[1], 5, 0, 3), each(), got("receive 5");
    fresh(0), add(0, 10), add(1, 10), B(IORING_OP_RECV, p[1], 5, 0, 3), each(), got("receive 5"), printf("  lengths: %d %d\n", r->bufs[0].len, r->bufs[1].len);
    fresh(0), add(0, 0), add(1, 10), add(2, 10), add(3, 10), send(p[0], "hello", 5, 0), B(IORING_OP_RECV, p[1], 5, 0, 4), each(), got("5 at the head"), printf("  lengths: %d %d %d\n", r->bufs[1].len, r->bufs[2].len, r->bufs[3].len);
    puts("case: polled first"), close(p[0]), close(p[1]), pair(0, p), fresh(0);
    for (int i = 0; i < 4; i++) text(i, 10);
    B(IORING_OP_SEND, p[0], 15, IORING_RECVSEND_POLL_FIRST, 1), each(), got("send"), in(p[1]), B(IORING_OP_SEND, p[0], 15, 0, 2), each(), got("send"), in(p[1]);
    puts("case: cancelled while it waits"), close(p[0]), close(p[1]), pair(1, p), fresh(0);
    while (send(p[0], "full", 4, MSG_DONTWAIT) == 4);
    text(0, 10), text(1, 10), text(2, 10), B(IORING_OP_SEND, p[0], 20, 0, 1), each(), got("waits"), put(IORING_OP_ASYNC_CANCEL, 0, (void *)1, 0, 0, 0, 2), each(), got("cancelled");
    B(IORING_OP_RECV, p[0], 0, 0, 3), each(), got("a receive waits"), put(IORING_OP_ASYNC_CANCEL, 0, (void *)3, 0, 0, 0, 4), each(), got("cancelled");
    puts("case: linked"), close(p[0]), close(p[1]), pair(0, p), fresh(0), text(0, 10), text(1, 10), text(2, 10);
    B(IORING_OP_SEND, p[0], 15, 0, 1)->flags |= IOSQE_IO_LINK, put(IORING_OP_NOP, 0, 0, 0, 0, 0, 2), enter(2, 0), got("send"), in(p[1]);
    for (int inc = 0; inc < 2; inc++) for (int more = 0; more < 2; more++) for (int way = 0; way < 6; way++) {
        printf("case: a receive runs out of buffers, %s%s%s\n", (char *[]){"the length of the last", "one without a length next", "the length of one of two", "a length, provided the old way", "part of the last", "part of the last of two"}[way], inc ? ", incremental" : "", more ? ", multishot" : "");
        close(p[0]), close(p[1]), pair(0, p), fresh(inc);
        if (way == 3) put(IORING_OP_PROVIDE_BUFFERS, 1, mem, 10, 0, 0, 9)->buf_group = 2, each();
        else add(0, way == 4 ? 20 : 10);
        if (way == 5) add(1, 10);
        if (way == 1) add(1, 0), add(2, 10);
        if (way == 2) add(1, 10);
        send(p[1], "abcdefghijklmnopqrstuvwxy", 25, 0);
        B(IORING_OP_RECV, p[0], way == 1 ? 0 : way == 5 ? 15 : 10, more ? IORING_RECV_MULTISHOT : 0, 1)->buf_group = way == 3 ? 2 : 1, each(), got("25"), have(), in(p[0]);
        send(p[1], "ABCDE", 5, 0), usleep(20000), got("5 more"), have(), in(p[0]);
    }
    for (int inc = 0; inc < 2; inc++) for (int way = 0; way < 3; way++) {
        printf("case: a send of 15, %s%s\n", (char *[]){"part of the last", "all of the last", "of three"}[way], inc ? ", incremental" : ""), close(p[0]), close(p[1]), pair(0, p), fresh(inc);
        text(0, 10), text(1, way == 1 ? 5 : 10), way == 2 ? text(2, 10) : 0, B(IORING_OP_SEND, p[0], 15, 0, 1), each(), got("send"), in(p[1]), B(IORING_OP_SEND, p[0], 15, 0, 2), each(), got("again"), in(p[1]);
    }
    for (int inc = 0; inc < 2; inc++) {
        printf("case: a multishot receive of 20%s\n", inc ? ", incremental" : ""), close(p[0]), close(p[1]), pair(0, p), fresh(inc);
        for (int i = 0; i < 6; i++) add(i, 10);
        B(IORING_OP_RECV, p[0], 20, IORING_RECV_MULTISHOT, 1), each();
        send(p[1], "abcdefghijklmnopqrstuvwxy", 25, 0), usleep(20000), got("25"), have(), send(p[1], "ABCDE", 5, 0), usleep(20000), got("5"), have(), send(p[1], "0123456789abcdefghijklmnopqrstuvwxy", 35, 0), usleep(20000), got("35"), have();
    }
    puts("case: timed out while it waits");
    struct __kernel_timespec ms60 = {0, 60000000};
    for (int stream = 0; stream < 2; stream++) {
        close(p[0]), close(p[1]), pair(!stream, p), fresh(0);
        if (stream) for (int i = 0; i < 2; i++) r->bufs[i] = (struct io_uring_buf){(long)(big + (i << 20)), 1 << 20, i}, tail = i + 1, __atomic_store_n(&r->tail, tail, __ATOMIC_RELEASE);
        else { while (send(p[0], "full", 4, MSG_DONTWAIT) == 4); text(0, 10), text(1, 10), text(2, 10); }
        B(IORING_OP_SEND, p[0], stream ? 0 : 20, 0, 1)->flags |= IOSQE_IO_LINK, put(IORING_OP_LINK_TIMEOUT, -1, &ms60, 1, 0, 0, 2), enter(2, 0), got("waits"), usleep(100000), enter(0, 0), usleep(5000), enter(0, 0);
        struct io_uring_cqe *c = (void *)(g + q.cq_off.cqes);
        for (; *AT(q.cq_off.head) != *AT(q.cq_off.tail); ++*AT(q.cq_off.head)) {
            struct io_uring_cqe *e = c + (*AT(q.cq_off.head) & (q.cq_entries - 1));
            printf("  %d: %s flags %x\n", (int)e->user_data, e->res > 0 ? "some" : strerrorname_np(-e->res), e->flags);
        }
        got("then");
    }
    for (int inc = 0; inc < 2; inc++) {
        printf("case: a last buffer without a length%s\n", inc ? ", incremental" : ""), close(p[0]), close(p[1]), pair(0, p), fresh(inc);
        text(0, 10), text(1, 0), B(IORING_OP_SEND, p[0], 0, 0, 1), each(), got("send"), in(p[1]), text(2, 10), B(IORING_OP_SEND, p[0], 0, 0, 2), each(), got("send"), in(p[1]);
        fresh(inc), add(0, 10), add(1, 0), add(2, 0), send(p[1], "abcdefghijklmno", 15, 0), B(IORING_OP_RECV, p[0], 25, 0, 3), each(), got("receive"), have(), in(p[0]);
    }
    puts("TEST PASS uringbundle");
}
