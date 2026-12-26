// What io_uring copies when a request is submitted (IORING_FEAT_SUBMIT_STABLE):
// each request waits behind a linked poll, or for its file, while the
// memory it named is overwritten.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <linux/openat2.h>
#include <linux/time_types.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#define U(o) ((unsigned *)(rq + (o)))
#define OP_BIND 56 // IORING_OP_BIND, not in older headers
static struct io_uring_params p;
static struct io_uring_sqe *sqes;
static char *rq, in[300], out[300], big[1 << 20];
static int ring;
static struct { // what is overwritten
    struct msghdr m;
    struct iovec v[2];
    struct sockaddr_in a;
    struct __kernel_timespec t;
    struct epoll_event e;
    struct open_how how;
    char path[64], path2[64], name[32], val[32], ctl[64];
} A;
static struct io_uring_sqe *next(int op, int fd, unsigned long ud) {
    unsigned t = *U(p.sq_off.tail), i = t & *U(p.sq_off.ring_mask);
    sqes[i] = (struct io_uring_sqe){.opcode = op, .fd = fd, .user_data = ud};
    U(p.sq_off.array)[i] = i, *U(p.sq_off.tail) = t + 1;
    return &sqes[i];
}
static void go(int wait) {
    struct __kernel_timespec k = {1, 0};
    struct io_uring_getevents_arg g = {.ts = (unsigned long)&k};
    syscall(SYS_io_uring_enter, ring, *U(p.sq_off.tail) - *U(p.sq_off.head), wait, IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG, &g, sizeof g);
}
static int get(unsigned long ud) {
    for (int i = 0; i < 50; i++) {
        go(0);
        while (*U(p.cq_off.head) != *U(p.cq_off.tail)) {
            struct io_uring_cqe c = ((struct io_uring_cqe *)(rq + p.cq_off.cqes))[(*U(p.cq_off.head))++ & *U(p.cq_off.ring_mask)];
            if (c.user_data == ud)
                return c.res;
        }
        usleep(10000);
    }
    next(IORING_OP_ASYNC_CANCEL, -1, 0)->cancel_flags = IORING_ASYNC_CANCEL_ANY, go(0), usleep(2000), go(0), *U(p.cq_off.head) = *U(p.cq_off.tail);
    return 1000;
}
static int gate[2];
static void hold(void) {
    struct io_uring_sqe *s = next(IORING_OP_POLL_ADD, gate[0], 1);
    s->poll32_events = POLLIN, s->flags = IOSQE_IO_LINK;
}
static int freed(void) {
    char c;
    go(0), memset(&A, 0xff, sizeof A), write(gate[1], "x", 1);
    int r = get(2);
    read(gate[0], &c, 1);
    return r;
}
static void msg(void *buf, int n, int len) {
    A.v[0] = (struct iovec){buf, n}, A.v[1] = (struct iovec){(char *)buf + n, len - n};
    A.m = (struct msghdr){.msg_iov = A.v, .msg_iovlen = 2};
}
int main(void) {
    int s[2], r;
    struct io_uring_sqe *q;
    setvbuf(stdout, 0, _IOFBF, 65536), signal(SIGPIPE, SIG_IGN);
    ring = syscall(SYS_io_uring_setup, 32, &p);
    rq = mmap(0, p.cq_off.cqes + p.cq_entries * 16, 3, MAP_SHARED, ring, 0);
    sqes = mmap(0, p.sq_entries * 64, 3, MAP_SHARED, ring, IORING_OFF_SQES);
    for (int i = 0; i < (int)sizeof big; i++)
        big[i] = i % 251;
    memcpy(out, big, sizeof out), pipe(gate), mkdir("/tmp/us", 0700), chdir("/tmp/us");
    puts("case: waiting for the file");
    socketpair(AF_UNIX, SOCK_STREAM, 0, s), fcntl(s[0], F_SETFL, O_NONBLOCK);
    msg(in, 10, 100), q = next(IORING_OP_RECVMSG, s[1], 2), q->addr = (long)&A.m, q->len = 1, go(0), memset(&A.v, 0xff, sizeof A.v), write(s[0], out, 100);
    r = get(2), printf("  recvmsg, iovecs: %d %s\n", r, memcmp(in, out, 100) ? "wrong" : "right");
    msg(in, 10, 100), q = next(IORING_OP_RECVMSG, s[1], 2), q->addr = (long)&A.m, q->len = 1, go(0), memset(&A, 0xff, sizeof A), write(s[0], out, 100);
    r = get(2), printf("  recvmsg, all: %d %s\n", r, memcmp(in, out, 100) ? "wrong" : "right");
    msg(in, 10, 100), q = next(IORING_OP_READV, s[1], 2), q->addr = (long)A.v, q->len = 2, q->off = -1, go(0), memset(&A, 0xff, sizeof A), write(s[0], out, 100);
    r = get(2), printf("  readv: %d %s\n", r, memcmp(in, out, 100) ? "wrong" : "right");
    for (int k = 0; k < 2; k++) {
        long n = 0, g;
        while ((g = write(s[0], big, sizeof big)) > 0)
            n += g;
        msg(out, 10, 100), q = next(k ? IORING_OP_WRITEV : IORING_OP_SENDMSG, s[0], 2), q->addr = k ? (long)A.v : (long)&A.m, q->len = 1 + k, q->off = k ? -1 : 0, go(0), memset(&A, 0xff, sizeof A);
        while (n > 0)
            n -= read(s[1], big, n < (long)sizeof big ? n : (long)sizeof big);
        r = get(2), memset(in, 0, 100), n = recv(s[1], in, 300, MSG_DONTWAIT), printf("  %s: %d there %ld %s\n", k ? "writev" : "sendmsg", r, n, memcmp(in, out, 100) ? "wrong" : "right");
    }
    puts("case: MSG_WAITALL");
    for (int k = 0; k < 2; k++) {
        msg(in, 30, 100), q = next(IORING_OP_RECVMSG, s[1], 2), q->addr = (long)&A.m, q->len = 1, q->msg_flags = MSG_WAITALL, memset(in, 0, 100), alarm(3), go(0), alarm(0), memset(&A, 0xff, sizeof A);
        write(s[0], out, 40), usleep(20000), go(0), printf("  recvmsg: %s", *U(p.cq_off.head) == *U(p.cq_off.tail) ? "waits" : "done");
        if (k)
            next(IORING_OP_ASYNC_CANCEL, -1, 3)->addr = 2;
        else
            write(s[0], out + 40, 60);
        r = get(2), printf(", then %d %s\n", r, memcmp(in, out, k ? 40 : 100) ? "wrong" : "right");
    }
    for (int i = 0; i < (int)sizeof big; i++)
        big[i] = i % 251;
    msg(big, 1000, sizeof big), q = next(IORING_OP_SENDMSG, s[0], 2), q->addr = (long)&A.m, q->len = 1, q->msg_flags = MSG_WAITALL, alarm(3), go(0), alarm(0), memset(&A, 0xff, sizeof A);
    static char back[1 << 20];
    long n = 0, g;
    for (int i = 0; i < 200 && n < (long)sizeof back; i++)
        if ((g = recv(s[1], back + n, sizeof back - n, MSG_DONTWAIT)) > 0)
            n += g;
        else
            go(0), usleep(1000);
    r = get(2), printf("  sendmsg: %d, got %ld %s\n", r, n, memcmp(back, big, n) ? "wrong" : "right");
    puts("case: linked behind another");
    hold(), msg(in, 10, 100), q = next(IORING_OP_RECVMSG, s[1], 2), q->addr = (long)&A.m, q->len = 1, write(s[0], out, 100), printf("  recvmsg %d\n", freed());
    hold(), msg(out, 10, 100), q = next(IORING_OP_SENDMSG, s[0], 2), q->addr = (long)&A.m, q->len = 1, printf("  sendmsg %d\n", freed());
    hold(), msg(in, 10, 100), q = next(IORING_OP_READV, s[1], 2), q->addr = (long)A.v, q->len = 2, q->off = -1, printf("  readv %d\n", freed());
    hold(), msg(out, 10, 100), q = next(IORING_OP_WRITEV, s[0], 2), q->addr = (long)A.v, q->len = 2, q->off = -1, printf("  writev %d\n", freed());
    int l = socket(AF_INET, SOCK_STREAM, 0), u = socket(AF_INET, SOCK_DGRAM, 0), c = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {AF_INET, htons(7050), {htonl(INADDR_LOOPBACK)}};
    hold(), A.a = a, q = next(OP_BIND, l, 2), q->addr = (long)&A.a, q->addr2 = sizeof a, printf("  bind %d\n", freed());
    listen(l, 5), hold(), A.a = a, q = next(IORING_OP_CONNECT, c, 2), q->addr = (long)&A.a, q->addr2 = sizeof a, printf("  connect %d\n", freed());
    hold(), A.a = a, q = next(IORING_OP_SEND, u, 2), q->addr = (long)out, q->len = 10, q->addr2 = (long)&A.a, q->addr_len = sizeof a, printf("  send to %d\n", freed());
    hold(), strcpy(A.path, "f"), q = next(IORING_OP_OPENAT, AT_FDCWD, 2), q->addr = (long)A.path, q->open_flags = O_CREAT | O_RDWR, q->len = 0600, printf("  openat %s\n", freed() > 0 ? "done" : "failed");
    hold(), strcpy(A.path, "f"), A.how = (struct open_how){.flags = O_RDWR}, q = next(IORING_OP_OPENAT2, AT_FDCWD, 2), q->addr = (long)A.path, q->addr2 = (long)&A.how, q->len = sizeof A.how, printf("  openat2 %s\n", freed() > 0 ? "done" : "failed");
    struct statx x;
    hold(), strcpy(A.path, "f"), q = next(IORING_OP_STATX, AT_FDCWD, 2), q->addr = (long)A.path, q->addr2 = (long)&x, q->len = STATX_SIZE, printf("  statx %d\n", freed());
    hold(), strcpy(A.path, "f"), strcpy(A.path2, "g"), q = next(IORING_OP_RENAMEAT, AT_FDCWD, 2), q->addr = (long)A.path, q->addr2 = (long)A.path2, q->len = AT_FDCWD, printf("  renameat %d\n", freed());
    hold(), strcpy(A.path, "g"), strcpy(A.path2, "h"), q = next(IORING_OP_LINKAT, AT_FDCWD, 2), q->addr = (long)A.path, q->addr2 = (long)A.path2, q->len = AT_FDCWD, printf("  linkat %d\n", freed());
    hold(), strcpy(A.path, "g"), strcpy(A.path2, "i"), q = next(IORING_OP_SYMLINKAT, AT_FDCWD, 2), q->addr = (long)A.path, q->addr2 = (long)A.path2, printf("  symlinkat %d\n", freed());
    hold(), strcpy(A.path, "d"), q = next(IORING_OP_MKDIRAT, AT_FDCWD, 2), q->addr = (long)A.path, q->len = 0700, printf("  mkdirat %d\n", freed());
    strcpy(A.path, "g"), strcpy(A.name, "user.x"), strcpy(A.val, "value"), hold(), q = next(IORING_OP_SETXATTR, 0, 2), q->addr = (long)A.name, q->addr2 = (long)A.val, q->addr3 = (long)A.path, q->len = 5, r = freed(), memset(in, 0, 9), g = getxattr("g", "user.x", in, 9), printf("  setxattr %d %ld %s\n", r, g, in);
    strcpy(A.path, "g"), strcpy(A.name, "user.x"), hold(), q = next(IORING_OP_GETXATTR, 0, 2), q->addr = (long)A.name, q->addr2 = (long)in, q->addr3 = (long)A.path, q->len = 9, printf("  getxattr %d\n", freed());
    hold(), strcpy(A.path, "h"), q = next(IORING_OP_UNLINKAT, AT_FDCWD, 2), q->addr = (long)A.path, printf("  unlinkat %d\n", freed());
    int ep = epoll_create1(0);
    struct epoll_event e = {0};
    hold(), A.e = (struct epoll_event){EPOLLIN, {.u32 = 5}}, write(s[0], out, 1), q = next(IORING_OP_EPOLL_CTL, ep, 2), q->off = s[1], q->len = EPOLL_CTL_ADD, q->addr = (long)&A.e, r = freed(), epoll_wait(ep, &e, 1, 0), printf("  epoll_ctl %d %x %d\n", r, e.events, e.data.u32);
    hold(), A.t = (struct __kernel_timespec){0, 1000000}, q = next(IORING_OP_TIMEOUT, -1, 2), q->addr = (long)&A.t, q->len = 1, printf("  timeout %d\n", freed());
    puts("case: bad ones, linked");
    for (int k = 0; k < 9; k++) {
        const char *w[] = {"recvmsg", "sendmsg", "readv", "writev", "connect", "send to", "openat", "epoll_ctl", "timeout"};
        const int op[] = {IORING_OP_RECVMSG, IORING_OP_SENDMSG, IORING_OP_READV, IORING_OP_WRITEV, IORING_OP_CONNECT, IORING_OP_SEND, IORING_OP_OPENAT, IORING_OP_EPOLL_CTL, IORING_OP_TIMEOUT};
        hold(), q = next(op[k], k == 7 ? ep : k == 8 ? -1 : u, 2), q->addr = 8, q->len = k == 5 ? 10 : 1, q->off = k == 7 ? s[1] : k == 4 ? 16 : k == 5 ? 8 : 0;
        if (k == 5)
            q->addr = (long)out, q->addr_len = 16;
        go(0), printf("  %s: %s", w[k], *U(p.cq_off.head) == *U(p.cq_off.tail) ? "waits" : "fails at once"), printf(" %d\n", freed());
    }
    puts("TEST PASS uringstable");
}
