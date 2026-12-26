// io_uring never blocks its submitter: an operation is tried without
// blocking, then waits for poll.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <linux/time_types.h>
#include <poll.h>
#include <pty.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/uio.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static int ring, shown, stray, linked;
static struct io_uring_params p;
static char *rq, big[1 << 20], in[1 << 20];
static struct io_uring_sqe *sqes;
#define U(o) ((unsigned *)(rq + (o)))

static void blocked(int s) { (void)s, write(1, "  (the submitter was blocked)\n", 30); }
static void put(int op, int fd, const void *b, unsigned len, int fl) {
    unsigned t = *U(p.sq_off.tail), i = t & *U(p.sq_off.ring_mask);
    sqes[i] = (struct io_uring_sqe){.opcode = op, .fd = fd, .addr = (unsigned long)b, .len = len, .msg_flags = fl, .off = op == IORING_OP_READ || op == IORING_OP_WRITE ? -1ULL : 0};
    if (stray == 1)
        sqes[i].addr2 = 1;
    if (stray == 2)
        sqes[i].file_index = 1;
    static struct __kernel_timespec lt = {0, 50000000};
    if (linked) {
        unsigned j = (t + 1) & *U(p.sq_off.ring_mask);
        sqes[i].flags = IOSQE_IO_LINK;
        sqes[j] = (struct io_uring_sqe){.opcode = IORING_OP_LINK_TIMEOUT, .addr = (unsigned long)&lt, .len = 1};
        U(p.sq_off.array)[j] = j;
    }
    U(p.sq_off.array)[i] = i;
    __atomic_store_n(U(p.sq_off.tail), t + 1 + linked, __ATOMIC_RELEASE);
    fflush(stdout), alarm(2);
    syscall(SYS_io_uring_enter, ring, 1 + linked, 0, 0, 0, 0);
    alarm(0);
}
static int result(void);
static int done(const char *what) {
    printf("  %s:", what), shown = 1;
    int r = result();
    puts(""), shown = 0;
    return r;
}
static int result(void) {
    int r = -1;
    for (int w = 0; w < 15 && *U(p.cq_off.head) == __atomic_load_n(U(p.cq_off.tail), __ATOMIC_ACQUIRE); w++)
        usleep(10000), syscall(SYS_io_uring_enter, ring, 0, 0, IORING_ENTER_GETEVENTS, 0, 0);
    unsigned h = *U(p.cq_off.head);
    if (h == __atomic_load_n(U(p.cq_off.tail), __ATOMIC_ACQUIRE))
        shown && printf(" waits");
    for (; h != __atomic_load_n(U(p.cq_off.tail), __ATOMIC_ACQUIRE); h++)
        r = ((struct io_uring_cqe *)(rq + p.cq_off.cqes))[h & *U(p.cq_off.ring_mask)].res, shown && printf(" %d", r);
    __atomic_store_n(U(p.cq_off.head), h, __ATOMIC_RELEASE);
    return r;
}
// Closed both: what still waits ends.
static void end(int a, int b) { close(a), close(b), done("closed"); }
static void drain(int fd) {
    int f = fcntl(fd, F_GETFL);
    long n, t = 0;
    fcntl(fd, F_SETFL, f | O_NONBLOCK);
    while ((n = read(fd, in, sizeof in)) > 0)
        t += n;
    fcntl(fd, F_SETFL, f);
    printf("  drained %s\n", t > 0 ? "some" : "none");
}
static void pairs(const char *name, int a, int b, int sock, unsigned len) {
    struct iovec v = {big, len};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1};
    printf("case: %s\n", name);
    // Fill it.
    int f = fcntl(a, F_GETFL);
    fcntl(a, F_SETFL, f | O_NONBLOCK);
    while (write(a, big, len) > 0)
        ;
    fcntl(a, F_SETFL, f);
    put(IORING_OP_WRITE, a, big, len, 0), done("write, full"), drain(b), done("then"), drain(b), done("then"), drain(b);
    fcntl(a, F_SETFL, f | O_NONBLOCK);
    while (write(a, big, len) > 0)
        ;
    put(IORING_OP_WRITE, a, big, len, 0), done("write, full, O_NONBLOCK");
    fcntl(a, F_SETFL, f), drain(b), done("then"), drain(b);
    if (sock) {
        while (send(a, big, len, MSG_DONTWAIT) > 0)
            ;
        put(IORING_OP_SEND, a, big, len, MSG_DONTWAIT), done("send, full, MSG_DONTWAIT");
        put(IORING_OP_SEND, a, big, len, 0), done("send, full"), put(IORING_OP_SENDMSG, a, &m, 1, 0), done("sendmsg, full"), drain(b), done("then"), drain(b), done("then"), drain(b);
    }
    put(IORING_OP_READ, b, in, 100, 0), done("read, empty"), write(a, "abc", 3), done("then");
    fcntl(b, F_SETFL, fcntl(b, F_GETFL) | O_NONBLOCK), put(IORING_OP_READ, b, in, 100, 0), done("read, empty, O_NONBLOCK"), write(a, "abc", 3), done("then");
    if (sock)
        put(IORING_OP_RECV, b, in, 100, 0), done("recv, empty, O_NONBLOCK"), write(a, "abc", 3), done("then"), put(IORING_OP_RECV, b, in, 100, MSG_DONTWAIT), done("recv, empty, MSG_DONTWAIT");
    end(a, b);
}
static void bigone(const char *name, int a, int b, int op, int fl) {
    printf("case: %s\n", name);
    fcntl(b, F_SETFL, O_NONBLOCK);
    put(op, a, big, sizeof big, fl);
    int n = result();
    printf("  %s\n", n < 0 ? "waits" : n < (int)sizeof big ? "a part" : "all");
    long t = 0, r;
    for (int i = 0; i < 100; i++, usleep(2000), syscall(SYS_io_uring_enter, ring, 0, 0, IORING_ENTER_GETEVENTS, 0, 0))
        while ((r = read(b, in, sizeof in)) > 0)
            t += r;
    if (n < 0)
        n = done("then");
    printf("  read as told %d\n", t == n);
    end(a, b);
}
static void nb(const char *what, int fd) {
    printf(" %s", what), put(IORING_OP_READ, fd, in, 4096, 0), done("");
    put(IORING_OP_ASYNC_CANCEL, -1, 0, 0, IORING_ASYNC_CANCEL_ANY), result(), usleep(5000), *U(p.cq_off.head) = *U(p.cq_off.tail), close(fd);
}
static void more(void) {
    puts("case: empty and O_NONBLOCK, a read");
    int m, t, s[2];
    sigset_t g;
    sigemptyset(&g), sigaddset(&g, SIGUSR1);
    nb("eventfd", eventfd(0, EFD_NONBLOCK)), nb("timerfd", timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK)), nb("signalfd", signalfd(-1, &g, SFD_NONBLOCK)), nb("inotify", inotify_init1(IN_NONBLOCK));
    openpty(&m, &t, 0, 0, 0), fcntl(t, F_SETFL, O_NONBLOCK), nb("terminal", t);
    openpty(&m, &t, 0, 0, 0), fcntl(m, F_SETFL, O_NONBLOCK), nb("pty master", m);
    m = open("/dev/kmsg", O_RDONLY | O_NONBLOCK), lseek(m, 0, SEEK_END), nb("kmsg", m);
    mkfifo("/tmp/uf", 0600), m = open("/tmp/uf", O_RDWR | O_NONBLOCK), nb("fifo", m), unlink("/tmp/uf");
    nb("UDP", socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0)), nb("netlink", socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK, 0));
    nb("userfaultfd", syscall(SYS_userfaultfd, O_NONBLOCK));
    socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, s), nb("socket", s[0]);
    struct sockaddr_in a = {AF_INET, htons(7001), {htonl(INADDR_LOOPBACK)}};
    int l = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    bind(l, (void *)&a, sizeof a), listen(l, 5), put(IORING_OP_ACCEPT, l, 0, 0, 0), done("accept, O_NONBLOCK");
    puts("case: closed while it waits");
    int c = socket(AF_INET, SOCK_STREAM, 0), q[2], o[2];
    close(l), connect(c, (void *)&a, sizeof a), printf("  accepted %d\n", done("then") > 0), close(c), close(s[1]);
    pipe(q), pipe(o), put(IORING_OP_READ, q[0], in, 100, 0), dup2(o[0], q[0]), write(o[1], "wrong", 5), done("another file has its number"), write(q[1], "abc", 3), done("then");
    puts("case: fields without a use");
    socketpair(AF_UNIX, SOCK_STREAM, 0, s);
    struct msghdr mh = {0};
    for (int op = 0; op < 3; op++) {
        int ops[] = {IORING_OP_RECV, IORING_OP_RECVMSG, IORING_OP_SENDMSG};
        stray = 1, put(ops[op], s[0], &mh, 1, MSG_DONTWAIT), done("addr2"), stray = 2, put(ops[op], s[0], &mh, 1, MSG_DONTWAIT), done("file_index"), stray = 0;
    }
}
static long cpu(void) {
    struct timespec t;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static void ringwait(int ms) {
    struct __kernel_timespec k = {0, ms * 1000000};
    struct io_uring_getevents_arg a = {.ts = (unsigned long)&k};
    syscall(SYS_io_uring_enter, ring, 0, 1, IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG, &a, sizeof a);
}
static void pairof(int *c, int *k, int port) {
    struct sockaddr_in a = {AF_INET, htons(port), {htonl(INADDR_LOOPBACK)}};
    int l = socket(AF_INET, SOCK_STREAM, 0);
    *c = socket(AF_INET, SOCK_STREAM, 0);
    bind(l, (void *)&a, sizeof a), listen(l, 5), connect(*c, (void *)&a, sizeof a), *k = accept(l, 0, 0), close(l);
}
static void partly(void) {
    int s[2], c, k, m, t;
    puts("case: a vector of more than 64 KB");
    for (int i = 0; i < (int)sizeof big; i++)
        big[i] = i % 251;
    struct iovec v[2] = {{big, 65536}, {big + 65536, 5000}};
    pipe(s), put(IORING_OP_WRITEV, s[1], v, 2, 0), done("writev, a pipe"), drain(s[0]), done("then"), drain(s[0]), end(s[0], s[1]);
    pipe(s), fcntl(s[1], F_SETFL, O_NONBLOCK), printf("  plain writev, O_NONBLOCK %zd\n", writev(s[1], v, 2)), close(s[0]), close(s[1]);
    puts("case: ready, but not for this");
    unsigned long long n = -3ULL;
    int e = eventfd(0, 0);
    write(e, &n, 8), n = 5, put(IORING_OP_WRITE, e, &n, 8, 0);
    long t0 = cpu();
    ringwait(500), printf("  waiting used CPU: %d\n", cpu() - t0 > 200), done("eventfd"), read(e, in, 8), done("then"), close(e);
    struct termios o;
    for (int j = 0; j < 4; j++) {
        openpty(&m, &t, 0, 0, 0), tcgetattr(t, &o), cfmakeraw(&o), o.c_cc[VMIN] = 5, o.c_cc[VTIME] = j & 1, tcsetattr(t, TCSANOW, &o);
        printf("  VMIN 5, VTIME %d:", j & 1);
        if (j < 2)
            put(IORING_OP_READ, t, in, 100, 0), done(" none"), write(m, "ab", 2), done(" two"), write(m, "cde", 3), done(" five");
        else
            write(m, "ab", 2), usleep(1000), fcntl(t, F_SETFL, O_NONBLOCK), printf(" plain read %zd", read(t, in, 100)), printf(" %zd\n", read(t, in, 100));
        close(m), close(t), result();
    }
    puts("case: shut down for reading");
    struct sockaddr_in a = {AF_INET, htons(7003), {htonl(INADDR_LOOPBACK)}};
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    bind(u, (void *)&a, sizeof a), connect(u, (void *)&a, sizeof a), shutdown(u, SHUT_RD), put(IORING_OP_RECV, u, in, 100, 0), done("UDP recv"), put(IORING_OP_READ, u, in, 100, 0), done("UDP read"), close(u);
    socketpair(AF_UNIX, SOCK_DGRAM, 0, s), shutdown(s[0], SHUT_RD), put(IORING_OP_RECV, s[0], in, 100, 0), done("unix datagram recv"), end(s[0], s[1]);
    socketpair(AF_UNIX, SOCK_DGRAM, 0, s), put(IORING_OP_RECV, s[0], in, 100, 0), done("it waits"), shutdown(s[0], SHUT_RD), done("then"), end(s[0], s[1]);
    puts("case: MSG_WAITALL, partly done");
    for (int j = 0; j < 7; j++) {
        const char *w[] = {"cancelled", "link timeout", "the end", "a reset", "nothing yet, cancelled", "MSG_DONTWAIT", "a large send, cancelled"};
        printf(" %s\n", w[j]);
        if (j == 6)
            socketpair(AF_UNIX, SOCK_STREAM, 0, s), c = s[0], k = s[1];
        else
            pairof(&c, &k, 7010 + j);
        if (j != 4)
            send(c, big, 40, 0), usleep(300000);
        linked = j == 1;
        put(j == 6 ? IORING_OP_SEND : IORING_OP_RECV, k, j == 6 ? big : in, j == 6 ? sizeof big : 100, MSG_WAITALL | (j == 5 ? MSG_DONTWAIT : 0)), linked = 0;
        if (j == 1)
            done("both");
        else if (j == 2)
            shutdown(c, SHUT_WR), done("result");
        else if (j == 3)
            setsockopt(c, SOL_SOCKET, SO_LINGER, &(struct linger){1, 0}, 8), close(c), done("result");
        else if (j == 5)
            done("result");
        else {
            put(IORING_OP_ASYNC_CANCEL, -1, 0, 0, IORING_ASYNC_CANCEL_ANY), usleep(10000);
            int got = 0;
            for (unsigned h = *U(p.cq_off.head); h != *U(p.cq_off.tail); h++) {
                int r = ((struct io_uring_cqe *)(rq + p.cq_off.cqes))[h & *U(p.cq_off.ring_mask)].res;
                j == 6 && r > 1 ? printf("  a part") : printf("  %d", r), got++;
            }
            printf(", %d results\n", got), *U(p.cq_off.head) = *U(p.cq_off.tail);
        }
        if (j != 3)
            close(c);
        close(k);
    }
}
static void peeked(void) {
    int c, k;
    puts("case: MSG_PEEK and MSG_WAITALL");
    for (int j = 0; j < 2; j++) {
        pairof(&c, &k, 7030 + j), send(c, big, j ? 100 : 40, 0), usleep(50000), memset(in, 0, 100);
        put(IORING_OP_RECV, k, in, 100, MSG_PEEK | MSG_WAITALL), done(j ? "all there" : "40 of 100");
        if (!j)
            put(IORING_OP_RECV, k, big + 100000, 20000, MSG_PEEK | MSG_WAITALL), done("40 of 20000"), send(c, big, 20000, 0), done("then");
        printf("  bytes 39, 40: %d %d\n", (unsigned char)in[39], (unsigned char)in[40]), close(c), close(k), result();
    }
}
int main(void) {
    int s[2], ty[] = {SOCK_STREAM, SOCK_SEQPACKET, SOCK_DGRAM};
    const char *nm[] = {"stream", "seqpacket", "datagram"};
    setvbuf(stdout, 0, _IOFBF, 65536);
    sigaction(SIGALRM, &(struct sigaction){.sa_handler = blocked}, 0), signal(SIGPIPE, SIG_IGN);
    ring = syscall(SYS_io_uring_setup, 8, &p);
    rq = mmap(0, p.cq_off.cqes + p.cq_entries * 16 + 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ring, IORING_OFF_SQ_RING);
    sqes = mmap(0, p.sq_entries * sizeof *sqes, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ring, IORING_OFF_SQES);
    for (int i = 0; i < 3; i++)
        socketpair(AF_UNIX, ty[i], 0, s), pairs(nm[i], s[0], s[1], 1, 60000);
    pipe(s), pairs("pipe", s[1], s[0], 0, 4096);
    socketpair(AF_UNIX, SOCK_STREAM, 0, s), bigone("send of 1 MB", s[0], s[1], IORING_OP_SEND, 0);
    socketpair(AF_UNIX, SOCK_STREAM, 0, s), bigone("send of 1 MB, MSG_WAITALL", s[0], s[1], IORING_OP_SEND, MSG_WAITALL);
    socketpair(AF_UNIX, SOCK_STREAM, 0, s), bigone("write of 1 MB", s[0], s[1], IORING_OP_WRITE, 0);
    pipe(s), bigone("write of 1 MB to a pipe", s[1], s[0], IORING_OP_WRITE, 0);
    puts("case: others");
    unsigned long long v = -2ULL;
    int e = eventfd(0, 0), m, t;
    write(e, &v, 8), v = 5, put(IORING_OP_WRITE, e, &v, 8, 0), done("eventfd, full"), read(e, in, 8), done("then"), read(e, in, 8), put(IORING_OP_READ, e, in, 8, 0), done("eventfd, empty"), write(e, &v, 8), done("then");
    e = timerfd_create(CLOCK_MONOTONIC, 0), put(IORING_OP_READ, e, in, 8, 0), done("timerfd"), timerfd_settime(e, 0, &(struct itimerspec){.it_value.tv_nsec = 1000000}, 0), done("then");
    openpty(&m, &t, 0, 0, 0), put(IORING_OP_READ, t, in, 100, 0), done("terminal"), write(m, "ab", 2), done("part of a line"), write(m, "c\n", 2), done("then");
    struct sockaddr_in a = {AF_INET, htons(7000), {htonl(INADDR_LOOPBACK)}};
    int l = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM, 0);
    bind(l, (void *)&a, sizeof a), listen(l, 5), put(IORING_OP_ACCEPT, l, 0, 0, 0), done("accept"), connect(c, (void *)&a, sizeof a);
    int k = done("then") ;
    put(IORING_OP_RECV, k, in, 100, MSG_WAITALL), done("recv, MSG_WAITALL"), send(c, big, 40, 0), done("some of it"), send(c, big, 60, 0), done("the rest");
    put(IORING_OP_RECV, k, in, 100, 0), done("recv"), shutdown(c, SHUT_WR), done("the end"), end(c, k), close(l);
    more();
    partly(), peeked();
    puts("TEST PASS uringfirst");
}
