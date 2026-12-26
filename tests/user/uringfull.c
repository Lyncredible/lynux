// io_uring completions with no room for them, work told of from other rings, and
// rings that poll each other.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/io_uring.h>
#include <linux/time_types.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <sys/wait.h>
#include <unistd.h>

#define U(o) ((unsigned *)(rq + (o)))
static struct io_uring_params p;
static struct io_uring_sqe *sqes;
static char *rq, in[100];
static int ring, a[2], b[2];
static struct io_uring_sqe *next(int op, int fd, unsigned long ud) {
    unsigned t = *U(p.sq_off.tail), i = t & *U(p.sq_off.ring_mask);
    sqes[i] = (struct io_uring_sqe){.opcode = op, .fd = fd, .user_data = ud};
    U(p.sq_off.array)[i] = i, *U(p.sq_off.tail) = t + 1;
    return &sqes[i];
}
static void go(void) {
    long r = syscall(SYS_io_uring_enter, ring, *U(p.sq_off.tail) - *U(p.sq_off.head), 0, IORING_ENTER_GETEVENTS, 0, 0);
    if (r < 0)
        printf(" (enter %d)", errno);
}
static int cmp(const void *x, const void *y) { return strcmp(x, y); }
static void results(void) {
    char s[32][32];
    int n = 0;
    usleep(2000), go();
    for (unsigned h = *U(p.cq_off.head); h != *U(p.cq_off.tail); h++) {
        struct io_uring_cqe *c = &((struct io_uring_cqe *)(rq + p.cq_off.cqes))[h & *U(p.cq_off.ring_mask)];
        snprintf(s[n++], 32, " %llu:%d", c->user_data, c->res);
    }
    *U(p.cq_off.head) = *U(p.cq_off.tail);
    qsort(s, n, 32, cmp);
    for (int i = 0; i < n; i++)
        fputs(s[i], stdout);
    puts("");
}

static int other;
static void setup(int n) {
    memset(&p, 0, sizeof p);
    ring = syscall(SYS_io_uring_setup, n, &p);
    rq = mmap(0, 8192 + p.cq_off.cqes + p.cq_entries * 16, 3, MAP_SHARED, ring, 0), sqes = mmap(0, p.sq_entries * 64, 3, MAP_SHARED, ring, IORING_OFF_SQES);
}
static void look(const char *what) {
    printf("  %s:", what);
    for (unsigned h = *U(p.cq_off.head); h != *U(p.cq_off.tail); h++) {
        struct io_uring_cqe *c = &((struct io_uring_cqe *)(rq + p.cq_off.cqes))[h & *U(p.cq_off.ring_mask)];
        printf(" %llu:%d/%x", c->user_data, c->res, c->flags);
    }
    *U(p.cq_off.head) = *U(p.cq_off.tail);
    printf(", overflow flag %d count %u\n", *U(p.sq_off.flags) >> 1 & 1, *U(p.cq_off.overflow));
}
static void *send_to(void *x) {
    struct io_uring_params q = {};
    int r = syscall(SYS_io_uring_setup, 4, &q);
    char *m = mmap(0, 8192, 3, MAP_SHARED, r, 0);
    struct io_uring_sqe *e = mmap(0, 4096, 3, MAP_SHARED, r, IORING_OFF_SQES);
    usleep(30000);
    e[0] = (struct io_uring_sqe){.opcode = IORING_OP_MSG_RING, .fd = ring, .off = 70, .len = 5, .user_data = 1};
    ((unsigned *)(m + q.sq_off.array))[0] = 0, *(unsigned *)(m + q.sq_off.tail) = 1;
    syscall(SYS_io_uring_enter, r, 1, 0, 0, 0, 0);
    return 0;
}
static void on_ring(const char *what, int fd, int ev) {
    // In a child: this once stopped the kernel.
    fflush(stdout);
    if (!fork()) {
        setup(4), other = ring;
        struct io_uring_sqe *s = next(IORING_OP_POLL_ADD, fd < 0 ? ring : fd, 1);
        s->poll32_events = ev, go(), usleep(1000), getppid();
        printf("  %s:", what), results();
        next(IORING_OP_NOP, -1, 2), go(), getppid(), printf("    a nop"), results();
        next(IORING_OP_ASYNC_CANCEL, -1, 3)->addr = 1, go(), printf("    cancelled"), results();
        _exit(0);
    }
    wait(0);
}
static int sp[2];
static void *writer(void *x) {
    usleep(50000), write(*(int *)x, "12345", 5);
    return 0;
}
static int empty[2];
static void queue(void) {
    static struct __kernel_timespec far = {100, 0}, soon = {0, 100000000};
    struct io_uring_sqe *s;
    s = next(IORING_OP_READ, sp[0], 1), s->addr = (long)in, s->len = 10, s->off = -1, s->flags = IOSQE_IO_LINK, next(IORING_OP_NOP, -1, 2);
    s = next(IORING_OP_TIMEOUT, -1, 3), s->addr = (long)&far, s->len = 1, s->flags = IOSQE_IO_HARDLINK, next(IORING_OP_NOP, -1, 4);
    s = next(IORING_OP_POLL_ADD, sp[0], 5), s->poll32_events = POLLIN;
    s = next(IORING_OP_TIMEOUT, -1, 6), s->addr = (long)&soon, s->len = 1, s->flags = IOSQE_IO_HARDLINK, s = next(IORING_OP_MKDIRAT, -100, 7), s->addr = (long)"/tmp/later", s->len = 0755;
    s = next(IORING_OP_TIMEOUT, -1, 8), s->addr = (long)&far, s->len = 1, s->flags = IOSQE_IO_HARDLINK, next(IORING_OP_NOP, -1, 9)->flags = IOSQE_IO_HARDLINK, s = next(IORING_OP_MKDIRAT, -100, 10), s->addr = (long)"/tmp/later", s->len = 0755;
    s = next(IORING_OP_TIMEOUT, -1, 11), s->addr = (long)&far, s->len = 1, s->flags = IOSQE_IO_HARDLINK, s = next(IORING_OP_SPLICE, empty[1], 12), s->splice_fd_in = empty[0], s->len = 5, s->off = s->splice_off_in = -1;
    syscall(SYS_io_uring_enter, ring, 12, 0, 0, 0, 0);
}
static void *submitter(void *x) {
    queue();
    return 0;
}
// The requests of a thread, a process and a program that end.
static void ends(void) {
    const char *n[] = {"a thread", "a process", "a program", "a program, for a set-user-ID one"};
    char buf[4096];
    int in = open("/proc/self/exe", O_RDONLY), out = open("/tmp/suid", O_WRONLY | O_CREAT, 0700), k;
    while ((k = read(in, buf, sizeof buf)) > 0)
        write(out, buf, k);
    close(in), close(out), chmod("/tmp/suid", 04755), chmod("/tmp", 0755);
    pipe(empty);
    for (k = 0; k < 4; k++) {
        int end[2], c;
        recv(sp[0], buf, 9, MSG_DONTWAIT), pipe(end), rmdir("/tmp/later"), fflush(stdout);
        if (!(c = fork())) {
            pthread_t t;
            struct io_uring_sqe *s;
            if (k == 3)
                setgid(1000), setuid(1000);
            setup(16), fcntl(ring, F_SETFD, 0), prctl(PR_SET_PDEATHSIG, 0);
            if (k == 0) {
                pthread_create(&t, 0, submitter, 0), pthread_join(t, 0), usleep(10000);
                printf("  %s:", n[k]), results(), usleep(150000), printf("    later"), results();
                write(sp[1], "x", 1), usleep(10000), printf("    data"), results();
                s = next(IORING_OP_ASYNC_CANCEL, -1, 99), s->cancel_flags = IORING_ASYNC_CANCEL_ANY, go(), usleep(20000), printf("    left"), results(), _exit(0);
            }
            if (!fork()) {
                close(end[1]), read(end[0], buf, 1), usleep(10000);
                printf("  %s:", n[k]), results(), _exit(0);
            }
            queue();
            if (k >= 2)
                fcntl(end[1], F_SETFD, FD_CLOEXEC), execl("/tmp/suid", "uringfull", "wait", (char *)0), perror("exec");
            _exit(0);
        }
        close(end[0]), close(end[1]), waitpid(c, 0, 0), usleep(200000), printf("    mkdir %s\n", access("/tmp/later", F_OK) ? "never ran" : "ran");
    }
}
int main(int argc, char **argv) {
    if (argc > 2) {
        // A set-user-ID program that polls its input, the ring.
        for (int i = 0; i < 20; i++)
            poll(&(struct pollfd){0, POLLIN}, 1, 0), usleep(10000);
        return 0;
    }
    if (argc > 1) {
        usleep(200000), printf("    in the program, uid %d\n", geteuid());
        return 0;
    }
    static struct __kernel_timespec ms = {0, 1000000}, far = {100, 0};
    struct io_uring_sqe *s;
    pthread_t t;
    setvbuf(stdout, 0, _IONBF, 0), alarm(40);
    puts("case: a repeating timeout nobody reaps");
    for (int k = 0; k < 3; k++) {
        setup(2);
        s = next(IORING_OP_TIMEOUT, -1, 7), s->addr = (long)&ms, s->len = 1, s->timeout_flags = k == 1 ? 96 : 64, s->flags = k ? IOSQE_IO_LINK : 0;
        if (k)
            next(IORING_OP_NOP, -1, 9);
        go();
        for (int i = 0; i < 50; i++)
            usleep(1000);
        look(k == 0 ? "alone" : k == 1 ? "linked, success" : "linked"), go(), look("  after enter"), usleep(5000), go(), look("  later"), close(ring);
    }
    puts("case: overflow by a counted timeout");
    setup(2);
    for (int i = 0; i < 2; i++)
        for (int j = next(IORING_OP_NOP, -1, i * 2 + 1) && next(IORING_OP_NOP, -1, i * 2 + 2); j; j = 0)
            i ? go() : (s = 0, go());
    look("four"), s = next(IORING_OP_TIMEOUT, -1, 7), s->addr = (long)&far, s->len = 1, s->off = 4, go();
    for (int i = 0; i < 2; i++)
        next(IORING_OP_NOP, -1, i * 2 + 1), next(IORING_OP_NOP, -1, i * 2 + 2), go();
    printf("  flag %d\n", *U(p.sq_off.flags) >> 1 & 1), look("five"), go(), look("then"), close(ring);
    puts("case: a counted timeout ended by another ring");
    setup(4);
    s = next(IORING_OP_TIMEOUT, -1, 7), s->addr = (long)&far, s->len = 1, s->off = 1, s->flags = IOSQE_IO_LINK, next(IORING_OP_NOP, -1, 9), go();
    pthread_create(&t, 0, send_to, 0);
    for (int i = 0; i < 20; i++)
        usleep(5000);
    look("without entering"), pthread_join(t, 0), close(ring);
    puts("case: a cancel behind a cancelled request");
    setup(8);
    s = next(IORING_OP_TIMEOUT, -1, 1), s->addr = (long)&far, s->len = 1, s->flags = IOSQE_IO_HARDLINK, s = next(IORING_OP_ASYNC_CANCEL, -1, 2), s->addr = 3, s = next(IORING_OP_TIMEOUT, -1, 3), s->addr = (long)&far, s->len = 1, go();
    struct io_uring_sync_cancel_reg r = {.addr = 1, .fd = -1, .timeout = {-1, -1}};
    printf("  %ld\n", syscall(SYS_io_uring_register, ring, IORING_REGISTER_SYNC_CANCEL, &r, 1)), usleep(5000), look("without entering");
    puts("case: a ring's poll of a ring");
    on_ring("itself, POLLIN", -1, POLLIN), on_ring("itself, POLLOUT", -1, POLLOUT), on_ring("another, POLLIN", ring, POLLIN);
    if (!fork()) {
        setup(4), other = ring;
        struct io_uring_params q = p;
        struct io_uring_sqe *e = sqes;
        char *m = rq;
        setup(4), next(IORING_OP_POLL_ADD, other, 1)->poll32_events = POLLIN, go();
        e[0] = (struct io_uring_sqe){.opcode = IORING_OP_POLL_ADD, .fd = ring, .user_data = 2, .poll32_events = POLLIN};
        ((unsigned *)(m + q.sq_off.array))[0] = 0, *(unsigned *)(m + q.sq_off.tail) = 1;
        syscall(SYS_io_uring_enter, other, 1, 0, 0, 0, 0), getppid(), usleep(1000);
        printf("  each other:"), results(), next(IORING_OP_NOP, -1, 3), go(), getppid(), usleep(1000), printf("    a nop"), results();
        _exit(0);
    }
    wait(0);
    puts("case: errors");
    setup(8);
    int fd[2] = {0, 1}, n = 99;
    syscall(SYS_io_uring_register, ring, IORING_REGISTER_FILES, fd, 2);
    s = next(IORING_OP_FILES_UPDATE, -1, 1), s->addr = (long)&n, s->len = 1, go(), printf("  a bad descriptor into slot 0:"), results();
    next(IORING_OP_FSYNC, 0, 2)->flags = IOSQE_FIXED_FILE, next(IORING_OP_CLOSE, 0, 3)->file_index = 1, go(), printf("    slot 0"), results();
    char *ro = mmap(0, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    int pf[2], zf = open("/proc/self/exe", O_RDONLY), big = open("/tmp/e", O_RDWR | O_CREAT, 0600);
    pipe(pf), printf("  splice(2) at the end, read-only offset: %ld", (long)splice(big, (void *)ro, pf[1], 0, 10, 0)), printf(" errno %d\n", errno), errno = 0;
    printf("  splice(2) of data: %ld", (long)splice(zf, (void *)ro, pf[1], 0, 10, 0)), printf(" errno %d\n", errno);
    puts("case: a repeating poll nobody reaps");
    int ep = epoll_create1(0);
    char c = 'x';
    setup(2), socketpair(AF_UNIX, SOCK_STREAM, 0, sp);
    s = next(IORING_OP_POLL_ADD, sp[0], 7), s->poll32_events = POLLIN, s->len = IORING_POLL_ADD_MULTI, go();
    for (int i = 0; i < 7; i++)
        write(sp[1], &c, 1), usleep(1000), go();
    look("7 writes"), go(), look("  after enter"), write(sp[1], &c, 1), usleep(1000), go(), look("  another write"), close(ring);
    puts("case: a ring in an epoll file");
    setup(4), epoll_ctl(ep, EPOLL_CTL_ADD, ring, &(struct epoll_event){EPOLLIN, {.u32 = 1}});
    struct epoll_event ev;
    next(IORING_OP_POLL_ADD, ep, 1)->poll32_events = POLLIN, go(), getppid(), printf("  epoll_wait %d\n", epoll_wait(ep, &ev, 1, 0)), look("polls it"), next(IORING_OP_NOP, -1, 2), go(), usleep(1000), go(), look("after a nop"), close(ring);
    puts("case: the table is full");
    setup(8);
    int ls = socket(AF_UNIX, SOCK_STREAM, 0), cl = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un un = {AF_UNIX, "/tmp/full"};
    bind(ls, (void *)&un, sizeof un), listen(ls, 5), printf("  connect %d\n", connect(cl, (void *)&un, sizeof un));
    syscall(SYS_io_uring_register, ring, IORING_REGISTER_FILES, fd, 2);
    next(IORING_OP_ACCEPT, ls, 1)->file_index = IORING_FILE_INDEX_ALLOC, go(), printf("  accept anywhere:"), results(), printf("    the peer reads %ld\n", (long)read(cl, &c, 1));
    s = next(IORING_OP_OPENAT, -100, 2), s->addr = (long)"/", s->file_index = IORING_FILE_INDEX_ALLOC, go(), printf("  open anywhere:"), results();
    s = next(IORING_OP_OPENAT, -100, 2), s->addr = (long)"/", s->file_index = 3, go(), printf("  open past the end:"), results();
    puts("case: a ring in SCM_RIGHTS");
    char cb[CMSG_SPACE(4)] = {};
    struct iovec iov = {&c, 1};
    struct msghdr mh = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb};
    struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
    cm->cmsg_level = SOL_SOCKET, cm->cmsg_type = SCM_RIGHTS, cm->cmsg_len = CMSG_LEN(4);
    for (int k = 0; k < 2; k++)
        *(int *)CMSG_DATA(cm) = k ? ep : ring, errno = 0, printf("  %s: %ld", k ? "an epoll file" : "a ring", (long)sendmsg(sp[0], &mh, 0)), printf(" errno %d\n", errno);
    puts("case: a cancel and one that waits in a batch");
    setup(8), pipe(pf), socketpair(AF_UNIX, SOCK_STREAM, 0, sp);
    int to[2];
    pipe(to), next(IORING_OP_POLL_ADD, sp[0], 1)->poll32_events = POLLIN, go();
    pthread_create(&t, 0, writer, &pf[1]);
    next(IORING_OP_ASYNC_CANCEL, -1, 2)->addr = 1, s = next(IORING_OP_SPLICE, to[1], 3), s->splice_fd_in = pf[0], s->len = 10, s->off = s->splice_off_in = -1, go();
    pthread_join(t, 0), usleep(20000), printf("  splice from an empty pipe:"), results();
    puts("case: SEND_FD that fails");
    int b = ring;
    setup(8), syscall(SYS_io_uring_register, ring, IORING_REGISTER_FILES, sp, 1);
    s = next(IORING_OP_MSG_RING, b, 1), s->addr = IORING_MSG_SEND_FD, s->file_index = 1, go(), printf("  no table there:"), results();
    syscall(SYS_io_uring_register, ring, IORING_UNREGISTER_FILES, 0, 0), close(sp[0]), usleep(20000), errno = 0;
    printf("  the peer: %ld", (long)recv(sp[1], &c, 1, MSG_DONTWAIT)), printf(" errno %d\n", errno), close(b), close(ring);
    puts("case: a full CQ and a new repeating poll");
    setup(2), socketpair(AF_UNIX, SOCK_STREAM, 0, sp), write(sp[1], &c, 1);
    for (int i = 0; i < 2; i++)
        next(IORING_OP_NOP, -1, 1), next(IORING_OP_NOP, -1, 2), go();
    s = next(IORING_OP_POLL_ADD, sp[0], 7), s->poll32_events = POLLIN, s->len = IORING_POLL_ADD_MULTI, go(), look("nops"), go(), look("the poll"), close(ring), read(sp[0], &c, 1);
    puts("case: the submitter ends"), ends();
    puts("case: a ring shared with a child");
    for (int k = 0; k < 3; k++) {
        static struct __kernel_timespec w = {0, 50000000};
        int go2[2], c, d;
        pipe(go2), rmdir("/tmp/later"), fflush(stdout);
        if (!(c = fork())) {
            setgid(1000), setuid(1000), setup(16), fcntl(ring, F_SETFD, 0);
            if (!fork()) {
                // Submits after the parent has become another program.
                prctl(PR_SET_PDEATHSIG, 0), usleep(30000);
                char name[] = "later";
                d = open("/tmp", O_PATH);
                s = next(IORING_OP_TIMEOUT, -1, 1), s->addr = (long)&w, s->len = 1, s->flags = IOSQE_IO_HARDLINK, s = next(IORING_OP_MKDIRAT, d, 2), s->addr = (long)name, s->len = 0755, s->flags = IOSQE_IO_HARDLINK, next(IORING_OP_NOP, -1, 3);
                syscall(SYS_io_uring_enter, ring, 3, 0, 0, 0, 0);
                for (int i = 0; i < 12 && k; i++)
                    usleep(10000);
                if (!k)
                    _exit(0);
                look(k == 1 ? "the child's, parent runs" : "the child's, parent ended"), _exit(0);
            }
            if (k < 2)
                dup2(ring, 0), execl("/tmp/suid", "uringfull", "poll", "0", (char *)0);
            _exit(0);
        }
        waitpid(c, 0, 0), usleep(250000), printf("  %d: mkdir %s\n", k, access("/tmp/later", F_OK) ? "failed" : "ran");
    }
    puts("case: a ring that polls itself, closed or left");
    for (int k = 0; k < 2; k++) {
        int q[2], c, st = 0;
        pipe(q), fflush(stdout);
        if (!(c = fork())) {
            // The ring has q's end in its table: freed with it?
            setup(4), syscall(SYS_io_uring_register, ring, IORING_REGISTER_FILES, &q[1], 1), close(q[1]);
            next(IORING_OP_POLL_ADD, ring, 1)->poll32_events = POLLIN, go();
            munmap(rq, 8192 + p.cq_off.cqes + p.cq_entries * 16), munmap(sqes, p.sq_entries * 64);
            if (k)
                execl("/tmp/suid", "uringfull", "wait", (char *)0), perror("exec");
            _exit(0);
        }
        close(q[1]);
        struct pollfd pd = {q[0]};
        printf("  %s: freed %d\n", k ? "exec" : "exit", poll(&pd, 1, 100)), waitpid(c, &st, 0), printf("    status %x\n", st);
    }
    puts("TEST PASS uringfull");
}
