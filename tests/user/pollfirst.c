// What poll tells against what an operation does: io_uring tries a write
// before it waits for POLLOUT, and a file of sysfs or a cgroup that was read
// has nothing new, wherever its position is.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/aio_abi.h>
#include <linux/io_uring.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static int ring;
static struct io_uring_params p;
static char *rq;
static struct io_uring_sqe *sqes;
static char big[200000];
#define U(o) ((unsigned *)(rq + (o)))

static void put(int op, int fd, const void *b, unsigned len, int fl) {
    unsigned t = *U(p.sq_off.tail), i = t & *U(p.sq_off.ring_mask);
    sqes[i] = (struct io_uring_sqe){.opcode = op, .fd = fd, .addr = (unsigned long)b, .len = len, .msg_flags = fl, .user_data = t};
    U(p.sq_off.array)[i] = i;
    __atomic_store_n(U(p.sq_off.tail), t + 1, __ATOMIC_RELEASE);
    syscall(SYS_io_uring_enter, ring, 1, 0, 0, 0, 0);
}
static void done(const char *what) {
    printf("  %s:", what);
    for (int w = 0; w < 20 && *U(p.cq_off.head) == __atomic_load_n(U(p.cq_off.tail), __ATOMIC_ACQUIRE); w++)
        usleep(10000), syscall(SYS_io_uring_enter, ring, 0, 0, IORING_ENTER_GETEVENTS, 0, 0);
    unsigned h = *U(p.cq_off.head);
    if (h == __atomic_load_n(U(p.cq_off.tail), __ATOMIC_ACQUIRE))
        printf(" waits");
    for (; h != __atomic_load_n(U(p.cq_off.tail), __ATOMIC_ACQUIRE); h++)
        printf(" %d", ((struct io_uring_cqe *)(rq + p.cq_off.cqes))[h & *U(p.cq_off.ring_mask)].res);
    __atomic_store_n(U(p.cq_off.head), h, __ATOMIC_RELEASE);
    puts("");
}
static void look(const char *what, int fd) {
    struct pollfd f = {fd, POLLPRI};
    int n = poll(&f, 1, 50);
    printf("  %s: %d %x\n", what, n, f.revents);
}
static void aio(const char *what, int fd) {
    aio_context_t c = 0;
    struct iocb b = {.aio_lio_opcode = IOCB_CMD_POLL, .aio_fildes = fd, .aio_buf = POLLPRI}, *bp = &b;
    struct io_event e = {0};
    struct timespec t = {0, 50000000};
    syscall(SYS_io_setup, 4, &c), syscall(SYS_io_submit, c, 1, &bp);
    int n = syscall(SYS_io_getevents, c, 1, 1, &e, &t);
    printf("  %s: %d %llx\n", what, n, n == 1 ? e.res : 0);
    syscall(SYS_io_destroy, c);
}
static void attr(const char *path) {
    char b[4096];
    struct iovec v = {b, sizeof b};
    int f = open(path, O_RDONLY), g = open(path, O_RDONLY), h = open(path, O_RDONLY), pp[2], out = memfd_create("o", 0);
    printf("case: %s\n", strrchr(path, '/') + 1);
    look("new", f), aio("new, aio", f), put(IORING_OP_POLL_ADD, f, 0, 0, POLLPRI), done("new, io_uring");
    printf("  pread %d\n", pread(f, b, sizeof b, 0) > 0), look("pread", f), aio("pread, aio", f);
    lseek(g, 0, SEEK_SET), look("seek", g), printf("  read %d\n", read(g, b, sizeof b) > 0), lseek(g, 0, SEEK_SET), look("read, seek", g);
    preadv(h, &v, 1, 0), look("preadv", h), close(h);
    h = open(path, O_RDONLY), read(h, b, 0), look("read of nothing", h), sendfile(out, h, &(off_t){0}, 100), look("sendfile", h), close(h);
    h = open(path, O_RDONLY), pipe(pp), splice(h, &(loff_t){0}, pp[1], 0, 100, 0), look("splice", h), close(h);
    h = open(path, O_RDONLY), put(IORING_OP_READ, h, b, 100, 0), usleep(20000), look("io_uring read", h), close(h);
    *U(p.cq_off.head) = *U(p.cq_off.tail);
    close(f), close(g), close(pp[0]), close(pp[1]), close(out);
}
static void eps(const char *path) {
    int q = epoll_create1(0), f = open(path, O_RDONLY);
    struct epoll_event e = {.events = EPOLLIN};
    if (f < 0)
        printf("  %s: open %d\n", path, -errno);
    else
        printf("  %s: %d\n", path, epoll_ctl(q, EPOLL_CTL_ADD, f, &e) ? -errno : 0);
    close(f), close(q);
}
int main(void) {
    setvbuf(stdout, 0, _IOFBF, 65536);
    p.flags = 0;
    ring = syscall(SYS_io_uring_setup, 8, &p);
    rq = mmap(0, p.cq_off.cqes + p.cq_entries * 16 + 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ring, IORING_OFF_SQ_RING);
    sqes = mmap(0, p.sq_entries * sizeof *sqes, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ring, IORING_OFF_SQES);
    puts("case: io_uring writes");
    int r = open("/dev/random", O_RDWR), k = open("/dev/kmsg", O_RDWR), s[2];
    lseek(k, 0, SEEK_END);
    put(IORING_OP_WRITE, r, "x", 1, 0), done("random");
    fcntl(r, F_SETFL, O_NONBLOCK), lseek(k, 0, SEEK_END), fcntl(k, F_SETFL, O_NONBLOCK);
    put(IORING_OP_WRITE, r, "x", 1, 0), done("random, non-blocking"), put(IORING_OP_WRITE, k, "x", 1, 0), done("kmsg, non-blocking");
    int ty[] = {SOCK_STREAM, SOCK_SEQPACKET, SOCK_DGRAM};
    for (int i = 0; i < 3; i++) {
        socketpair(AF_UNIX, ty[i], 0, s);
        put(IORING_OP_SEND, s[0], big, 100000, 0), done("send"), look("then", s[0]);
        put(IORING_OP_SEND, s[0], big, 10000, 0), done("send more"), put(IORING_OP_SEND, s[0], big, 10000, MSG_DONTWAIT), done("send, MSG_DONTWAIT");
        put(IORING_OP_WRITE, s[0], big, 10000, 0), done("write");
        close(s[0]), close(s[1]);
    }
    mkdir("/tmp/pf", 0700), mount("s", "/tmp/pf", "sysfs", 0, 0), attr("/tmp/pf/devices/system/cpu/online"), umount("/tmp/pf");
    mount("c", "/tmp/pf", "cgroup2", 0, 0), attr("/tmp/pf/cgroup.procs"), umount("/tmp/pf");
    puts("case: epoll");
    eps("/proc/irq/0/smp_affinity"), eps("/proc/bus/pci/devices"), eps("/proc/irq/default_smp_affinity"), eps("/proc/thread-self/stat"), eps("/proc/self/fdinfo/0");
    puts("case: pidfd");
    pid_t c = fork();
    if (!c)
        _exit(0);
    int f = syscall(SYS_pidfd_open, c, 0);
    struct pollfd pf = {f, POLLIN};
    printf("  exits: %d", poll(&pf, 1, 1000)), printf(" %x\n", pf.revents);
    fflush(stdout);
    if (!fork()) { // another watches it for the hang-up alone
        pf.events = 0;
        printf("  waited for: %d", poll(&pf, 1, 1000)), printf(" %x\n", pf.revents), fflush(stdout), _exit(0);
    }
    fflush(stdout), usleep(100000), waitpid(c, 0, 0), wait(0);
    puts("TEST PASS pollfirst");
}
