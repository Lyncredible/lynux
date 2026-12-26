// poll on files that tell of changes: the mounts, cgroup.events, the host name.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/aio_abi.h>
#include <linux/io_uring.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int look(const char *what, int fd) {
    struct pollfd p = {fd, POLLPRI};
    int n = poll(&p, 1, 0);
    return printf("  %s: %d %x\n", what, n, p.revents);
}
static void all(const char *what, int fd) {
    struct pollfd p = {fd, 0x7fff};
    int n = poll(&p, 1, 0);
    printf("  %s, all events: %d %x\n", what, n, p.revents);
}
static void rd(int fd) {
    char b[4096];
    lseek(fd, 0, SEEK_SET);
    while (read(fd, b, sizeof b) > 0)
        ;
}
static void put(const char *p, const char *s) {
    int f = open(p, O_WRONLY);
    if (f < 0 || write(f, s, strlen(s)) < 0)
        printf("  write %s: %d\n", p, -errno);
    close(f);
}
static long ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
// Whether a waiter is woken by `f` in another process.
static void wakes(const char *what, int fd, int how, void (*f)(void)) {
    if (!fork())
        usleep(100000), f(), _exit(0);
    struct pollfd p = {fd, POLLPRI};
    struct epoll_event e = {.events = EPOLLPRI | (how == 2 ? EPOLLET : 0)};
    int q = epoll_create1(0), n;
    long t = ms();
    if (how)
        epoll_ctl(q, EPOLL_CTL_ADD, fd, &e), n = epoll_wait(q, &e, 1, 1000);
    else
        n = poll(&p, 1, 1000), e.events = p.revents;
    printf("  %s, %s: %d %x%s\n", what, how == 0 ? "poll" : how == 1 ? "epoll" : "epoll, edge", n, n > 0 ? e.events : 0, ms() - t > 900 ? " late" : "");
    close(q), wait(0);
}
// The same with select, aio's poll and io_uring's.
static void others(const char *what, int fd, void (*f)(void)) {
    static int ring = -1;
    static struct io_uring_params p;
    static char *q;
    static struct io_uring_sqe *s;
    if (ring < 0) {
        ring = syscall(SYS_io_uring_setup, 8, &p);
        q = mmap(0, p.cq_off.cqes + p.cq_entries * 16 + 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ring, IORING_OFF_SQ_RING);
        s = mmap(0, p.sq_entries * sizeof *s, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ring, IORING_OFF_SQES);
    }
    for (int how = 0; how < 5; how++) {
        fflush(stdout);
        if (!fork())
{
            usleep(100000), f();
            if (how == 4)
                usleep(100000), f();
            _exit(0);
        }
        struct timespec t = {1, 0};
        long res = 0, n;
        if (how == 0) {
            fd_set x;
            FD_ZERO(&x);
            FD_SET(fd, &x);
            n = pselect(fd + 1, 0, 0, &x, &t, 0), res = FD_ISSET(fd, &x);
        } else if (how == 1) {
            aio_context_t c = 0;
            struct iocb b = {.aio_lio_opcode = IOCB_CMD_POLL, .aio_fildes = fd, .aio_buf = POLLPRI}, *bp = &b;
            struct io_event e = {0};
            syscall(SYS_io_setup, 4, &c), syscall(SYS_io_submit, c, 1, &bp);
            n = syscall(SYS_io_getevents, c, 1, 1, &e, &t), res = e.res, syscall(SYS_io_destroy, c);
        } else {
            unsigned *tail = (void *)(q + p.sq_off.tail), *head = (void *)(q + p.cq_off.head), *end = (void *)(q + p.cq_off.tail), i = *tail % p.sq_entries;
            s[i] = (struct io_uring_sqe){.opcode = IORING_OP_POLL_ADD, .fd = fd, .poll32_events = POLLPRI, .len = how == 4 ? IORING_POLL_ADD_MULTI : 0};
            ((unsigned *)(q + p.sq_off.array))[i] = i, __atomic_store_n(tail, *tail + 1, __ATOMIC_RELEASE);
            syscall(SYS_io_uring_enter, ring, 1, 0, 0, 0, 0);
            if (how != 3) { // wait in the ring
                struct __kernel_timespec k = {1, 0};
                struct io_uring_getevents_arg a = {.ts = (unsigned long)&k};
                syscall(SYS_io_uring_enter, ring, 0, how == 4 ? 2 : 1, IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG, &a, sizeof a);
            } else // elsewhere
                for (int j = 0; j < 30 && *head == __atomic_load_n(end, __ATOMIC_ACQUIRE); j++)
                    usleep(20000);
            n = __atomic_load_n(end, __ATOMIC_ACQUIRE) - *head;
            if (n)
                res = ((struct io_uring_cqe *)(q + p.cq_off.cqes))[*head % p.cq_entries].res;
            if (how == 4 && n > 1)
                res |= (long)((struct io_uring_cqe *)(q + p.cq_off.cqes))[(*head + 1) % p.cq_entries].res << 8;
            *head = *end;
            if (how == 4) { // or it takes what comes later
                i = *tail % p.sq_entries;
                s[i] = (struct io_uring_sqe){.opcode = IORING_OP_POLL_REMOVE, .user_data = 1};
                ((unsigned *)(q + p.sq_off.array))[i] = i, __atomic_store_n(tail, *tail + 1, __ATOMIC_RELEASE);
                syscall(SYS_io_uring_enter, ring, 1, 2, IORING_ENTER_GETEVENTS, 0, 0);
                *head = *end;
            }
        }
        const char *name[] = {"select", "aio", "io_uring", "io_uring, task work", "io_uring, multishot"};
        printf("  %s, %s: %ld %lx\n", what, name[how], n, res), wait(0);
    }
}
static void remnt(void) { mount(0, "/tmp/pc", 0, MS_REMOUNT | MS_BIND, 0); }
static void mnt(void) { mount("t", "/tmp/pc", "tmpfs", 0, 0); }
static void umnt(void) { umount("/tmp/pc"); }
static void name(void) { sethostname("other", 5); }
static pid_t inside;
static void end(void) { kill(inside, SIGKILL); }
static void join(void) {
    if (!fork())
        put("/tmp/cg/a/cgroup.procs", "0"), usleep(50000), _exit(0);
    wait(0);
}
int main(void) {
    setvbuf(stdout, 0, _IOFBF, 65536);
    mkdir("/tmp/pc", 0700), mkdir("/tmp/cg", 0700), mkdir("/tmp/pd", 0700);
    unshare(CLONE_NEWNS | CLONE_NEWUTS), mount(0, "/", 0, MS_REC | MS_PRIVATE, 0);
    puts("case: mounts");
    int m = open("/proc/self/mountinfo", O_RDONLY), o = open("/proc/self/mounts", O_RDONLY), s = open("/proc/self/mountstats", O_RDONLY);
    look("new", m), rd(m), look("read", m), mnt(), look("mounted", m), look("again", m), look("mounts", o), look("again", o), look("mountstats", s);
    umnt(), look("unmounted", m), rd(m), look("read", m), mnt(), rd(m), look("read before", m), look("again", m);
    mount(0, "/tmp/pc", 0, MS_REMOUNT | MS_RDONLY, 0), look("remounted", m), mount(0, "/tmp/pc", 0, MS_REMOUNT | MS_BIND | MS_NOEXEC, 0), look("other flags", m), mount(0, "/tmp/pc", 0, MS_SHARED, 0), look("shared", m);
    mount("/tmp/pc", "/tmp/pd", 0, MS_BIND, 0), look("bound", m), umount("/tmp/pd"), look("unbound", m), mount("/tmp/pc", "/nowhere", 0, MS_BIND, 0), look("failed", m);
    umount2("/tmp/pc", MNT_DETACH), look("detached", m);
    if (!fork())
        unshare(CLONE_NEWNS), mount(0, "/", 0, MS_REC | MS_PRIVATE, 0), mnt(), _exit(0);
    wait(0), look("in another namespace", m);
    int late = open("/proc/self/mountinfo", O_RDONLY);
    mnt(), look("opened before", late), umnt(), look("m", m);
    for (int h = 0; h < 3; h++)
        wakes("mount", m, h, mnt), look("then", m), wakes("unmount", m, h, umnt), look("then", m);
    mnt(), look("mounted", m), others("remount", m, remnt), look("then", m), umnt(), look("unmounted", m);
    puts("case: the mount API");
    int t = syscall(SYS_open_tree, AT_FDCWD, "/tmp", 1); // OPEN_TREE_CLONE
    look("open_tree", m), printf("  move_mount %ld\n", syscall(SYS_move_mount, t, "", AT_FDCWD, "/tmp/pd", 4)), look("move_mount", m), close(t);
    unsigned long long at[4] = {8, 0, 0, 0}; // MOUNT_ATTR_NOEXEC
    printf("  mount_setattr %ld\n", syscall(SYS_mount_setattr, AT_FDCWD, "/tmp/pd", 0, at, sizeof at)), look("mount_setattr", m), umount2("/tmp/pd", MNT_DETACH), look("detached", m);
    int f = syscall(SYS_fsopen, "tmpfs", 0);
    syscall(SYS_fsconfig, f, 6, 0, 0, 0), t = syscall(SYS_fsmount, f, 0, 0), look("fsmount", m);
    printf("  move_mount %ld\n", syscall(SYS_move_mount, t, "", AT_FDCWD, "/tmp/pd", 4)), look("move_mount", m), close(t), close(f), umount("/tmp/pd"), look("unmounted", m);
    puts("case: the host name");
    int h = open("/proc/sys/kernel/hostname", O_RDONLY), d = open("/proc/sys/kernel/domainname", O_RDONLY), r = open("/proc/sys/kernel/osrelease", O_RDONLY);
    look("new", h), rd(h), look("read", h), sethostname("some", 4), look("set", h), look("again", h), look("domainname", d), setdomainname("d", 1), look("domainname, set", d), look("osrelease", r);
    put("/proc/sys/kernel/hostname", "x"), look("written", h), sethostname("x", 1), look("the same", h);
    wakes("sethostname", h, 0, name), wakes("sethostname", h, 1, name);
    look("then", h), others("sethostname", h, name), look("then", h);
    sethostname("y", 1), all("set", h), all("again", h);
    int q = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLPRI};
    epoll_ctl(q, EPOLL_CTL_ADD, h, &ev), sethostname("z", 1);
    struct pollfd pq = {q, POLLIN};
    printf("  poll of the epoll: %d", poll(&pq, 1, 0)), printf(" %x", pq.revents), ev.events = 0;
    printf(", epoll_wait %d %x\n", epoll_wait(q, &ev, 1, 0), ev.events), close(q);
    mnt(), all("mounted", m), umnt(), rd(m), all("read", m);
    puts("case: cgroups");
    printf("  mount %d", mount("c", "/tmp/cg", "cgroup2", 0, 0) ? -errno : 0), printf(", mkdir %d\n", mkdir("/tmp/cg/a", 0755) ? -errno : 0);
    int e = open("/tmp/cg/a/cgroup.events", O_RDONLY), pr = open("/tmp/cg/a/cgroup.procs", O_RDONLY);
    look("new", e), rd(e), look("read", e), rd(pr);
    pid_t k = fork();
    if (!k)
        pause(), _exit(0);
    char b[20];
    sprintf(b, "%d", k), put("/tmp/cg/a/cgroup.procs", b), usleep(50000), look("populated", e), look("again", e), look("procs", pr), lseek(e, 0, SEEK_SET), look("rewound", e), rd(e), look("read", e);
    kill(k, SIGKILL), waitpid(k, 0, 0), usleep(50000), look("empty", e), rd(e), look("read", e);
    wakes("a process comes", e, 0, join), rd(e), wakes("a process comes", e, 1, join), rd(e);
    fflush(stdout);
    for (int i = 0; i < 2; i++) {
        if (!(inside = fork()))
            put("/tmp/cg/a/cgroup.procs", "0"), pause(), _exit(0);
        usleep(100000), rd(e), look("read", e), wakes("the last one dies", e, i, end), rd(e), look("read", e);
    }
    rd(e), look("read", e), fflush(stdout), join(), usleep(100000), look("came and went", e), rd(e), look("read", e);
    mkdir("/tmp/cg/a/b", 0755), fflush(stdout);
    if (!(inside = fork()))
        put("/tmp/cg/a/b/cgroup.procs", "0"), pause(), _exit(0);
    usleep(100000), look("one in a cgroup below", e), rd(e), end(), usleep(100000), look("it dies", e), rd(e), waitpid(inside, 0, 0), look("waited for", e), rmdir("/tmp/cg/a/b");
    look("cgroup below removed", e);
    close(e), close(pr), rmdir("/tmp/cg/a"), umount("/tmp/cg");
    puts("TEST PASS pollchg");
}
