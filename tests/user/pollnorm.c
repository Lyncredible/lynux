// What poll and epoll report for each kind of file, with every event asked for.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <mqueue.h>
#include <poll.h>
#include <pty.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static void look(const char *what, int fd) {
    struct pollfd p = {fd, 0x7fff & ~POLLNVAL};
    struct epoll_event e = {.events = 0x7fff};
    int n = poll(&p, 1, 0), q = epoll_create1(0), r = epoll_ctl(q, EPOLL_CTL_ADD, fd, &e);
    e.events = 0;
    if (!r)
        r = epoll_wait(q, &e, 1, 0);
    printf("  %s: poll %d %x, epoll %d %x\n", what, n, p.revents, r, r > 0 ? e.events : 0);
    close(q);
}
static void both(const char *what, int a, int b) {
    char s[60];
    sprintf(s, "%s, one end", what), look(s, a), sprintf(s, "%s, other end", what), look(s, b);
}
static void file(const char *path, int flags) {
    int f = open(path, flags | O_NONBLOCK, 0600);
    if (f < 0)
        printf("  %s: none\n", path);
    else
        look(path, f), close(f);
}
int main(void) {
    int p[2];
    char b[70000] = {0};
    setvbuf(stdout, 0, _IOFBF, 65536);
    puts("case: files");
    file("/", O_RDONLY), file("/proc/self/status", O_RDONLY), file("/proc/self/mounts", O_RDONLY), file("/proc/self/mountinfo", O_RDONLY), file("/proc/sys/kernel/hostname", O_RDONLY), file("/proc/swaps", O_RDONLY), file("/proc/mounts", O_RDONLY), file("/proc/self/mountstats", O_RDONLY), file("/proc/meminfo", O_RDONLY), file("/proc/net/tcp", O_RDONLY), file("/proc/sys/net/ipv4/tcp_sack", O_RDONLY), file("/proc/sys", O_RDONLY), file("/proc/self/ns/net", O_RDONLY);
    mkdir("/tmp/pn", 0700), mount("s", "/tmp/pn", "sysfs", 0, 0), file("/tmp/pn", O_RDONLY);
    int k1 = open("/tmp/pn/devices/system/cpu/online", O_RDONLY);
    look("sysfs", k1), read(k1, b, 100), look("sysfs, read", k1), close(k1), umount("/tmp/pn");
    mount("c", "/tmp/pn", "cgroup2", 0, 0), k1 = open("/tmp/pn/cgroup.procs", O_RDONLY), look("cgroup", k1), read(k1, b, 100), look("cgroup, read", k1), close(k1), umount("/tmp/pn");
    printf("  /proc/mounts: link %zd %s\n", readlink("/proc/mounts", b, 100), b), memset(b, 0, 100);
    file("/dev/null", O_RDWR), file("/dev/zero", O_RDWR), file("/dev/full", O_RDWR), file("/dev/random", O_RDWR), file("/dev/urandom", O_RDWR), file("/dev/kmsg", O_RDONLY), file("/tmp/pollnorm", O_RDWR | O_CREAT);
    int m = memfd_create("x", 0);
    look("memfd", m);
    puts("case: pipes");
    pipe2(p, O_NONBLOCK), both("empty", p[0], p[1]);
    write(p[1], "x", 1), both("some", p[0], p[1]);
    while (write(p[1], b, 4096) > 0)
        ;
    both("full", p[0], p[1]);
    int d = dup(p[0]);
    close(p[1]), look("no writer, data", d);
    while (read(p[0], b, sizeof b) > 0)
        ;
    look("no writer", d), pipe(p), close(p[0]), look("no reader", p[1]);
    puts("case: unix sockets");
    for (int t = 1; t <= 5; t++) {
        if (t == 3 || t == 4)
            continue;
        char *k = t == 1 ? "stream" : t == 2 ? "datagram" : "seqpacket", s[60];
        int o = socket(AF_UNIX, t, 0);
        sprintf(s, "%s, new", k), look(s, o);
        socketpair(AF_UNIX, t | SOCK_NONBLOCK, 0, p);
        sprintf(s, "%s, empty", k), look(s, p[0]);
        write(p[1], "x", 1), sprintf(s, "%s, some", k), look(s, p[0]);
        while (write(p[1], b, 4096) > 0)
            ;
        sprintf(s, "%s, full", k), look(s, p[1]);
        shutdown(p[1], SHUT_WR), sprintf(s, "%s, shut", k), both(s, p[0], p[1]);
        close(p[1]), sprintf(s, "%s, closed", k), look(s, p[0]), close(p[0]);
    }
    struct sockaddr_un u = {AF_UNIX, "/tmp/pollnorm.sock"};
    int l = socket(AF_UNIX, SOCK_STREAM, 0), c = socket(AF_UNIX, SOCK_STREAM, 0);
    unlink(u.sun_path), bind(l, (void *)&u, sizeof u), listen(l, 1), look("listening", l), connect(c, (void *)&u, sizeof u), look("to accept", l);
    puts("case: inet sockets");
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t n = sizeof a;
    l = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM, 0);
    look("stream, new", l), bind(l, (void *)&a, n), listen(l, 1), look("listening", l), getsockname(l, (void *)&a, &n);
    connect(c, (void *)&a, n), usleep(20000), look("to accept", l);
    int s = accept(l, 0, 0);
    look("connected", s), write(c, "x", 1), usleep(20000), look("some", s), shutdown(c, SHUT_WR), usleep(20000), both("shut", s, c), close(s), usleep(20000), look("reset", c);
    l = socket(AF_INET, SOCK_DGRAM, 0), a.sin_port = 0, look("datagram, new", l), bind(l, (void *)&a, n), getsockname(l, (void *)&a, &n);
    c = socket(AF_INET, SOCK_DGRAM, 0), sendto(c, "x", 1, 0, (void *)&a, n), usleep(20000), look("datagram, some", l);
    connect(c, (void *)&a, n), close(l), write(c, "x", 1), usleep(20000), look("datagram, refused", c);
    look("raw", socket(AF_INET, SOCK_RAW, 1)), look("netlink", socket(AF_NETLINK, SOCK_RAW, 0)), look("packet", socket(AF_PACKET, SOCK_RAW, 0));
    puts("case: descriptors");
    int e = eventfd(0, 0);
    unsigned long v = 1, big = ~1ul;
    look("eventfd, 0", e), write(e, &v, 8), look("eventfd, 1", e), read(e, &v, 8), write(e, &big, 8), look("eventfd, most", e);
    struct itimerspec it = {.it_value.tv_nsec = 1};
    e = timerfd_create(CLOCK_MONOTONIC, 0), look("timerfd", e), timerfd_settime(e, 0, &it, 0), usleep(10000), look("timerfd, over", e);
    sigset_t ss;
    sigemptyset(&ss), sigaddset(&ss, SIGUSR1), sigprocmask(SIG_BLOCK, &ss, 0);
    e = signalfd(-1, &ss, 0), look("signalfd", e), raise(SIGUSR1), look("signalfd, one", e);
    e = inotify_init(), inotify_add_watch(e, "/tmp", IN_CREATE), look("inotify", e), close(open("/tmp/pollnorm2", O_CREAT | O_RDWR, 0600)), look("inotify, one", e);
    int q = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN};
    look("epoll", q), epoll_ctl(q, EPOLL_CTL_ADD, e, &ev), look("epoll, one", q);
    pid_t k = fork();
    if (!k)
        pause(), _exit(0);
    e = syscall(SYS_pidfd_open, k, 0), look("pidfd", e), kill(k, SIGKILL), usleep(20000), look("pidfd, zombie", e);
    waitpid(k, 0, 0), look("pidfd, reaped", e);
    struct mq_attr at = {.mq_maxmsg = 1, .mq_msgsize = 8};
    e = mq_open("/pollnorm", O_RDWR | O_CREAT, 0600, &at);
    look("mqueue", e), mq_send(e, "x", 1, 0), look("mqueue, full", e), mq_unlink("/pollnorm");
    puts("case: terminals");
    int x, y;
    openpty(&x, &y, 0, 0, 0), both("pty", x, y);
    write(y, "x", 1), usleep(20000), look("pty, to the master", x), write(x, "a", 1), usleep(20000), look("pty, half a line", y), write(x, "\n", 1), usleep(20000), look("pty, a line", y);
    int pk = 1;
    ioctl(x, TIOCPKT, &pk), tcflush(y, TCIOFLUSH), look("pty, packet", x);
    close(y), look("pty, hung up", x), openpty(&x, &y, 0, 0, 0), close(x), look("pty, no master", y);
    puts("TEST PASS pollnorm");
}
