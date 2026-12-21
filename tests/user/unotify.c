// seccomp user notification: SECCOMP_FILTER_FLAG_NEW_LISTENER and the
// listener's ioctls (RECV, SEND, ID_VALID, ADDFD), poll, and what the
// filtered task sees.
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *en(int e) {
    switch (e) {
    case 0: return "0";
    case EINVAL: return "EINVAL";
    case ENOENT: return "ENOENT";
    case EBUSY: return "EBUSY";
    case ENOSYS: return "ENOSYS";
    case EPERM: return "EPERM";
    case EBADF: return "EBADF";
    case EINPROGRESS: return "EINPROGRESS";
    default: {
        static char b[16];
        snprintf(b, sizeof b, "errno%d", e);
        return b;
    }
    }
}

static long sc(unsigned op, unsigned flags, void *a) { return syscall(SYS_seccomp, op, flags, a); }

// getppid and getuid go to the listener; everything else runs.
static int install(unsigned flags) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getuid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p = {sizeof f / sizeof f[0], f};
    return sc(SECCOMP_SET_MODE_FILTER, flags, &p);
}

static void send_fd(int s, int fd) {
    char c = 0;
    struct iovec iov = {&c, 1};
    char buf[CMSG_SPACE(sizeof(int))];
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = buf, .msg_controllen = sizeof buf};
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET;
    h->cmsg_type = SCM_RIGHTS;
    h->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(h), &fd, sizeof fd);
    sendmsg(s, &m, 0);
}

static int recv_fd(int s) {
    char c;
    struct iovec iov = {&c, 1};
    char buf[CMSG_SPACE(sizeof(int))];
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = buf, .msg_controllen = sizeof buf};
    if (recvmsg(s, &m, 0) != 1)
        return -1;
    int fd;
    memcpy(&fd, CMSG_DATA(CMSG_FIRSTHDR(&m)), sizeof fd);
    return fd;
}

static int revents(int fd) {
    struct pollfd p = {fd, POLLIN | POLLOUT, 0};
    poll(&p, 1, 0);
    return p.revents;
}

static int waitin(int fd) {
    struct pollfd p = {fd, POLLIN, 0};
    return poll(&p, 1, 5000);
}

static struct seccomp_notif n;
static struct seccomp_notif_resp r;

static long recv1(int fd) {
    memset(&n, 0, sizeof n);
    return ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV, &n);
}

static long reply(int fd, long long val, int error, unsigned flags) {
    memset(&r, 0, sizeof r);
    r.id = n.id;
    r.val = val;
    r.error = error;
    r.flags = flags;
    return ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND, &r);
}

#define SHOW(what, expr)                                                     \
    do {                                                                     \
        errno = 0;                                                           \
        long v_ = (expr);                                                    \
        printf("%s %ld %s\n", what, v_, v_ < 0 ? en(errno) : "");            \
    } while (0)

// Seccomp_filters from /proc/self/status.
static int filters(void) {
    FILE *f = fopen("/proc/self/status", "r");
    char l[256];
    int n = -1;
    while (f && fgets(l, sizeof l, f))
        sscanf(l, "Seccomp_filters: %d", &n);
    if (f)
        fclose(f);
    return n;
}

int main(void) {
    unsigned act = SECCOMP_RET_USER_NOTIF;
    SHOW("avail", sc(SECCOMP_GET_ACTION_AVAIL, 0, &act));
    int sv[2], go[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    pipe(go);
    pid_t kid = fork();
    if (kid == 0) {
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        errno = 0;
        long bad = install(SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_TSYNC);
        printf("kid tsync-listener %ld %s\n", bad, en(errno));
        int fd = install(SECCOMP_FILTER_FLAG_NEW_LISTENER);
        printf("kid listener %s cloexec %d\n", fd >= 0 ? "fd" : en(errno), fcntl(fd, F_GETFD));
        errno = 0;
        long again = install(SECCOMP_FILTER_FLAG_NEW_LISTENER);
        printf("kid second listener %ld %s\n", again, en(errno));
        send_fd(sv[1], fd);
        close(fd);
        errno = 0;
        long v = syscall(SYS_getppid);
        printf("kid getppid val %ld\n", v);
        errno = 0;
        v = syscall(SYS_getuid);
        printf("kid getuid err %ld %s\n", v, en(errno));
        v = syscall(SYS_getppid);
        printf("kid getppid continue %s\n", v == getpid() - 0 ? "self" : v > 0 ? "real" : "bad");
        v = syscall(SYS_getuid);
        char c = 0;
        printf("kid addfd+send %s read %zd\n", v >= 3 ? "fd" : "bad", read((int)v, &c, 1));
        v = syscall(SYS_getuid);
        printf("kid addfd val %ld\n", v);
        char x;
        read(go[0], &x, 1);
        errno = 0;
        v = syscall(SYS_getppid);
        printf("kid no listener %ld %s\n", v, en(errno));
        _exit(0);
    }
    close(sv[1]);
    int fd = recv_fd(sv[0]);
    waitin(fd);
    printf("pending poll %x\n", revents(fd));
    struct seccomp_notif dirty = {.id = 1};
    SHOW("recv dirty", ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV, &dirty));
    SHOW("recv", recv1(fd));
    printf("notif pid %s nr %s arch %x flags %u\n", n.pid == kid ? "kid" : "other",
           n.data.nr == SYS_getppid ? "getppid" : "other", n.data.arch, n.flags);
    printf("received poll %x\n", revents(fd));
    SHOW("id valid", ioctl(fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &n.id));
    unsigned long long bogus = n.id + 1000;
    SHOW("id bogus", ioctl(fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &bogus));
    SHOW("send bad flags", reply(fd, 0, 0, 2));
    SHOW("send continue+val", reply(fd, 5, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE));
    // A positive error is returned as the syscall's value.
    SHOW("send positive error", reply(fd, 4242, 1, 0));
    // Already answered: EINPROGRESS until the task takes the reply, then
    // ENOENT.
    errno = 0;
    long rr = reply(fd, 4242, 0, 0);
    printf("send again %ld %s\n", rr, errno == EINPROGRESS || errno == ENOENT ? "refused" : en(errno));
    SHOW("id after", ioctl(fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &n.id));

    waitin(fd);
    recv1(fd);
    printf("notif nr %s\n", n.data.nr == SYS_getuid ? "getuid" : "other");
    SHOW("send errno", reply(fd, 0, -EPERM, 0));

    waitin(fd);
    recv1(fd);
    SHOW("send continue", reply(fd, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE));

    int p[2];
    pipe(p);
    write(p[1], "z", 1);
    waitin(fd);
    recv1(fd);
    struct seccomp_notif_addfd a = {.id = n.id, .srcfd = p[0], .newfd_flags = O_CLOEXEC,
                                    .flags = SECCOMP_ADDFD_FLAG_SEND};
    struct seccomp_notif_addfd bad = a;
    bad.newfd_flags = O_NONBLOCK;
    SHOW("addfd bad flags", ioctl(fd, SECCOMP_IOCTL_NOTIF_ADDFD, &bad));
    bad = a;
    bad.srcfd = 999;
    SHOW("addfd bad fd", ioctl(fd, SECCOMP_IOCTL_NOTIF_ADDFD, &bad));
    long got = ioctl(fd, SECCOMP_IOCTL_NOTIF_ADDFD, &a);
    printf("addfd+send %s\n", got >= 3 ? "fd" : en(errno));

    waitin(fd);
    recv1(fd);
    a.id = n.id;
    a.flags = SECCOMP_ADDFD_FLAG_SETFD;
    a.newfd = 77;
    SHOW("addfd setfd", ioctl(fd, SECCOMP_IOCTL_NOTIF_ADDFD, &a));
    SHOW("send after addfd", reply(fd, 77, 0, 0));

    close(fd);
    write(go[1], "x", 1);
    int st;
    waitpid(kid, &st, 0);
    printf("kid exit %d\n", WEXITSTATUS(st));

    // A listener whose filter's tasks are gone.
    int s2[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, s2);
    pid_t k2 = fork();
    if (k2 == 0) {
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        send_fd(s2[1], install(SECCOMP_FILTER_FLAG_NEW_LISTENER));
        _exit(0);
    }
    int lf = recv_fd(s2[0]);
    waitpid(k2, &st, 0);
    printf("orphan poll %x\n", revents(lf));
    SHOW("orphan recv", recv1(lf));
    // A full descriptor table: EMFILE, and the filter chain is unchanged.
    pid_t k3 = fork();
    if (k3 == 0) {
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        install(0);
        struct rlimit rl = {16, 16};
        setrlimit(RLIMIT_NOFILE, &rl);
        while (dup(0) >= 0)
            ;
        alarm(5);
        errno = 0;
        long full = install(SECCOMP_FILTER_FLAG_NEW_LISTENER);
        int e = errno;
        close(15);
        printf("full listener %ld %s filters %d\n", full, en(e), filters());
        int fd = install(SECCOMP_FILTER_FLAG_NEW_LISTENER);
        close(fd);
        printf("after close listener fd %d filters %d\n", fd, filters());
        _exit(0);
    }
    waitpid(k3, &st, 0);
    printf("TEST PASS unotify\n");
    return 0;
}
