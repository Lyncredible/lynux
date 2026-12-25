// What unix sockets do with SO_PEERGROUPS, SO_PEERPIDFD, SO_PASSCRED,
// SO_PASSPIDFD, SO_PASSRIGHTS, SO_INQ and SO_PEEK_OFF, and netlink ones with
// SO_PASSCRED.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define PEERGROUPS 59
#define PASSPIDFD 76
#define PEERPIDFD 77
#define PASSRIGHTS 83
#define INQ 84

static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }

static void set(int fd, int name, int v) {
    if (setsockopt(fd, SOL_SOCKET, name, &v, sizeof v))
        printf("setsockopt %d: %s\n", name, err(-1));
}

static int peek_off(int fd) {
    int v = -2;
    socklen_t l = sizeof v;
    getsockopt(fd, SOL_SOCKET, SO_PEEK_OFF, &v, &l);
    return v;
}

static pid_t kid; // a sender other than us

// Receive up to `len` bytes with room for `room` bytes of control data.
static void get(const char *what, int fd, size_t len, int flags, size_t room) {
    char b[64] = "";
    union {
        char c[256];
        struct cmsghdr h;
    } u;
    struct iovec v = {b, len};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = room ? u.c : 0,
                       .msg_controllen = room};
    int r = recvmsg(fd, &m, flags | MSG_DONTWAIT);
    if (r < 0) {
        printf("%s: %s\n", what, err(r));
        return;
    }
    printf("%s: %d '%.*s' flags %x", what, r, r < 63 ? r : 63, b, m.msg_flags);
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        int *d = (int *)CMSG_DATA(c), n = (c->cmsg_len - CMSG_LEN(0)) / 4;
        printf(" [%d", c->cmsg_type);
        if (c->cmsg_type == SCM_CREDENTIALS && n == 3)
            printf(" %s %d %d", d[0] == getpid() ? "me" : d[0] && d[0] == kid ? "kid" : d[0] ? "?" : "0",
                   d[1], d[2]);
        else if (c->cmsg_type == 4 && n == 1) {
            struct pollfd p = {d[0], POLLIN, 0};
            printf(" pidfd cloexec %d", fcntl(d[0], F_GETFD));
            printf(" exited %d", poll(&p, 1, 0));
            close(d[0]);
        } else if (c->cmsg_type == SCM_RIGHTS) {
            printf(" %d fds", n);
            for (int i = 0; i < n; i++)
                close(d[i]);
        } else if (n == 1)
            printf(" %d", d[0]);
        printf("]");
    }
    printf("\n");
}

static void put(const char *what, int fd, const char *s, int with_fd) {
    union {
        char c[CMSG_SPACE(4)];
        struct cmsghdr h;
    } u;
    struct iovec v = {(void *)s, strlen(s)};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1};
    if (with_fd) {
        m.msg_control = u.c;
        m.msg_controllen = sizeof u;
        u.h = (struct cmsghdr){.cmsg_len = CMSG_LEN(4), .cmsg_level = SOL_SOCKET, .cmsg_type = SCM_RIGHTS};
        *(int *)CMSG_DATA(&u.h) = 1;
    }
    long r = sendmsg(fd, &m, 0);
    if (what)
        printf("%s: %s\n", what, err(r));
}

// `s` sent by a child, which has exited since.
static void from_kid(int fd, const char *s) {
    if ((kid = fork()) == 0) {
        if (setresgid(7, 7, 7) || setresuid(9, 9, 9))
            _exit(1);
        put(0, fd, s, 0);
        _exit(0);
    }
    waitpid(kid, 0, 0);
}

static void peer(const char *what, int fd) {
    gid_t g[8];
    socklen_t l = sizeof g;
    int r = getsockopt(fd, SOL_SOCKET, PEERGROUPS, g, &l);
    printf("%s groups: %s", what, err(r));
    for (unsigned i = 0; !r && i < l / 4; i++)
        printf(" %d", g[i]);
    l = 4;
    r = getsockopt(fd, SOL_SOCKET, PEERGROUPS, g, &l);
    printf(", short %s %u", err(r), l);
    int p = -1;
    l = 4;
    r = getsockopt(fd, SOL_SOCKET, PEERPIDFD, &p, &l);
    printf(", pidfd %s", err(r));
    if (!r) {
        struct pollfd f = {p, POLLIN, 0};
        printf(" cloexec %d", fcntl(p, F_GETFD));
        printf(" exited %d", poll(&f, 1, 0));
        close(p);
    }
    printf("\n");
}

static void ready(const char *what, int fd) {
    struct pollfd p = {fd, POLLIN, 0};
    printf("%s: %d\n", what, poll(&p, 1, 0));
}

static void empty(int ty) {
    int sv[2];
    socketpair(AF_UNIX, ty, 0, sv);
    put("empty", sv[1], "", 1);
    ready("ready", sv[0]);
    get("empty", sv[0], 9, 0, 256);
    put(0, sv[1], "x", 0);
    get("x", sv[0], 9, 0, 0);
    ready("ready after", sv[0]);
    put(0, sv[1], "ab", 0);
    put(0, sv[1], "", 0);
    put(0, sv[1], "cd", 0);
    get("peek", sv[0], 9, MSG_PEEK, 0);
    set(sv[0], SO_PEEK_OFF, 0);
    for (int i = 0; i < 5; i++)
        get("peek", sv[0], 9, MSG_PEEK, 0);
    for (int i = 0; i < 4; i++)
        get("read", sv[0], 9, 0, 0);
    set(sv[0], PASSRIGHTS, 0);
    put("empty, no rights", sv[1], "", 1);
    // Its own descriptor in flight, then closed: freed by the reader.
    int own[2];
    socketpair(AF_UNIX, ty, 0, own);
    int keep = dup(1);
    dup2(own[1], 1);
    put(0, own[1], "", 1);
    put(0, own[1], "y", 1);
    dup2(keep, 1);
    close(keep);
    close(own[1]);
    get("own", own[0], 9, 0, 0);
    get("own", own[0], 9, 0, 0);
    get("own", own[0], 9, 0, 0);
    close(own[0]);
    close(sv[0]);
    if (ty != SOCK_DGRAM)
        signal(SIGPIPE, SIG_IGN);
    put("empty, closed", sv[1], "", 0);
    put("closed", sv[1], "z", 0);
    close(sv[1]);
}

static int getint(int fd, int name) {
    int v = -1;
    socklen_t l = 4;
    getsockopt(fd, SOL_SOCKET, name, &v, &l);
    return v;
}

// What a connection takes from its listener.
static void inherit(int ty) {
    struct sockaddr_un a = {.sun_family = AF_UNIX, .sun_path = "\0unixinh"};
    int l = socket(AF_UNIX, ty, 0), c = socket(AF_UNIX, ty, 0), d = socket(AF_UNIX, ty, 0);
    bind(l, (void *)&a, 10);
    listen(l, 5);
    set(l, SO_PASSCRED, 1);
    set(l, PASSPIDFD, 1);
    set(l, PASSRIGHTS, 0);
    set(l, INQ, 1);
    set(l, SO_PEEK_OFF, 3);
    set(l, SO_PRIORITY, 3);
    connect(c, (void *)&a, 10);
    put("rights to a listener's", c, "r", 1);
    put(0, c, "s", 0);
    set(l, SO_PASSCRED, 0);
    set(l, PASSPIDFD, 0);
    set(l, PASSRIGHTS, 1);
    connect(d, (void *)&a, 10);
    for (int i = 0; i < 2; i++) {
        int s = accept(l, 0, 0);
        printf("accepted: %d %d %d %d %d %d\n", getint(s, SO_PASSCRED), getint(s, PASSPIDFD),
               getint(s, PASSRIGHTS), getint(s, INQ), getint(s, SO_PEEK_OFF), getint(s, SO_PRIORITY));
        get("got", s, 9, 0, 256);
        close(s);
    }
    close(l);
    close(c);
    close(d);
}

// waitid on the pidfd of a child that is running, dead and reaped.
static void waiting(void) {
    int sv[2], p = -1;
    socklen_t l = 4;
    struct sockaddr_un a = {.sun_family = AF_UNIX, .sun_path = "\0unixwait"};
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    bind(s, (void *)&a, 11);
    listen(s, 5);
    pipe(sv);
    pid_t k = fork();
    if (k == 0) {
        char c;
        close(sv[1]);
        connect(socket(AF_UNIX, SOCK_STREAM, 0), (void *)&a, 11);
        read(sv[0], &c, 1);
        _exit(3);
    }
    int f = accept(s, 0, 0);
    getsockopt(f, SOL_SOCKET, PEERPIDFD, &p, &l);
    siginfo_t i = {0};
    printf("waitid running: %s", err(waitid(P_PIDFD, p, &i, WEXITED | WNOHANG)));
    printf(" %d\n", i.si_pid);
    close(sv[1]);
    printf("waitid: %s", err(waitid(P_PIDFD, p, &i, WEXITED)));
    printf(" %d %d\n", i.si_pid == k, i.si_status);
    printf("waitid reaped: %s\n", err(waitid(P_PIDFD, p, &i, WEXITED | WNOHANG)));
}

int main(void) {
    static const struct { int ty; const char *n; } T[] = {
        {SOCK_STREAM, "stream"}, {SOCK_DGRAM, "dgram"}, {SOCK_SEQPACKET, "seqpacket"}};
    gid_t g[3] = {9, 5, 7};
    int sv[2];
    setgroups(3, g);
    for (int i = 0; i < 3; i++) {
        printf("== %s\n", T[i].n);
        int lone = socket(AF_UNIX, T[i].ty, 0);
        peer("alone", lone);
        socketpair(AF_UNIX, T[i].ty, 0, sv);
        peer("pair", sv[0]);
        set(sv[0], PASSPIDFD, 1);
        put(0, sv[1], "a", 0);
        get("pidfd", sv[0], 9, MSG_PEEK, 256);
        get("no room", sv[0], 9, MSG_PEEK, 16);
        get("no control", sv[0], 9, 0, 0);
        set(sv[0], SO_PASSCRED, 1);
        put(0, sv[1], "b", 1);
        get("cred, pidfd and fd", sv[0], 9, 0, 256);
        put(0, sv[1], "me", 0);
        from_kid(sv[1], "kid");
        put(0, sv[1], "again", 0);
        get("senders", sv[0], 60, 0, 256);
        get("senders", sv[0], 60, MSG_PEEK, 256);
        get("senders", sv[0], 60, 0, 256);
        get("senders", sv[0], 60, 0, 256);
        set(sv[0], PASSPIDFD, 0);
        set(sv[0], SO_PASSCRED, 0);
        put(0, sv[1], "me", 0);
        from_kid(sv[1], "kid");
        get("unasked", sv[0], 60, 0, 256);
        get("unasked", sv[0], 60, 0, 256);
        // Descriptors and message boundaries.
        put(0, sv[1], "x", 0);
        put(0, sv[1], "y", 1);
        put(0, sv[1], "z", 1);
        get("around fds", sv[0], 60, MSG_PEEK, 256);
        for (int k = 0; k < 3; k++)
            get("around fds", sv[0], 60, 0, 256);
        put(0, sv[1], "q", 1);
        set(sv[0], PASSRIGHTS, 0);
        put("rights refused", sv[1], "r", 1);
        put("plain", sv[1], "s", 0);
        get("queued rights", sv[0], 60, 0, 256);
        get("then", sv[0], 60, 0, 256);
        if (i == 0) {
            set(sv[0], INQ, 1);
            put(0, sv[1], "hello", 0);
            get("inq", sv[0], 2, MSG_PEEK, 256);
            get("inq", sv[0], 2, 0, 256);
            get("inq", sv[0], 60, 0, 256);
            set(sv[0], INQ, 0);
        }
        // Peeking further each time.
        put(0, sv[1], "abcd", 0);
        put(0, sv[1], "efg", 0);
        put(0, sv[1], "hi", 0);
        set(sv[0], SO_PEEK_OFF, 0);
        static const int step[] = {3, 3, 3, -2, 3, 3, -60, -60, 3, 60, 60};
        for (unsigned k = 0; k < sizeof step / sizeof *step; k++) {
            int n = abs(step[k]);
            get(step[k] < 0 ? "read" : "peek", sv[0], n, step[k] < 0 ? 0 : MSG_PEEK, 0);
            printf("  offset %d\n", peek_off(sv[0]));
        }
        put(0, sv[1], "0123456789", 0);
        set(sv[0], SO_PEEK_OFF, 4);
        get("from 4, whole length", sv[0], 3, MSG_PEEK | MSG_TRUNC, 0);
        set(sv[0], SO_PEEK_OFF, -1);
        get("no offset", sv[0], 3, MSG_PEEK, 0);
        printf("  offset %d\n", peek_off(sv[0]));
        close(sv[0]);
        close(sv[1]);
        close(lone);
        empty(T[i].ty);
        if (T[i].ty != SOCK_DGRAM)
            inherit(T[i].ty);
        fflush(stdout);
    }
    // A listener and its connection, whose client has exited.
    struct sockaddr_un a = {.sun_family = AF_UNIX, .sun_path = "\0unixopts"};
    int l = socket(AF_UNIX, SOCK_STREAM, 0);
    bind(l, (void *)&a, 11);
    listen(l, 5);
    peer("listener", l);
    setgroups(0, 0);
    if ((kid = fork()) == 0) {
        setgroups(1, g);
        int c = socket(AF_UNIX, SOCK_STREAM, 0);
        printf("connect: %s\n", err(connect(c, (void *)&a, 11)));
        peer("client", c);
        fflush(stdout);
        _exit(0);
    }
    waitpid(kid, 0, 0);
    peer("accepted", accept(l, 0, 0));

    waiting();
    int n = socket(AF_NETLINK, SOCK_RAW, 0);
    set(n, SO_PASSCRED, 1);
    struct { int len; short ty, fl; int seq, pid, fam, z[8]; } rq = {.len = 32, .ty = 18, .fl = 0x301, .seq = 1};
    send(n, &rq, 32, 0);
    usleep(10000);
    get("netlink", n, 0, 0, 256);
    puts("TEST PASS unixopts");
    return 0;
}
