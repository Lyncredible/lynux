// AF_UNIX: named/abstract sockets, stream/seqpacket/dgram, SCM_RIGHTS, SO_PEERCRED.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); exit(1); } } while (0)

static socklen_t addr(struct sockaddr_un *a, const char *p, int abstract) {
    memset(a, 0, sizeof *a);
    a->sun_family = AF_UNIX;
    if (abstract) {
        memcpy(a->sun_path + 1, p, strlen(p));
        return offsetof(struct sockaddr_un, sun_path) + 1 + strlen(p);
    }
    strcpy(a->sun_path, p);
    return sizeof *a;
}

static void send_fd(int s, int fd, const char *msg) {
    char cbuf[CMSG_SPACE(sizeof(int))] = {0};
    struct iovec iov = {(void *)msg, strlen(msg)};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = cbuf, .msg_controllen = sizeof cbuf};
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof fd);
    CHECK(sendmsg(s, &m, 0) == (ssize_t)strlen(msg));
}

static int recv_fd(int s, char *buf, size_t len) {
    char cbuf[CMSG_SPACE(sizeof(int))];
    struct iovec iov = {buf, len};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = cbuf, .msg_controllen = sizeof cbuf};
    ssize_t n = recvmsg(s, &m, MSG_CMSG_CLOEXEC);
    CHECK(n > 0);
    buf[n] = 0;
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    CHECK(c && c->cmsg_type == SCM_RIGHTS && c->cmsg_len == CMSG_LEN(sizeof(int)));
    int fd;
    memcpy(&fd, CMSG_DATA(c), sizeof fd);
    CHECK((fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0);
    return fd;
}

static void t_stream(int abstract) {
    struct sockaddr_un a, got;
    socklen_t al = addr(&a, abstract ? "lynux-test" : "/tmp/u.sock", abstract);
    if (!abstract) unlink("/tmp/u.sock");
    int l = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(bind(l, (void *)&a, al) == 0 && listen(l, 4) == 0);
    if (!abstract) {
        struct stat st;
        CHECK(stat("/tmp/u.sock", &st) == 0 && S_ISSOCK(st.st_mode));
        int l2 = socket(AF_UNIX, SOCK_STREAM, 0);
        CHECK(bind(l2, (void *)&a, al) == -1 && errno == EADDRINUSE);
        close(l2);
    }
    socklen_t gl = sizeof got;
    socklen_t want = abstract ? al : offsetof(struct sockaddr_un, sun_path) + strlen(a.sun_path) + 1;
    CHECK(getsockname(l, (void *)&got, &gl) == 0 && gl == want && memcmp(&got, &a, want) == 0);
    CHECK(fcntl(l, F_SETFL, O_NONBLOCK) == 0);
    CHECK(accept(l, NULL, NULL) == -1 && errno == EAGAIN);
    CHECK(fcntl(l, F_SETFL, 0) == 0);
    pid_t c = fork();
    if (c == 0) {
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        if (connect(s, (void *)&a, al) != 0) _exit(1);
        int p[2];
        pipe(p);
        write(p[1], "through-pipe", 12);
        close(p[1]);
        send_fd(s, p[0], "fd!");
        char b[16] = {0};
        if (read(s, b, 5) != 5 || strcmp(b, "reply")) _exit(2);
        _exit(0);
    }
    struct pollfd pf = {l, POLLIN, 0};
    CHECK(poll(&pf, 1, 5000) == 1 && (pf.revents & POLLIN));
    int s = accept(l, NULL, NULL);
    CHECK(s >= 0);
    struct ucred cr;
    socklen_t cl = sizeof cr;
    CHECK(getsockopt(s, SOL_SOCKET, SO_PEERCRED, &cr, &cl) == 0 && cr.pid == c && cr.uid == getuid());
    gl = sizeof got;
    CHECK(getsockname(s, (void *)&got, &gl) == 0 && gl == want);
    char b[64];
    int fd = recv_fd(s, b, sizeof b - 1);
    CHECK(strcmp(b, "fd!") == 0);
    char pb[32] = {0};
    CHECK(read(fd, pb, sizeof pb) == 12 && strcmp(pb, "through-pipe") == 0);
    close(fd);
    CHECK(write(s, "reply", 5) == 5);
    int st;
    CHECK(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    CHECK(read(s, b, sizeof b) == 0); // peer closed: EOF
    signal(SIGPIPE, SIG_IGN);
    CHECK(write(s, "x", 1) == -1 && errno == EPIPE);
    close(s);
    close(l);
    if (!abstract) {
        // Socket file remains but nobody listens.
        int s2 = socket(AF_UNIX, SOCK_STREAM, 0);
        CHECK(connect(s2, (void *)&a, al) == -1 && errno == ECONNREFUSED);
        close(s2);
        unlink("/tmp/u.sock");
        s2 = socket(AF_UNIX, SOCK_STREAM, 0);
        CHECK(connect(s2, (void *)&a, al) == -1 && errno == ENOENT);
        close(s2);
    }
}

static void t_seqpacket(void) {
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) == 0);
    CHECK(send(sv[0], "one", 3, 0) == 3 && send(sv[0], "second", 6, 0) == 6);
    char b[16];
    CHECK(recv(sv[1], b, 2, 0) == 2); // truncated: rest discarded
    struct iovec iov = {b, sizeof b};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1};
    CHECK(recvmsg(sv[1], &m, MSG_PEEK) == 6 && memcmp(b, "second", 6) == 0);
    CHECK(recv(sv[1], b, sizeof b, 0) == 6);
    close(sv[0]);
    CHECK(recv(sv[1], b, sizeof b, 0) == 0);
    close(sv[1]);
}

static void t_dgram(void) {
    struct sockaddr_un a, b, from;
    unlink("/tmp/d1");
    unlink("/tmp/d2");
    socklen_t al = addr(&a, "/tmp/d1", 0), bl = addr(&b, "/tmp/d2", 0);
    int s1 = socket(AF_UNIX, SOCK_DGRAM, 0), s2 = socket(AF_UNIX, SOCK_DGRAM, 0);
    CHECK(bind(s1, (void *)&a, al) == 0 && bind(s2, (void *)&b, bl) == 0);
    CHECK(sendto(s2, "hello", 5, 0, (void *)&a, al) == 5);
    CHECK(sendto(s2, "world!", 6, 0, (void *)&a, al) == 6);
    char buf[16];
    socklen_t fl = sizeof from;
    CHECK(recvfrom(s1, buf, sizeof buf, 0, (void *)&from, &fl) == 5 && strcmp(from.sun_path, "/tmp/d2") == 0);
    CHECK(recv(s1, buf, sizeof buf, 0) == 6);
    CHECK(connect(s1, (void *)&b, bl) == 0 && send(s1, "back", 4, 0) == 4);
    CHECK(recv(s2, buf, sizeof buf, 0) == 4);
    CHECK(fcntl(s1, F_SETFL, O_NONBLOCK) == 0 && recv(s1, buf, 4, 0) == -1 && errno == EAGAIN);
    close(s2);
    CHECK(send(s1, "x", 1, 0) == -1 && errno == ECONNREFUSED);
    close(s1);
    unlink("/tmp/d1");
    unlink("/tmp/d2");
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0 && send(sv[0], "p", 1, 0) == 1 && recv(sv[1], buf, 4, 0) == 1);
    close(sv[0]);
    close(sv[1]);
}

static void t_autobind(void) {
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    CHECK(bind(s, (void *)&a, offsetof(struct sockaddr_un, sun_path)) == 0);
    socklen_t l = sizeof a;
    CHECK(getsockname(s, (void *)&a, &l) == 0 && l == offsetof(struct sockaddr_un, sun_path) + 6 && a.sun_path[0] == 0);
    close(s);
}

static void t_stream_bulk(void) {
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    static char big[1 << 20], got[1 << 20];
    for (size_t i = 0; i < sizeof big; i++) big[i] = (char)(i * 13);
    if (fork() == 0) {
        close(sv[1]);
        _exit(write(sv[0], big, sizeof big) == sizeof big ? 0 : 1);
    }
    close(sv[0]);
    CHECK(recv(sv[1], got, sizeof got, MSG_WAITALL) == sizeof got && memcmp(big, got, sizeof got) == 0);
    int st;
    wait(&st);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    close(sv[1]);
}

// A failed control-buffer copy must not leave received descriptors behind.
static void t_rights_fault(void) {
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    int p[2];
    CHECK(pipe(p) == 0);
    send_fd(sv[0], p[0], "x");
    close(p[0]);
    close(p[1]);
    int before = dup(0);
    close(before);
    char b[4];
    struct iovec io = {b, sizeof b};
    struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = (void *)16, .msg_controllen = 64};
    ssize_t r = recvmsg(sv[1], &m, 0);
    CHECK(r == 1 || (r == -1 && errno == EFAULT));
    int after = dup(0);
    CHECK(after == before); // nothing installed behind the caller's back
    close(after);
    // Valid control buffer but a faulting data buffer: the copy that fails
    // comes after the descriptors were delivered into the control message.
    union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(int))]; } cb;
    for (int mm = 0; mm < 2; mm++) {
        CHECK(pipe(p) == 0);
        send_fd(sv[0], p[0], "y");
        close(p[0]);
        close(p[1]);
        struct iovec bad = {(void *)16, sizeof b};
        struct msghdr m2 = {.msg_iov = &bad, .msg_iovlen = 1, .msg_control = cb.b, .msg_controllen = sizeof cb.b};
        if (mm) {
            struct mmsghdr v = {.msg_hdr = m2};
            CHECK(recvmmsg(sv[1], &v, 1, 0, NULL) == -1 && errno == EFAULT);
        } else {
            CHECK(recvmsg(sv[1], &m2, 0) == -1 && errno == EFAULT);
        }
        after = dup(0);
        CHECK(after == before);
        close(after);
    }
    close(sv[0]);
    close(sv[1]);
}

int main(void) {
    t_stream(0);
    t_stream(1);
    t_seqpacket();
    t_dgram();
    t_autobind();
    t_rights_fault();
    t_stream_bulk();
    printf("TEST PASS unix\n");
    return 0;
}
