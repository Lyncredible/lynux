// MSG_PEEK of SCM_RIGHTS: every peek installs new descriptors for the
// files in flight and leaves them queued; the real receive gets them once
// more. Stream sockets stop at a message carrying descriptors.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (errno %d)\n", __LINE__, #c, errno); exit(1); } } while (0)

static void sendfd(int s, const char *data, int fd) {
    union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(int))]; } ctrl;
    struct iovec v = {(void *)data, strlen(data)};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = ctrl.b,
                       .msg_controllen = sizeof ctrl.b};
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof fd);
    CHECK(sendmsg(s, &m, 0) == (ssize_t)strlen(data));
}

// Receive into a 16-byte buffer; returns the length, *fd the descriptor
// received (-1 for none).
static int recvfd(int s, int flags, int *fd, char *buf) {
    union { struct cmsghdr h; char b[CMSG_SPACE(4 * sizeof(int))]; } ctrl;
    struct iovec v = {buf, 16};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = ctrl.b,
                       .msg_controllen = sizeof ctrl.b};
    int n = recvmsg(s, &m, flags | MSG_DONTWAIT);
    *fd = -1;
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    if (n >= 0 && c && c->cmsg_type == SCM_RIGHTS) {
        CHECK(c->cmsg_len == CMSG_LEN(sizeof(int)));
        memcpy(fd, CMSG_DATA(c), sizeof *fd);
    }
    if (n >= 0)
        buf[n] = 0;
    return n;
}

static int same(int a, int b) {
    struct stat x, y;
    CHECK(fstat(a, &x) == 0 && fstat(b, &y) == 0);
    return x.st_ino == y.st_ino && x.st_dev == y.st_dev;
}

static void run(int type, const char *name) {
    int s[2], p[2];
    char buf[17];
    CHECK(socketpair(AF_UNIX, type, 0, s) == 0);
    CHECK(pipe(p) == 0);
    sendfd(s[0], "ab", p[0]);
    sendfd(s[0], "cd", p[1]);
    int a, b, c, d;
    int n1 = recvfd(s[1], MSG_PEEK, &a, buf);
    printf("%s peek1 %d %s fd=%d", name, n1, buf, a >= 0);
    int n2 = recvfd(s[1], MSG_PEEK, &b, buf);
    printf(" peek2 %d %s fd=%d new=%d same=%d", n2, buf, b >= 0, a != b, a >= 0 && b >= 0 && same(a, b) && same(a, p[0]));
    int n3 = recvfd(s[1], 0, &c, buf);
    printf(" recv %d %s fd=%d same=%d", n3, buf, c >= 0, c >= 0 && same(c, p[0]));
    int n4 = recvfd(s[1], 0, &d, buf);
    printf(" next %d %s fd=%d same=%d", n4, buf, d >= 0, d >= 0 && same(d, p[1]));
    int n5 = recvfd(s[1], 0, &d, buf);
    printf(" empty %d %s\n", n5, n5 < 0 && errno == EAGAIN ? "EAGAIN" : "?");
    // The peeked descriptors work: write through the received write end.
    CHECK(write(d >= 0 ? d : p[1], "x", 1) == 1);
    char x;
    CHECK(read(a >= 0 ? a : p[0], &x, 1) == 1 && x == 'x');
}

int main(void) {
    run(SOCK_STREAM, "stream");
    run(SOCK_DGRAM, "dgram");
    run(SOCK_SEQPACKET, "seqpacket");
    printf("TEST PASS peekfds\n");
    return 0;
}
