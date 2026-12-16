// recvmsg control buffers: partial records, whole descriptors and padding.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (errno %d)\n", __LINE__, #c, errno); exit(1); } } while (0)

static void check(int type, int pass, int count, size_t cap) {
    int s[2];
    CHECK(socketpair(AF_UNIX, type, 0, s) == 0);
    CHECK(setsockopt(s[1], SOL_SOCKET, SO_PASSCRED, &pass, sizeof pass) == 0);
    union { struct cmsghdr h; unsigned char b[80]; } ctrl = {0};
    char byte = 'a';
    struct iovec v = {&byte, 1};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = ctrl.b,
                       .msg_controllen = count ? CMSG_SPACE(count * sizeof(int)) : 0};
    if (count) {
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(count * sizeof(int));
        for (int i = 0; i < count; i++)
            memcpy(CMSG_DATA(c) + i * sizeof(int), &s[0], sizeof(int));
    }
    CHECK(sendmsg(s[0], &m, 0) == 1);
    memset(ctrl.b, 0xaa, sizeof ctrl.b);
    m.msg_controllen = cap;
    byte = 0;
    CHECK(recvmsg(s[1], &m, MSG_CMSG_CLOEXEC) == 1 && byte == 'a');

    size_t used = 0;
    int flags = MSG_CMSG_CLOEXEC;
    if (pass) {
        struct ucred u = {getpid(), getuid(), getgid()};
        size_t full = CMSG_LEN(sizeof u);
        if (cap < full) flags |= MSG_CTRUNC;
        if (cap >= sizeof(struct cmsghdr)) {
            struct cmsghdr *c = &ctrl.h;
            CHECK(c->cmsg_type == SCM_CREDENTIALS && c->cmsg_level == SOL_SOCKET);
            CHECK(c->cmsg_len == (cap < full ? cap : full));
            CHECK(memcmp(CMSG_DATA(c), &u, c->cmsg_len - CMSG_LEN(0)) == 0);
            used = cap < CMSG_SPACE(sizeof u) ? cap : CMSG_SPACE(sizeof u);
            for (size_t i = c->cmsg_len; i < used; i++) CHECK(ctrl.b[i] == 0xaa);
        }
    }
    int fit = 0;
    while (fit < count && used + CMSG_LEN((fit + 1) * sizeof(int)) <= cap)
        fit++;
    if (fit < count) flags |= MSG_CTRUNC;
    if (fit) {
        struct cmsghdr *c = (void *)(ctrl.b + used);
        CHECK(c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS);
        CHECK(c->cmsg_len == CMSG_LEN(fit * sizeof(int)));
        for (int i = 0; i < fit; i++) {
            int fd;
            memcpy(&fd, CMSG_DATA(c) + i * sizeof(int), sizeof fd);
            CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC);
            CHECK(close(fd) == 0);
        }
        for (size_t i = used + c->cmsg_len; i < cap; i++) CHECK(ctrl.b[i] == 0xaa);
        used += CMSG_SPACE(fit * sizeof(int));
        if (used > cap) used = cap;
    }
    CHECK(m.msg_flags == flags && m.msg_controllen == used);
    for (size_t i = used; i < sizeof ctrl.b; i++) CHECK(ctrl.b[i] == 0xaa);
    close(s[0]);
    close(s[1]);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    for (size_t cap = 0; cap <= 65; cap++) {
        check(SOCK_STREAM, 0, 1, cap);
        check(SOCK_DGRAM, 1, 0, cap);
        check(SOCK_DGRAM, 1, 3, cap);
    }
    puts("TEST PASS cmsgsize");
    return 0;
}
