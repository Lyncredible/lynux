// SO_TIMESTAMP, SO_TIMESTAMPNS and their _NEW forms on unix datagram, UDP
// and TCP sockets: option values, the control message each yields and a
// timestamp between send and receive. Output as Linux 7.0's.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (errno %d)\n", __LINE__, #c, errno); exit(1); } } while (0)
#ifndef SO_TIMESTAMP_NEW
#define SO_TIMESTAMP_NEW 63
#define SO_TIMESTAMPNS_NEW 64
#endif

static long long now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

static int opt(int s, int name) {
    int v = -1;
    socklen_t l = sizeof v;
    CHECK(getsockopt(s, SOL_SOCKET, name, &v, &l) == 0);
    return v;
}

static void opts(const char *what, int s) {
    printf("%s opts ts=%d tsns=%d tsnew=%d tsnsnew=%d\n", what, opt(s, SO_TIMESTAMP),
           opt(s, SO_TIMESTAMPNS), opt(s, SO_TIMESTAMP_NEW), opt(s, SO_TIMESTAMPNS_NEW));
}

// Send on a, receive on b; print each control message: level, type,
// length and whether its time lies between the send and the receive.
static void recv_one(const char *what, int a, int b, int udp_to) {
    long long t0 = now_ns() / 1000 * 1000;
    if (udp_to)
        CHECK(send(a, "hi", 2, 0) == 2);
    else
        CHECK(write(a, "hi", 2) == 2);
    usleep(20000);
    char buf[8];
    union { struct cmsghdr h; char b[256]; } c;
    struct iovec v = {buf, sizeof buf};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = c.b, .msg_controllen = sizeof c.b};
    CHECK(recvmsg(b, &m, 0) == 2);
    long long t1 = now_ns();
    printf("%s:", what);
    int n = 0;
    for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h), n++) {
        long long t;
        long long w[2];
        memcpy(w, CMSG_DATA(h), sizeof w);
        int ns = h->cmsg_type == SO_TIMESTAMPNS || h->cmsg_type == SO_TIMESTAMPNS_NEW;
        t = w[0] * 1000000000LL + w[1] * (ns ? 1 : 1000);
        printf(" %d/%d/%zu in=%d before-recv=%d", h->cmsg_level, h->cmsg_type, (size_t)h->cmsg_len,
               t >= t0 && t <= t1, t <= t1 - 10000000);
    }
    printf(" n=%d flags=%#x\n", n, m.msg_flags);
}

static void pair(int type, int *a, int *b) {
    if (type == 0) {
        int s[2];
        CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, s) == 0);
        *a = s[0];
        *b = s[1];
        return;
    }
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t l = sizeof sa;
    if (type == SOCK_DGRAM) {
        *b = socket(AF_INET, SOCK_DGRAM, 0);
        CHECK(bind(*b, (void *)&sa, sizeof sa) == 0 && getsockname(*b, (void *)&sa, &l) == 0);
        *a = socket(AF_INET, SOCK_DGRAM, 0);
        CHECK(connect(*a, (void *)&sa, sizeof sa) == 0);
        return;
    }
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(bind(ls, (void *)&sa, sizeof sa) == 0 && getsockname(ls, (void *)&sa, &l) == 0 && listen(ls, 1) == 0);
    *a = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(connect(*a, (void *)&sa, sizeof sa) == 0);
    *b = accept(ls, NULL, NULL);
    CHECK(*b >= 0);
    close(ls);
}

static void run(int type, const char *t) {
    int sets[][2] = {{0, 0}, {SO_TIMESTAMP, 0}, {SO_TIMESTAMPNS, 0}, {SO_TIMESTAMP_NEW, 0},
                     {SO_TIMESTAMPNS_NEW, 0}, {SO_TIMESTAMP, SO_TIMESTAMPNS},
                     {SO_TIMESTAMPNS, SO_TIMESTAMP}, {SO_TIMESTAMP_NEW, SO_TIMESTAMP},
                     {SO_TIMESTAMP, SO_TIMESTAMP_NEW}, {SO_TIMESTAMPNS_NEW, SO_TIMESTAMPNS}};
    for (unsigned i = 0; i < sizeof sets / sizeof sets[0]; i++) {
        int a, b;
        pair(type, &a, &b);
        char what[64];
        for (int k = 0; k < 2 && sets[i][k]; k++) {
            int on = 1;
            CHECK(setsockopt(b, SOL_SOCKET, sets[i][k], &on, sizeof on) == 0);
        }
        snprintf(what, sizeof what, "%s %d+%d", t, sets[i][0], sets[i][1]);
        opts(what, b);
        recv_one(what, a, b, type != 0);
        close(a);
        close(b);
    }
    // Turning one off.
    int a, b, on = 1, off = 0;
    pair(type, &a, &b);
    CHECK(setsockopt(b, SOL_SOCKET, SO_TIMESTAMPNS, &on, sizeof on) == 0);
    CHECK(setsockopt(b, SOL_SOCKET, SO_TIMESTAMP, &off, sizeof off) == 0);
    char what[64];
    snprintf(what, sizeof what, "%s ns-then-off", t);
    opts(what, b);
    recv_one(what, a, b, type != 0);
    close(a);
    close(b);
}

int main(void) {
    run(0, "unix");
    run(SOCK_DGRAM, "udp");
    run(SOCK_STREAM, "tcp");
    printf("TEST PASS sockts\n");
    return 0;
}
