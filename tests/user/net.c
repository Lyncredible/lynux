// Networking: socketpair, DNS (glibc resolver over UDP), TCP HTTP request.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); exit(1); } } while (0)

static void t_socketpair(void) {
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    CHECK(write(sv[0], "ping", 4) == 4);
    char b[8];
    CHECK(read(sv[1], b, 8) == 4 && memcmp(b, "ping", 4) == 0);
    CHECK(send(sv[1], "pong", 4, 0) == 4);
    CHECK(recv(sv[0], b, 8, 0) == 4 && memcmp(b, "pong", 4) == 0);
    close(sv[1]);
    CHECK(read(sv[0], b, 8) == 0);
    close(sv[0]);
}

static void t_tcp(const char *host) {
    struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_STREAM}, *res;
    int r = getaddrinfo(host, "80", &hints, &res);
    if (r) printf("getaddrinfo: %s\n", gai_strerror(r));
    CHECK(r == 0);
    char ip[32];
    inet_ntop(AF_INET, &((struct sockaddr_in *)res->ai_addr)->sin_addr, ip, sizeof ip);
    printf("%s -> %s\n", host, ip);

    // Nonblocking connect + poll.
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(s >= 0);
    r = connect(s, res->ai_addr, res->ai_addrlen);
    CHECK(r == -1 && errno == EINPROGRESS);
    struct pollfd p = {s, POLLOUT, 0};
    CHECK(poll(&p, 1, 10000) == 1 && (p.revents & POLLOUT));
    int err = -1;
    socklen_t el = sizeof err;
    CHECK(getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0);
    fcntl(s, F_SETFL, 0);
    struct sockaddr_in me;
    socklen_t ml = sizeof me;
    CHECK(getsockname(s, (struct sockaddr *)&me, &ml) == 0 && ntohs(me.sin_port) != 0);
    char req[256];
    snprintf(req, sizeof req, "HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host);
    CHECK(write(s, req, strlen(req)) == (ssize_t)strlen(req));
    char buf[4096];
    size_t n = 0;
    ssize_t k;
    while ((k = read(s, buf + n, sizeof buf - 1 - n)) > 0) n += k;
    buf[n] = 0;
    CHECK(strncmp(buf, "HTTP/1.1 ", 9) == 0);
    char *eol = strchr(buf, '\r');
    if (eol) *eol = 0;
    printf("%s\n", buf);
    close(s);
    freeaddrinfo(res);

    // Connection refused on a closed port of the gateway.
    s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(1)};
    inet_pton(AF_INET, "10.0.2.2", &a.sin_addr);
    CHECK(connect(s, (struct sockaddr *)&a, sizeof a) == -1 && errno == ECONNREFUSED);
    close(s);
}

// Minimal DNS A query for example.com.
static int dns_query(unsigned char *q, unsigned short id) {
    static const unsigned char body[] = {1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
                                         3, 'c', 'o', 'm', 0, 0, 1, 0, 1};
    q[0] = id >> 8;
    q[1] = id;
    memcpy(q + 2, body, sizeof body);
    return 2 + sizeof body;
}

static void t_udp(void) {
    struct sockaddr_in dns = {.sin_family = AF_INET, .sin_port = htons(53)};
    inet_pton(AF_INET, "10.0.2.3", &dns.sin_addr);
    struct sockaddr_in other = {.sin_family = AF_INET, .sin_port = htons(9)};
    inet_pton(AF_INET, "10.0.2.2", &other.sin_addr);
    unsigned char q[64], b[512], b2[512];
    int n = dns_query(q, 0x1234);

    // Connected to DNS: peek sees the reply without consuming it.
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(connect(s, (struct sockaddr *)&dns, sizeof dns) == 0);
    CHECK(send(s, q, n, 0) == n);
    struct pollfd p = {s, POLLIN, 0};
    CHECK(poll(&p, 1, 5000) == 1);
    ssize_t k = recv(s, b, sizeof b, MSG_PEEK);
    CHECK(k > 12 && b[0] == 0x12 && b[1] == 0x34);
    CHECK(recv(s, b2, sizeof b2, 0) == k && memcmp(b, b2, k) == 0);
    close(s);

    // Connected elsewhere: a reply from another peer is filtered for peek and recv.
    s = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(connect(s, (struct sockaddr *)&other, sizeof other) == 0);
    CHECK(sendto(s, q, n, 0, (struct sockaddr *)&dns, sizeof dns) == n);
    usleep(500000);
    CHECK(recv(s, b, sizeof b, MSG_PEEK | MSG_DONTWAIT) == -1 && errno == EAGAIN);
    CHECK(recv(s, b, sizeof b, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    close(s);

    // recvmmsg: timeout validated, batch of two replies.
    s = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(connect(s, (struct sockaddr *)&dns, sizeof dns) == 0);
    struct iovec iov[2] = {{b, sizeof b}, {b2, sizeof b2}};
    struct mmsghdr mm[2] = {0};
    for (int i = 0; i < 2; i++) {
        mm[i].msg_hdr.msg_iov = &iov[i];
        mm[i].msg_hdr.msg_iovlen = 1;
    }
    struct timespec bad = {0, 1000000000};
    CHECK(recvmmsg(s, mm, 2, MSG_DONTWAIT, &bad) == -1 && errno == EINVAL);
    CHECK(send(s, q, n, 0) == n);
    n = dns_query(q, 0x5678);
    CHECK(send(s, q, n, 0) == n);
    usleep(500000);
    struct timespec to = {2, 0};
    CHECK(recvmmsg(s, mm, 2, 0, &to) == 2 && mm[0].msg_len > 12 && mm[1].msg_len > 12);
    CHECK(to.tv_sec <= 2 && (to.tv_sec < 2 || to.tv_nsec == 0));
    // A huge valid timeout must not overflow into an already-expired deadline:
    // with 2 datagrams queued and vlen 2, both are returned.
    CHECK(send(s, q, n, 0) == n);
    CHECK(send(s, q, n, 0) == n);
    usleep(500000);
    struct timespec huge = {0x7fffffffffffffffLL, 999999999};
    CHECK(recvmmsg(s, mm, 2, 0, &huge) == 2 && huge.tv_sec > 1000000000);
    close(s);
}

// Loopback TCP (127.0.0.1 and own address) and UDP.
static void t_loopback(void) {
    const char *addrs[] = {"127.0.0.1", "10.0.2.15"};
    for (int k = 0; k < 2; k++) {
        int l = socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        struct sockaddr_in a = {.sin_family = AF_INET};
        CHECK(bind(l, (void *)&a, sizeof a) == 0 && listen(l, 4) == 0);
        socklen_t al = sizeof a;
        CHECK(getsockname(l, (void *)&a, &al) == 0 && a.sin_port != 0);
        inet_pton(AF_INET, addrs[k], &a.sin_addr);
        int c = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(connect(c, (void *)&a, sizeof a) == 0);
        struct sockaddr_in peer;
        al = sizeof peer;
        int s = accept(l, (void *)&peer, &al);
        CHECK(s >= 0 && peer.sin_addr.s_addr == a.sin_addr.s_addr);
        // Bulk transfer larger than socket buffers, both directions.
        static char buf[200000], got[200000];
        for (size_t i = 0; i < sizeof buf; i++) buf[i] = (char)(i * 7);
        pid_t w = fork();
        if (w == 0) {
            size_t off = 0;
            while (off < sizeof buf) {
                ssize_t n = write(c, buf + off, sizeof buf - off);
                if (n <= 0) _exit(1);
                off += n;
            }
            shutdown(c, SHUT_WR);
            _exit(0);
        }
        size_t off = 0;
        ssize_t n;
        while ((n = read(s, got + off, sizeof got - off)) > 0) off += n;
        CHECK(off == sizeof buf && memcmp(buf, got, off) == 0);
        CHECK(write(s, "bye", 3) == 3);
        char b3[4] = {0};
        CHECK(read(c, b3, 3) == 3 && strcmp(b3, "bye") == 0);
        close(s), close(c), close(l);
    }
    // A client bound to 10.0.2.15 keeps that source when connecting to 127.0.0.1.
    {
        int l = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in a = {.sin_family = AF_INET};
        inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        CHECK(bind(l, (void *)&a, sizeof a) == 0 && listen(l, 1) == 0);
        socklen_t al = sizeof a;
        getsockname(l, (void *)&a, &al);
        int c = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in me = {.sin_family = AF_INET};
        inet_pton(AF_INET, "10.0.2.15", &me.sin_addr);
        CHECK(bind(c, (void *)&me, sizeof me) == 0);
        CHECK(connect(c, (void *)&a, sizeof a) == 0);
        struct sockaddr_in got, peer;
        al = sizeof got;
        CHECK(getsockname(c, (void *)&got, &al) == 0 && got.sin_addr.s_addr == me.sin_addr.s_addr);
        al = sizeof peer;
        int s = accept(l, (void *)&peer, &al);
        CHECK(s >= 0 && peer.sin_addr.s_addr == me.sin_addr.s_addr && peer.sin_port == got.sin_port);
        close(s), close(c), close(l);
    }
    // Conflicting binds: EADDRINUSE unless both set SO_REUSEADDR; port freed on close.
    {
        int a1 = socket(AF_INET, SOCK_DGRAM, 0), a2 = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in a = {.sin_family = AF_INET};
        CHECK(bind(a1, (void *)&a, sizeof a) == 0);
        socklen_t al = sizeof a;
        getsockname(a1, (void *)&a, &al);
        inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        CHECK(bind(a2, (void *)&a, sizeof a) == -1 && errno == EADDRINUSE);
        close(a1);
        CHECK(bind(a2, (void *)&a, sizeof a) == 0);
        close(a2);
        int t1 = socket(AF_INET, SOCK_STREAM, 0), t2 = socket(AF_INET, SOCK_STREAM, 0), one = 1;
        struct sockaddr_in b = {.sin_family = AF_INET};
        CHECK(bind(t1, (void *)&b, sizeof b) == 0 && listen(t1, 1) == 0);
        al = sizeof b;
        getsockname(t1, (void *)&b, &al);
        CHECK(bind(t2, (void *)&b, sizeof b) == -1 && errno == EADDRINUSE);
        close(t1), close(t2);
        t1 = socket(AF_INET, SOCK_STREAM, 0), t2 = socket(AF_INET, SOCK_STREAM, 0);
        setsockopt(t1, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        setsockopt(t2, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        CHECK(bind(t1, (void *)&b, sizeof b) == 0 && bind(t2, (void *)&b, sizeof b) == 0);
        // SO_REUSEADDR does not allow two listeners, nor binding over one.
        CHECK(listen(t1, 1) == 0);
        CHECK(listen(t2, 1) == -1 && errno == EADDRINUSE);
        int t3 = socket(AF_INET, SOCK_STREAM, 0);
        setsockopt(t3, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        CHECK(bind(t3, (void *)&b, sizeof b) == -1 && errno == EADDRINUSE);
        close(t1), close(t2), close(t3);
        // SO_REUSEPORT on both: two listeners on one port.
        t1 = socket(AF_INET, SOCK_STREAM, 0), t2 = socket(AF_INET, SOCK_STREAM, 0);
        setsockopt(t1, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
        setsockopt(t2, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
        CHECK(bind(t1, (void *)&b, sizeof b) == 0 && bind(t2, (void *)&b, sizeof b) == 0);
        CHECK(listen(t1, 1) == 0 && listen(t2, 1) == 0);
        t3 = socket(AF_INET, SOCK_STREAM, 0);
        setsockopt(t3, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        CHECK(bind(t3, (void *)&b, sizeof b) == -1 && errno == EADDRINUSE);
        close(t1), close(t2), close(t3);
    }
    // Nothing listening: refused.
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(9)};
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(connect(c, (void *)&a, sizeof a) == -1 && errno == ECONNREFUSED);
    close(c);
    // UDP over loopback.
    int u1 = socket(AF_INET, SOCK_DGRAM, 0), u2 = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in b = {.sin_family = AF_INET};
    inet_pton(AF_INET, "127.0.0.1", &b.sin_addr);
    CHECK(bind(u1, (void *)&b, sizeof b) == 0);
    socklen_t bl = sizeof b;
    getsockname(u1, (void *)&b, &bl);
    CHECK(sendto(u2, "dgram", 5, 0, (void *)&b, sizeof b) == 5);
    char d[8] = {0};
    CHECK(recv(u1, d, sizeof d, 0) == 5 && strcmp(d, "dgram") == 0);
    close(u1), close(u2);
}

int main(int argc, char **argv) {
    t_loopback();
    t_socketpair();
    t_udp();
    t_tcp(argc > 1 ? argv[1] : "example.com");
    printf("TEST PASS net\n");
    return 0;
}
