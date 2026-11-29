// AF_INET6 over loopback: ::1 TCP/UDP, dual-stack listeners, v4-mapped addresses.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); exit(1); } } while (0)

static struct sockaddr_in6 a6(const char *ip, int port) {
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons(port)};
    CHECK(inet_pton(AF_INET6, ip, &a.sin6_addr) == 1);
    return a;
}

static const char *str6(struct sockaddr_in6 *a) {
    static char b[64];
    return inet_ntop(AF_INET6, &a->sin6_addr, b, sizeof b);
}

static int listener6(const char *ip, int *port) {
    int s = socket(AF_INET6, SOCK_STREAM, 0);
    CHECK(s >= 0);
    int one = 1;
    CHECK(setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) == 0);
    struct sockaddr_in6 a = a6(ip, 0);
    CHECK(bind(s, (void *)&a, sizeof a) == 0 && listen(s, 4) == 0);
    socklen_t l = sizeof a;
    CHECK(getsockname(s, (void *)&a, &l) == 0 && l == sizeof a && a.sin6_family == AF_INET6);
    *port = ntohs(a.sin6_port);
    return s;
}

static void echo(int c, int a) {
    char buf[16];
    CHECK(write(c, "ping6", 5) == 5 && read(a, buf, sizeof buf) == 5 && !memcmp(buf, "ping6", 5));
    CHECK(write(a, "pong", 4) == 4 && read(c, buf, sizeof buf) == 4 && !memcmp(buf, "pong", 4));
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int port, dom;
    socklen_t l;
    // ::1 TCP.
    int s = listener6("::1", &port);
    l = sizeof dom;
    CHECK(getsockopt(s, SOL_SOCKET, SO_DOMAIN, &dom, &l) == 0 && dom == AF_INET6);
    int c = socket(AF_INET6, SOCK_STREAM, 0);
    struct sockaddr_in6 a = a6("::1", port), p;
    CHECK(connect(c, (void *)&a, sizeof a) == 0);
    l = sizeof p;
    int x = accept(s, (void *)&p, &l);
    CHECK(x >= 0 && l == sizeof p && p.sin6_family == AF_INET6 && !strcmp(str6(&p), "::1"));
    l = sizeof p;
    CHECK(getsockname(c, (void *)&p, &l) == 0 && !strcmp(str6(&p), "::1") && ntohs(p.sin6_port) != 0);
    l = sizeof p;
    CHECK(getpeername(c, (void *)&p, &l) == 0 && ntohs(p.sin6_port) == port);
    echo(c, x);
    close(c), close(x), close(s);
    printf("tcp6 ok\n");

    // Dual stack: a [::] listener accepts IPv4 clients as ::ffff:127.0.0.1.
    s = listener6("::", &port);
    c = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a4 = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    CHECK(connect(c, (void *)&a4, sizeof a4) == 0);
    l = sizeof p;
    x = accept(s, (void *)&p, &l);
    CHECK(x >= 0 && !strcmp(str6(&p), "::ffff:127.0.0.1"));
    l = sizeof p;
    CHECK(getsockname(x, (void *)&p, &l) == 0 && !strcmp(str6(&p), "::ffff:127.0.0.1") && ntohs(p.sin6_port) == port);
    echo(c, x);
    close(c), close(x);
    // ... and IPv6 clients on the same listener.
    c = socket(AF_INET6, SOCK_STREAM, 0);
    a = a6("::1", port);
    CHECK(connect(c, (void *)&a, sizeof a) == 0);
    x = accept(s, NULL, NULL);
    CHECK(x >= 0);
    echo(c, x);
    close(c), close(x), close(s);
    // A v6 socket connecting to a v4-mapped address reaches an IPv4 listener.
    int s4 = socket(AF_INET, SOCK_STREAM, 0);
    a4.sin_port = 0;
    CHECK(bind(s4, (void *)&a4, sizeof a4) == 0 && listen(s4, 2) == 0);
    l = sizeof a4;
    CHECK(getsockname(s4, (void *)&a4, &l) == 0);
    c = socket(AF_INET6, SOCK_STREAM, 0);
    a = a6("::ffff:127.0.0.1", ntohs(a4.sin_port));
    CHECK(connect(c, (void *)&a, sizeof a) == 0);
    struct sockaddr_in p4;
    l = sizeof p4;
    x = accept(s4, (void *)&p4, &l);
    CHECK(x >= 0 && p4.sin_family == AF_INET && p4.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    echo(c, x);
    close(c), close(x), close(s4);
    printf("dual-stack ok\n");

    // Errors: wrong family, foreign address, refused.
    s = socket(AF_INET6, SOCK_STREAM, 0);
    a4.sin_port = 0;
    CHECK(bind(s, (void *)&a4, sizeof a4) == -1);
    a = a6("2001:db8::1", 0);
    CHECK(bind(s, (void *)&a, sizeof a) == -1 && errno == EADDRNOTAVAIL);
    a = a6("::1", 1);
    CHECK(connect(s, (void *)&a, sizeof a) == -1 && errno == ECONNREFUSED);
    close(s);
    int v6only = -1;
    s = socket(AF_INET6, SOCK_STREAM, 0);
    l = sizeof v6only;
    CHECK(getsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, &l) == 0 && v6only == 0);
    close(s);

    // UDP over ::1.
    int u = socket(AF_INET6, SOCK_DGRAM, 0), v = socket(AF_INET6, SOCK_DGRAM, 0);
    a = a6("::1", 0);
    CHECK(bind(u, (void *)&a, sizeof a) == 0);
    l = sizeof a;
    CHECK(getsockname(u, (void *)&a, &l) == 0);
    CHECK(sendto(v, "dgram6", 6, 0, (void *)&a, sizeof a) == 6);
    char buf[16];
    l = sizeof p;
    CHECK(recvfrom(u, buf, sizeof buf, 0, (void *)&p, &l) == 6 && !memcmp(buf, "dgram6", 6));
    CHECK(l == sizeof p && !strcmp(str6(&p), "::1"));
    CHECK(sendto(u, "back", 4, 0, (void *)&p, l) == 4 && recv(v, buf, sizeof buf, 0) == 4);
    close(u), close(v);
    printf("udp6 ok\n");
    printf("TEST PASS inet6\n");
    return 0;
}
