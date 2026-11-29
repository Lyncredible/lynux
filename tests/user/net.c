// Networking: socketpair, DNS (glibc resolver over UDP), TCP HTTP request.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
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

int main(int argc, char **argv) {
    t_socketpair();
    t_tcp(argc > 1 ? argv[1] : "example.com");
    printf("TEST PASS net\n");
    return 0;
}
