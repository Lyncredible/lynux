// Dual-stack sockets bound to one family sending to the other (issue #179):
// bound to a v4-mapped address, a native IPv6 peer is EAFNOSUPPORT
// (Linux ip6_dst_lookup_tail) for UDP sendto/connect and TCP connect.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static struct sockaddr_in6 a6(const char *ip, int port) {
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons(port)};
    inet_pton(AF_INET6, ip, &a.sin6_addr);
    return a;
}

static void show(const char *what, long r) {
    printf("%s: %ld %s\n", what, r, r < 0 ? strerrorname_np(errno) : "");
}

static int mapped(int type) {
    int s = socket(AF_INET6, type, 0);
    struct sockaddr_in6 b = a6("::ffff:127.0.0.1", 0);
    if (bind(s, (void *)&b, sizeof b))
        perror("bind mapped");
    return s;
}

int main(void) {
    struct sockaddr_in6 v6 = a6("::1", 47001), m4 = a6("::ffff:127.0.0.1", 47002);
    int r6 = socket(AF_INET6, SOCK_DGRAM, 0), r4 = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a4 = {.sin_family = AF_INET, .sin_port = htons(47002),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    bind(r6, (void *)&v6, sizeof v6);
    bind(r4, (void *)&a4, sizeof a4);

    int s = mapped(SOCK_DGRAM);
    show("udp mapped sendto v6", sendto(s, "x", 1, 0, (void *)&v6, sizeof v6));
    show("udp mapped sendto big v6", sendto(s, (char[3000]){0}, 3000, 0, (void *)&v6, sizeof v6));
    show("udp mapped sendto mapped", sendto(s, "y", 1, 0, (void *)&m4, sizeof m4));
    char c = 0;
    show("udp v4 recv", recv(r4, &c, 1, MSG_DONTWAIT));
    printf("got %c\n", c);
    show("udp mapped connect v6", connect(s, (void *)&v6, sizeof v6));
    show("udp mapped connect mapped", connect(s, (void *)&m4, sizeof m4));
    show("udp mapped send", send(s, "z", 1, 0));
    close(s);

    int l = socket(AF_INET6, SOCK_STREAM, 0);
    struct sockaddr_in6 lv6 = a6("::1", 47003);
    int on = 1;
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    bind(l, (void *)&lv6, sizeof lv6);
    listen(l, 4);
    int t = mapped(SOCK_STREAM);
    show("tcp mapped connect v6", connect(t, (void *)&lv6, sizeof lv6));
    close(t);

    // Native-bound to a mapped peer: Linux sends from 127.0.0.6; Lynux
    // refuses. Either way the kernel must survive it.
    int n = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 nb = a6("::1", 0);
    bind(n, (void *)&nb, sizeof nb);
    sendto(n, "w", 1, 0, (void *)&m4, sizeof m4);
    usleep(100000);
    printf("native to mapped: survived\n");
    printf("TEST PASS udp6mix\n");
    return 0;
}
