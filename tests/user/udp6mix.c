// Dual-stack sockets bound to one family sending to the other (issue #179):
// bound to a v4-mapped address, a native IPv6 peer is EAFNOSUPPORT
// (Linux ip6_dst_lookup_tail) for UDP sendto/connect and TCP connect;
// bound to a native IPv6 address, a v4-mapped peer is ENETUNREACH.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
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

// lo starts down on Linux (the reference boots with no init scripts).
static void lo_up(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    ioctl(s, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    ioctl(s, SIOCSIFFLAGS, &ifr);
    close(s);
}

int main(void) {
    lo_up();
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

    // Native-bound to a mapped peer.
    int n = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 nb = a6("::1", 0);
    bind(n, (void *)&nb, sizeof nb);
    show("udp native sendto mapped", sendto(n, "w", 1, 0, (void *)&m4, sizeof m4));
    show("udp native connect mapped", connect(n, (void *)&m4, sizeof m4));
    int tn = socket(AF_INET6, SOCK_STREAM, 0);
    bind(tn, (void *)&nb, sizeof nb);
    struct sockaddr_in6 lm4 = a6("::ffff:127.0.0.1", 47004);
    show("tcp native connect mapped", connect(tn, (void *)&lm4, sizeof lm4));
    printf("TEST PASS udp6mix\n");
    return 0;
}
