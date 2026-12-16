// IPV6_UNICAST_HOPS: get/set rules, and the hop limit of the packets
// (seen by a packet socket on lo), UDP and TCP; IP_TTL leaves them alone.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int pk;

// The hop limit of the next IP packet of protocol `proto` to `port`.
static int hops_to(int proto, int port) {
    for (int k = 0; k < 16; k++) {
        struct pollfd pf = {pk, POLLIN, 0};
        if (poll(&pf, 1, 1000) != 1)
            return -1;
        unsigned char b[2048];
        long n = recv(pk, b, sizeof b, 0);
        if (n >= 24 && b[0] == 0x45 && b[9] == proto && (b[22] << 8 | b[23]) == port)
            return b[8];
        if (n >= 44 && b[0] >> 4 == 6 && b[6] == proto && (b[42] << 8 | b[43]) == port)
            return b[7];
    }
    return -1;
}

static const char *set(int fd, int lvl, int name, int v) {
    return setsockopt(fd, lvl, name, &v, sizeof v) ? strerrorname_np(errno) : "ok";
}

static int get(int fd, int lvl, int name) {
    int v = -999;
    socklen_t l = sizeof v;
    if (getsockopt(fd, lvl, name, &v, &l))
        return -errno;
    return v;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    {
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        struct ifreq ifr = {0};
        strcpy(ifr.ifr_name, "lo");
        ioctl(s, SIOCGIFFLAGS, &ifr);
        ifr.ifr_flags |= IFF_UP;
        ioctl(s, SIOCSIFFLAGS, &ifr);
        close(s);
    }
    pk = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IPV6));
    struct sockaddr_ll ll = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_IPV6),
                             .sll_ifindex = if_nametoindex("lo")};
    bind(pk, (void *)&ll, sizeof ll);

    int u = socket(AF_INET6, SOCK_DGRAM, 0);
    printf("default: %d\n", get(u, IPPROTO_IPV6, IPV6_UNICAST_HOPS));
    { const char *e = set(u, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 5); printf("set 5: %s now %d\n", e, get(u, IPPROTO_IPV6, IPV6_UNICAST_HOPS)); }
    { const char *e = set(u, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 256); printf("set 256: %s now %d\n", e, get(u, IPPROTO_IPV6, IPV6_UNICAST_HOPS)); }
    { const char *e = set(u, IPPROTO_IPV6, IPV6_UNICAST_HOPS, -2); printf("set -2: %s now %d\n", e, get(u, IPPROTO_IPV6, IPV6_UNICAST_HOPS)); }
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons(7300), .sin6_addr = in6addr_loopback};
    int r = socket(AF_INET6, SOCK_DGRAM, 0);
    bind(r, (void *)&a, sizeof a);
    sendto(u, "a", 1, 0, (void *)&a, sizeof a);
    printf("udp hops 5: %d\n", hops_to(IPPROTO_UDP, 7300));
    { const char *e = set(u, IPPROTO_IPV6, IPV6_UNICAST_HOPS, -1); printf("set -1: %s now %d\n", e, get(u, IPPROTO_IPV6, IPV6_UNICAST_HOPS)); }
    sendto(u, "b", 1, 0, (void *)&a, sizeof a);
    printf("udp hops reset: %d\n", hops_to(IPPROTO_UDP, 7300));
    close(u);
    close(r);

    int v4 = socket(AF_INET, SOCK_DGRAM, 0);
    printf("v4 socket set: %s\n", set(v4, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 5));
    printf("v4 socket get: %d\n", get(v4, IPPROTO_IPV6, IPV6_UNICAST_HOPS));
    close(v4);

    // TCP: the SYN, and the accepted side (inherits the listener's).
    int one = 1, l = socket(AF_INET6, SOCK_STREAM, 0);
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in6 la = {.sin6_family = AF_INET6, .sin6_port = htons(7301), .sin6_addr = in6addr_loopback};
    bind(l, (void *)&la, sizeof la);
    set(l, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 40);
    listen(l, 2);
    int c = socket(AF_INET6, SOCK_STREAM, 0);
    set(c, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 7);
    connect(c, (void *)&la, sizeof la);
    printf("tcp syn hops 7: %d\n", hops_to(IPPROTO_TCP, 7301));
    int s = accept(l, NULL, NULL);
    printf("accepted get: %d\n", get(s, IPPROTO_IPV6, IPV6_UNICAST_HOPS));
    struct sockaddr_in6 cn;
    socklen_t cl = sizeof cn;
    getsockname(c, (void *)&cn, &cl);
    while (hops_to(0xff, 0) >= 0)
        ; // drain
    write(s, "x", 1);
    printf("accepted data hops: %d\n", hops_to(IPPROTO_TCP, ntohs(cn.sin6_port)));
    close(s);
    close(c);
    close(l);
    close(pk);
    pk = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP));
    ll.sll_protocol = htons(ETH_P_IP);
    bind(pk, (void *)&ll, sizeof ll);
    inet_pton(AF_INET6, "::ffff:127.0.0.1", &a.sin6_addr);
    a.sin6_port = htons(7302);
    u = socket(AF_INET6, SOCK_DGRAM, 0);
    set(u, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 5);
    sendto(u, "a", 1, 0, (void *)&a, sizeof a);
    printf("mapped udp default: %d\n", hops_to(IPPROTO_UDP, 7302));
    close(u);

    l = socket(AF_INET6, SOCK_STREAM, 0);
    set(l, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 40);
    set(l, IPPROTO_IP, IP_TTL, 42);
    if (bind(l, (void *)&a, sizeof a) || listen(l, 2))
        return 1;
    c = socket(AF_INET6, SOCK_STREAM, 0);
    set(c, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 7);
    set(c, IPPROTO_IP, IP_TTL, 21);
    if (connect(c, (void *)&a, sizeof a))
        return 1;
    printf("mapped syn: %d\n", hops_to(IPPROTO_TCP, 7302));
    s = accept(l, NULL, NULL);
    getsockname(c, (void *)&cn, &cl);
    printf("mapped synack: %d\n", hops_to(IPPROTO_TCP, ntohs(cn.sin6_port)));
    while (hops_to(0xff, 0) >= 0)
        ;
    set(s, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 9);
    write(s, "x", 1);
    printf("mapped accepted: %d\n", hops_to(IPPROTO_TCP, ntohs(cn.sin6_port)));
    close(s);
    close(c);
    close(l);
    printf("TEST PASS v6hops\n");
    return 0;
}
