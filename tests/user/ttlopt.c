// IP_TTL and SO_KEEPALIVE act on packets: TTL seen by a raw socket on lo,
// keepalive probes after TCP_KEEPIDLE, options inherited by accept.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static struct sockaddr_in at(int port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return a;
}

// The TTL of the next packet the raw socket sees to/from `port`, or -1.
static int ttl_of(int raw, int port, int want_flags, int ms) {
    for (;;) {
        struct pollfd pf = {raw, POLLIN, 0};
        if (poll(&pf, 1, ms) != 1)
            return -1;
        unsigned char b[2048];
        long n = recv(raw, b, sizeof b, 0);
        int hl = (b[0] & 15) * 4;
        if (n < hl + 8 || (b[9] == IPPROTO_TCP && n < hl + 20))
            continue;
        int dport = b[hl + 2] << 8 | b[hl + 3];
        if (dport != port)
            continue;
        if (want_flags && b[9] == IPPROTO_TCP && (b[hl + 13] & want_flags) != want_flags)
            continue;
        return b[8];
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int one = 1;
    {
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        struct ifreq ifr = {0};
        strcpy(ifr.ifr_name, "lo");
        ioctl(s, SIOCGIFFLAGS, &ifr);
        ifr.ifr_flags |= IFF_UP;
        ioctl(s, SIOCSIFFLAGS, &ifr);
        close(s);
    }

    // UDP.
    int ru = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
    int r = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in ra = at(7100);
    bind(r, (void *)&ra, sizeof ra);
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    sendto(u, "a", 1, 0, (void *)&ra, sizeof ra);
    printf("udp default ttl %d\n", ttl_of(ru, 7100, 0, 1000));
    int t = 7;
    setsockopt(u, IPPROTO_IP, IP_TTL, &t, sizeof t);
    sendto(u, "b", 1, 0, (void *)&ra, sizeof ra);
    printf("udp ttl 7: %d\n", ttl_of(ru, 7100, 0, 1000));
    t = -1;
    setsockopt(u, IPPROTO_IP, IP_TTL, &t, sizeof t);
    sendto(u, "c", 1, 0, (void *)&ra, sizeof ra);
    printf("udp ttl reset: %d\n", ttl_of(ru, 7100, 0, 1000));
    close(u);
    close(r);
    close(ru);

    // IP_TTL on an AF_INET6 socket leaves native IPv6 packets at 64.
    {
        int pk = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IPV6));
        struct sockaddr_ll ll = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_IPV6),
                                 .sll_ifindex = if_nametoindex("lo")};
        bind(pk, (void *)&ll, sizeof ll);
        int r6 = socket(AF_INET6, SOCK_DGRAM, 0);
        struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_port = htons(7102), .sin6_addr = in6addr_loopback};
        bind(r6, (void *)&a6, sizeof a6);
        int u6 = socket(AF_INET6, SOCK_DGRAM, 0);
        int t9 = 9;
        printf("v6 IP_TTL 9: %d\n", setsockopt(u6, IPPROTO_IP, IP_TTL, &t9, sizeof t9));
        sendto(u6, "z", 1, 0, (void *)&a6, sizeof a6);
        int hops = -1;
        for (int k = 0; k < 8 && hops < 0; k++) {
            struct pollfd pf = {pk, POLLIN, 0};
            if (poll(&pf, 1, 1000) != 1)
                break;
            unsigned char b[256];
            long n = recv(pk, b, sizeof b, 0);
            if (n >= 48 && b[6] == IPPROTO_UDP && (b[42] << 8 | b[43]) == 7102)
                hops = b[7];
        }
        printf("v6 udp hop limit: %d\n", hops);
        close(u6);
        close(r6);
        close(pk);
    }

    // TCP: TTL on the SYN, and on the accepted side's segments (inherited
    // from the listener).
    int rt = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    int l = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in la = at(7101);
    bind(l, (void *)&la, sizeof la);
    t = 33;
    setsockopt(l, IPPROTO_IP, IP_TTL, &t, sizeof t);
    setsockopt(l, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
    int five = 5;
    setsockopt(l, IPPROTO_TCP, TCP_DEFER_ACCEPT, &five, sizeof five);
    listen(l, 4);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    t = 9;
    setsockopt(c, IPPROTO_IP, IP_TTL, &t, sizeof t);
    connect(c, (void *)&la, sizeof la);
    printf("tcp syn ttl 9: %d\n", ttl_of(rt, 7101, 0x02, 1000));
    int a = accept(l, NULL, NULL);
    int v = 0;
    socklen_t vl = sizeof v;
    getsockopt(a, IPPROTO_IP, IP_TTL, &v, &vl);
    int ka = 0;
    vl = sizeof ka;
    getsockopt(a, SOL_SOCKET, SO_KEEPALIVE, &ka, &vl);
    printf("accepted: ttl %d keepalive %d\n", v, ka);
    int da = 0;
    vl = sizeof da;
    getsockopt(a, IPPROTO_TCP, TCP_DEFER_ACCEPT, &da, &vl);
    printf("accepted: defer_accept %d\n", da);
    // Data from the accepted side goes to the client's port.
    struct sockaddr_in cn;
    socklen_t cl = sizeof cn;
    getsockname(c, (void *)&cn, &cl);
    write(a, "x", 1);
    printf("accepted data ttl: %d\n", ttl_of(rt, ntohs(cn.sin_port), 0x08, 1000));
    char ch;
    read(c, &ch, 1);

    // Keepalive: an idle connection probes after TCP_KEEPIDLE (1 s).
    int idle = 1;
    setsockopt(c, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof idle);
    setsockopt(c, IPPROTO_TCP, TCP_KEEPINTVL, &idle, sizeof idle);
    setsockopt(c, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
    while (ttl_of(rt, 7101, 0, 100) >= 0)
        ; // drain
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int got = ttl_of(rt, 7101, 0x10, 4000);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double dt = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9;
    printf("keepalive probe: %s within 3 s: %d\n", got >= 0 ? "seen" : "none", got >= 0 && dt < 3.0);
    // Off again: no more probes (after one interval, so a probe already
    // due may go).
    int zero = 0;
    setsockopt(c, SOL_SOCKET, SO_KEEPALIVE, &zero, sizeof zero);
    usleep(1500000);
    while (ttl_of(rt, 7101, 0, 100) >= 0)
        ;
    printf("keepalive off: %s\n", ttl_of(rt, 7101, 0, 2500) >= 0 ? "probe" : "quiet");
    close(a);
    close(c);
    close(l);
    close(rt);
    printf("TEST PASS ttlopt\n");
    return 0;
}
