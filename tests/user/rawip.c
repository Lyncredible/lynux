// Raw IP sockets on loopback: creation and privilege, ICMP echo through a
// raw socket (the request and the kernel's reply both arrive, with the IP
// header), IP_HDRINCL, IPPROTO_RAW, protocol copies of UDP, ICMP_FILTER,
// addresses, errors, IPv6 raw ICMPv6.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#define ICMP_FILTER 1
struct icmp_filter { unsigned int data; };
#include <net/if.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static void lo_up(void) {
    struct ifreq ifr = {0};
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    strcpy(ifr.ifr_name, "lo");
    ioctl(s, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    ioctl(s, SIOCSIFFLAGS, &ifr);
    close(s);
}
static void res(const char *what, long r) {
    printf("%s: %ld %s\n", what, r, r < 0 ? strerrorname_np(errno) : "");
}
static unsigned short csum(const void *p, int n) {
    const unsigned char *b = p;
    unsigned s = 0;
    for (int i = 0; i + 1 < n; i += 2)
        s += b[i] << 8 | b[i + 1];
    if (n & 1)
        s += b[n - 1] << 8;
    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);
    return ~s;
}
static void settle(int s) {
    struct pollfd p = {s, POLLIN, 0};
    poll(&p, 1, 300);
}
// One IPv4 packet from `s`, described.
static int show4(int s, const char *what) {
    unsigned char b[2048];
    struct sockaddr_in a;
    socklen_t al = sizeof a;
    memset(&a, 0xee, sizeof a);
    memset(b, 0, sizeof b);
    settle(s);
    int n = recvfrom(s, b, sizeof b, MSG_DONTWAIT, (void *)&a, &al);
    if (n < 0) {
        printf("%s: none %s\n", what, strerrorname_np(errno));
        return n;
    }
    printf("%s: len %d namelen %u from %s port %d | v/ihl %02x totlen %d ttl %d proto %d csum-ok %d src %d.%d.%d.%d dst %d.%d.%d.%d | l4 %02x %02x\n",
           what, n, al, inet_ntoa(a.sin_addr), ntohs(a.sin_port), b[0], b[2] << 8 | b[3], b[8], b[9], csum(b, 20) == 0, b[12], b[13],
           b[14], b[15], b[16], b[17], b[18], b[19], b[20], b[21]);
    return n;
}
static void drain(int s) {
    char b[2048];
    settle(s);
    while (recv(s, b, sizeof b, MSG_DONTWAIT) >= 0)
        ;
}

int main(void) {
    printf("first\n");
    lo_up();
    res("proto 0", socket(AF_INET, SOCK_RAW, 0));
    int ic = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    res("icmp", ic >= 0 ? 0 : -1);
    int ty, pr;
    socklen_t l = 4;
    getsockopt(ic, SOL_SOCKET, SO_TYPE, &ty, &l);
    getsockopt(ic, SOL_SOCKET, SO_PROTOCOL, &pr, &l);
    printf("type %d protocol %d\n", ty, pr);
    struct sockaddr_in g;
    socklen_t gl = sizeof g;
    getsockname(ic, (void *)&g, &gl);
    printf("name %s port %d len %u\n", inet_ntoa(g.sin_addr), ntohs(g.sin_port), gl);
    int hi = -1;
    l = 4;
    getsockopt(ic, IPPROTO_IP, IP_HDRINCL, &hi, &l);
    printf("hdrincl %d\n", hi);
    struct sockaddr_in lo = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};

    // Echo request through the raw socket.
    unsigned char e[16] = {8, 0, 0, 0, 0x12, 0x34, 0, 1, 'r', 'a', 'w', '!', 0, 0, 0, 0};
    unsigned short k = csum(e, 12);
    e[2] = k >> 8;
    e[3] = k;
    res("send echo", sendto(ic, e, 12, 0, (void *)&lo, sizeof lo));
    show4(ic, "icmp 1");
    show4(ic, "icmp 2");
    show4(ic, "icmp 3");
    res("send no addr", send(ic, e, 12, 0));
    res("send short addr", sendto(ic, e, 12, 0, (void *)&lo, 4));
    struct sockaddr_in6 six = {.sin6_family = AF_INET6};
    res("send v6 addr", sendto(ic, e, 12, 0, (void *)&six, sizeof six));
    static char big[70000];
    res("send too big", sendto(ic, big, 65536, 0, (void *)&lo, sizeof lo));

    // ICMP_FILTER: block echo requests (type 8).
    struct icmp_filter f = {1 << 8};
    res("filter", setsockopt(ic, SOL_RAW, ICMP_FILTER, &f, sizeof f));
    struct icmp_filter fg;
    l = sizeof fg;
    res("get filter", getsockopt(ic, SOL_RAW, ICMP_FILTER, &fg, &l));
    printf("filter %x len %u\n", fg.data, l);
    sendto(ic, e, 12, 0, (void *)&lo, sizeof lo);
    show4(ic, "filtered 1");
    show4(ic, "filtered 2");
    int ud = socket(AF_INET, SOCK_DGRAM, 0);
    res("icmp filter on udp", setsockopt(ud, SOL_RAW, ICMP_FILTER, &f, sizeof f));

    // Connected raw socket: send() works, recv only from the peer.
    res("connect", connect(ic, (void *)&lo, sizeof lo));
    f.data = 0;
    setsockopt(ic, SOL_RAW, ICMP_FILTER, &f, sizeof f);
    res("send connected", send(ic, e, 12, 0));
    drain(ic);

    // A raw UDP socket gets copies of UDP datagrams.
    int ru = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
    int us = socket(AF_INET, SOCK_DGRAM, 0);
    bind(us, (void *)&lo, sizeof lo);
    struct sockaddr_in ua;
    socklen_t ual = sizeof ua;
    getsockname(us, (void *)&ua, &ual);
    struct sockaddr_in fixed = {.sin_family = AF_INET, .sin_port = htons(40000), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    bind(ud, (void *)&fixed, sizeof fixed);
    sendto(ud, "hello", 5, 0, (void *)&ua, sizeof ua);
    show4(ru, "udp copy");
    char ub[64];
    settle(us);
    printf("udp still delivered %zd\n", recv(us, ub, sizeof ub, MSG_DONTWAIT));

    // IP_HDRINCL: we write the header; the kernel fills length, id, checksum.
    int one = 1;
    res("set hdrincl", setsockopt(ru, IPPROTO_IP, IP_HDRINCL, &one, 4));
    unsigned char p[64] = {0};
    p[0] = 0x45;
    p[8] = 64;
    p[9] = 17;
    memcpy(p + 12, &lo.sin_addr, 4);
    memcpy(p + 16, &lo.sin_addr, 4);
    p[20] = 0x30;
    p[21] = 0x39;
    memcpy(p + 22, &ua.sin_port, 2);
    p[25] = 12;
    memcpy(p + 28, "incl", 4);
    res("send hdrincl", sendto(ru, p, 32, 0, (void *)&lo, sizeof lo));
    show4(ru, "hdrincl copy");
    memset(ub, 0, sizeof ub);
    settle(us);
    printf("udp from hdrincl %zd %.4s\n", recv(us, ub, sizeof ub, MSG_DONTWAIT), ub);
    res("send hdrincl short", sendto(ru, p, 10, 0, (void *)&lo, sizeof lo));

    // IPPROTO_RAW: send-only, header included.
    int rr = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    l = 4;
    getsockopt(rr, IPPROTO_IP, IP_HDRINCL, &hi, &l);
    printf("raw hdrincl %d\n", hi);
    res("send raw", sendto(rr, p, 32, 0, (void *)&lo, sizeof lo));
    memset(ub, 0, sizeof ub);
    settle(us);
    printf("udp from raw %zd %.4s\n", recv(us, ub, sizeof ub, MSG_DONTWAIT), ub);
    settle(rr);
    res("raw recv", recv(rr, ub, sizeof ub, MSG_DONTWAIT));
    drain(ru);

    // Bound raw socket: only packets to that address.
    int rb = socket(AF_INET, SOCK_RAW, 253);
    struct sockaddr_in b2 = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f000002)};
    res("bind", bind(rb, (void *)&b2, sizeof b2));
    gl = sizeof g;
    getsockname(rb, (void *)&g, &gl);
    printf("bound name %s port %d\n", inet_ntoa(g.sin_addr), ntohs(g.sin_port));
    struct sockaddr_in nl = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(0x0a0a0a0a)};
    res("bind nonlocal", bind(socket(AF_INET, SOCK_RAW, 253), (void *)&nl, sizeof nl));
    int s253 = socket(AF_INET, SOCK_RAW, 253);
    res("send 253 to .1", sendto(s253, "x", 1, 0, (void *)&lo, sizeof lo));
    show4(rb, "bound .2 gets .1");
    show4(s253, "unbound gets");

    // IPv6 raw ICMPv6: no IP header on receive; checksum by the kernel.
    int i6 = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    res("icmp6", i6 >= 0 ? 0 : -1);
    struct sockaddr_in6 l6 = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    unsigned char e6[12] = {128, 0, 0, 0, 0x12, 0x34, 0, 1, 's', 'i', 'x', '!'};
    res("send echo6", sendto(i6, e6, 12, 0, (void *)&l6, sizeof l6));
    for (int i = 0; i < 4; i++) {
        unsigned char b[256];
        struct sockaddr_in6 a6;
        socklen_t a6l = sizeof a6;
        settle(i6);
        int n = recvfrom(i6, b, sizeof b, MSG_DONTWAIT, (void *)&a6, &a6l);
        if (n < 0) {
            printf("icmp6 %d: none %s\n", i, strerrorname_np(errno));
            break;
        }
        // Not what the network says, such as a router.
        if (b[0] >= 133 && b[0] <= 136) {
            i--;
            continue;
        }
        char t[64];
        inet_ntop(AF_INET6, &a6.sin6_addr, t, sizeof t);
        printf("icmp6 %d: len %d namelen %u from %s port %d type %d code %d\n", i, n, a6l, t, ntohs(a6.sin6_port), b[0], b[1]);
    }
    int ck = -2;
    l = 4;
    res("get ipv6 checksum", getsockopt(i6, IPPROTO_IPV6, IPV6_CHECKSUM, &ck, &l));
    printf("ipv6 checksum %d\n", ck);
    int r6 = socket(AF_INET6, SOCK_RAW, 253);
    l = 4;
    getsockopt(r6, IPPROTO_IPV6, IPV6_CHECKSUM, &ck, &l);
    printf("253 checksum %d\n", ck);
    int two = 2;
    res("set checksum 2", setsockopt(r6, IPPROTO_IPV6, IPV6_CHECKSUM, &two, 4));
    int odd = 3;
    res("set checksum odd", setsockopt(r6, IPPROTO_IPV6, IPV6_CHECKSUM, &odd, 4));
    res("set icmp6 checksum", setsockopt(i6, IPPROTO_IPV6, IPV6_CHECKSUM, &two, 4));
    res("icmp6 hdrincl", setsockopt(i6, IPPROTO_IPV6, IP_HDRINCL, &one, 4));

    if (fork() == 0) {
        setuid(1000);
        res("unprivileged", socket(AF_INET, SOCK_RAW, IPPROTO_ICMP));
        res("unprivileged v6", socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6));
        _exit(0);
    }
    wait(NULL);
    printf("TEST PASS rawip\n");
    return 0;
}
