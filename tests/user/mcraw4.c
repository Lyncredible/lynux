// IPv4 groups and broadcasts on raw and ping sockets.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }
static int eth, lo, p;
static int opt(int s, int n, int v) { return setsockopt(s, 0, n, &v, sizeof v); }
static int group(int s, int n, const char *g, int dev) {
    struct ip_mreqn m = {{inet_addr(g)}, {0}, dev};
    return setsockopt(s, 0, n, &m, sizeof m);
}
static int make(int type, int proto) {
    int s = socket(AF_INET, type | SOCK_NONBLOCK, proto);
    opt(s, IP_PKTINFO, 1), opt(s, IP_RECVTTL, 1);
    return s;
}
static void hear(const char *who, int s) {
    unsigned char b[300], ctl[200];
    for (int k = 0; k < 4; k++) {
        struct sockaddr_in f = {0};
        struct iovec v = {b, sizeof b};
        struct msghdr m = {&f, sizeof f, &v, 1, ctl, sizeof ctl, 0};
        int n = recvmsg(s, &m, 0);
        if (n < 0) {
            if (!k)
                printf("    %s: %s\n", who, err(n));
            return;
        }
        printf("    %s: %d from %s", who, n, inet_ntoa(f.sin_addr));
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c))
            if (c->cmsg_type == IP_PKTINFO) {
                struct in_pktinfo *i = (void *)CMSG_DATA(c);
                printf(", to %s", inet_ntoa(i->ipi_addr));
                printf(" by %d, ours %s", i->ipi_ifindex, inet_ntoa(i->ipi_spec_dst));
            } else
                printf(", ttl %d", *(int *)CMSG_DATA(c));
        puts("");
    }
}
static int say(int s, const char *ip, const void *d, int len) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr = {inet_addr(ip)}};
    int r = sendto(s, d, len, 0, (void *)&a, sizeof a);
    printf("  to %s: %s\n", ip, err(r));
    usleep(50000);
    return r;
}
static void wire(void) {
    unsigned char b[2000];
    struct sockaddr_ll l;
    socklen_t n = sizeof l;
    while (recvfrom(p, b, sizeof b, 0, (void *)&l, &n) > 0)
        if (b[12] == 8 && b[13] == 0 && b[23] != 2 && l.sll_pkttype == PACKET_OUTGOING)
            printf("    on %s to %02x:%02x:%02x:%02x:%02x:%02x, protocol %d, ttl %d\n", l.sll_ifindex == lo ? "lo" : "eth0", b[0], b[1], b[2], b[3], b[4], b[5], b[23], b[22]);
}
int main(void) {
    int c = socket(AF_INET, SOCK_DGRAM, 0), one = 1;
    eth = if_nametoindex("eth0"), lo = if_nametoindex("lo");
    struct ifreq e = {.ifr_name = "lo"};
    ioctl(c, SIOCGIFFLAGS, &e), e.ifr_flags |= IFF_UP, ioctl(c, SIOCSIFFLAGS, &e);
    strcpy(e.ifr_name, "eth0");
    struct sockaddr_in in = {.sin_family = AF_INET, .sin_addr = {inet_addr("10.0.2.15")}};
    memcpy(&e.ifr_addr, &in, sizeof in), ioctl(c, SIOCSIFADDR, &e);
    in.sin_addr.s_addr = inet_addr("255.255.255.0");
    memcpy(&e.ifr_netmask, &in, sizeof in), ioctl(c, SIOCSIFNETMASK, &e);
    ioctl(c, SIOCGIFFLAGS, &e), e.ifr_flags |= IFF_UP, ioctl(c, SIOCSIFFLAGS, &e);
    int f = open("/proc/sys/net/ipv4/ping_group_range", O_WRONLY);
    (void)!write(f, "0 100", 5), close(f);
    f = open("/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts", O_WRONLY);
    (void)!write(f, "0", 1), close(f);
    struct rtentry rt = {.rt_flags = RTF_UP};
    rt.rt_dst.sa_family = rt.rt_genmask.sa_family = AF_INET;
    ioctl(c, SIOCDELRT, &rt);
    sleep(1);
    p = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK, htons(ETH_P_ALL));

    puts("options");
    int names[] = {IP_MULTICAST_IF, IP_MULTICAST_TTL, IP_MULTICAST_LOOP, IP_MULTICAST_ALL};
    for (int k = 0; k < 2; k++) {
        int s = k ? make(SOCK_DGRAM, IPPROTO_ICMP) : make(SOCK_RAW, 200);
        for (int i = 0; i < 4; i++) {
            int v = -1;
            socklen_t n = sizeof v;
            printf("  %s %d: %s", k ? "ping" : "raw", names[i], err(getsockopt(s, 0, names[i], &v, &n)));
            printf(" %d, 300 %s, 0 %s\n", v, err(opt(s, names[i], 300)), err(opt(s, names[i], 0)));
        }
        printf("  join %s", err(group(s, IP_ADD_MEMBERSHIP, "224.0.0.99", eth)));
        printf(", again %s", err(group(s, IP_ADD_MEMBERSHIP, "224.0.0.99", eth)));
        printf(", leave %s", err(group(s, IP_DROP_MEMBERSHIP, "224.0.0.99", eth)));
        printf(", again %s\n", err(group(s, IP_DROP_MEMBERSHIP, "224.0.0.99", eth)));
        close(s);
    }
    puts("raw");
    int r = make(SOCK_RAW, 200), r2 = make(SOCK_RAW, 200), r3 = make(SOCK_RAW, 200), r4 = make(SOCK_RAW, 200), s = make(SOCK_RAW, 200);
    in.sin_addr.s_addr = inet_addr("10.0.2.15");
    printf("  bind %s", err(bind(r3, (void *)&in, sizeof in)));
    in.sin_addr.s_addr = inet_addr("224.0.0.99");
    printf(", to the group %s\n", err(bind(r4, (void *)&in, sizeof in)));
    opt(s, IP_TTL, 33);
    for (int i = 0; i < 9; i++) {
        const char *to = i == 7 ? "10.0.2.255" : i == 8 ? "224.0.0.1" : "224.0.0.99";
        if (i == 0)
            say(s, to, "hello", 5);
        if (i == 1)
            printf("  if %s\n", err(group(s, IP_MULTICAST_IF, "0.0.0.0", eth)));
        if (i == 2)
            printf("  join %s\n", err(group(r, IP_ADD_MEMBERSHIP, "224.0.0.99", eth)));
        if (i == 3)
            printf("  not all %s\n", err(opt(r2, IP_MULTICAST_ALL, 0)));
        if (i == 4)
            printf("  ttl %s\n", err(opt(s, IP_MULTICAST_TTL, 5)));
        if (i == 5)
            printf("  ttl 0 %s\n", err(opt(s, IP_MULTICAST_TTL, 0)));
        if (i == 6)
            opt(s, IP_MULTICAST_TTL, 1), printf("  no loop %s\n", err(opt(s, IP_MULTICAST_LOOP, 0)));
        if (i == 7)
            opt(s, IP_MULTICAST_LOOP, 1), setsockopt(s, SOL_SOCKET, SO_BROADCAST, &one, sizeof one);
        if (i)
            say(s, to, "hello", 5);
        hear("member", r), hear("not all", r2), hear("bound", r3), hear("bound to it", r4), wire();
    }
    printf("  leave %s\n", err(group(r, IP_DROP_MEMBERSHIP, "224.0.0.99", eth)));
    say(s, "224.0.0.99", "hello", 5), hear("left", r), wire();
    printf("  if lo %s, join %s\n", err(group(s, IP_MULTICAST_IF, "0.0.0.0", lo)), err(group(r, IP_ADD_MEMBERSHIP, "224.0.0.99", lo)));
    say(s, "224.0.0.99", "hello", 5), hear("member", r), hear("not all", r2), wire();
    close(r), close(r2), close(r3), close(r4), close(s);
    puts("ping");
    s = make(SOCK_DGRAM, IPPROTO_ICMP), r = make(SOCK_RAW, IPPROTO_ICMP);
    group(r, IP_ADD_MEMBERSHIP, "224.0.0.99", eth);
    char echo[12] = {8};
    for (int i = 0; i < 6; i++) {
        if (i == 1)
            printf("  if %s\n", err(group(s, IP_MULTICAST_IF, "0.0.0.0", eth)));
        if (i == 2)
            opt(s, IP_MULTICAST_TTL, 7);
        if (i == 3)
            opt(s, IP_MULTICAST_LOOP, 0);
        if (i == 4)
            opt(s, IP_MULTICAST_LOOP, 1);
        if (i == 5)
            setsockopt(s, SOL_SOCKET, SO_BROADCAST, &one, sizeof one);
        say(s, i < 4 ? "224.0.0.99" : "10.0.2.255", echo, 12), hear("ping", s), hear("raw", r), wire();
    }
    puts("connected");
    for (int k = 0; k < 2; k++) {
        int q = k ? make(SOCK_DGRAM, IPPROTO_ICMP) : make(SOCK_RAW, 200);
        struct sockaddr_in g = {.sin_family = AF_INET, .sin_addr = {inet_addr("224.0.0.99")}}, me = {0};
        socklen_t n = sizeof me;
        printf("  %s: %s", k ? "ping" : "raw", err(connect(q, (void *)&g, sizeof g)));
        struct in_addr via = {inet_addr("10.0.2.15")};
        if (k)
            setsockopt(q, 0, IP_MULTICAST_IF, &via, sizeof via);
        else
            group(q, IP_MULTICAST_IF, "0.0.0.0", eth);
        printf(", with an interface %s", err(connect(q, (void *)&g, sizeof g)));
        getsockname(q, (void *)&me, &n);
        printf(", from %s, sent %s\n", inet_ntoa(me.sin_addr), err(send(q, echo, 12, 0)));
        close(q);
    }
    usleep(50000), wire();
    // Not joined, TTL 0: still goes out.
    r = make(SOCK_RAW, 200), group(r, IP_MULTICAST_IF, "0.0.0.0", eth), opt(r, IP_MULTICAST_TTL, 0);
    say(r, "224.0.0.97", "hello", 5), wire(), close(r);
    r = make(SOCK_DGRAM, 0), group(r, IP_MULTICAST_IF, "0.0.0.0", eth), opt(r, IP_MULTICAST_TTL, 0);
    in.sin_addr.s_addr = inet_addr("224.0.0.97"), in.sin_port = htons(900);
    printf("  UDP: %s\n", err(sendto(r, "hello", 5, 0, (void *)&in, sizeof in)));
    usleep(50000), wire(), close(r);
    puts("answers");
    // Too short for its header: an echo request by what is there.
    struct sockaddr_ll sl = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_IP), .sll_ifindex = lo};
    unsigned char tiny[24] = {[12] = 8, 0, 0x41, 0, 0, 0, 8, 0, 0, 0, 64, 1};
    for (int n = 14; n <= 24; n += 5)
        printf("  %d bytes on lo: %s\n", n, err(sendto(p, tiny, n, 0, (void *)&sl, sizeof sl)));
    usleep(50000);
    // Who answers what is set.
    const char *keys[] = {"ipv4/icmp_echo_ignore_broadcasts", "ipv4/icmp_echo_ignore_all", "ipv6/icmp/echo_ignore_multicast", "ipv6/icmp/echo_ignore_all"};
    const char *who[] = {"10.0.2.255", "224.0.0.99", "10.0.2.15", "ff02::1", "::1"};
    int s6 = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK, IPPROTO_ICMPV6);
    char echo6[12] = {128};
    for (int k = 0; k < 4; k++) {
        char path[100];
        sprintf(path, "/proc/sys/net/%s", keys[k]);
        f = open(path, O_RDWR), (void)!write(f, "1", 1);
        printf("  %s:", keys[k]);
        for (int i = 0; i < 5; i++) {
            struct sockaddr_in a4 = {.sin_family = AF_INET};
            struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_scope_id = i == 3 ? eth : 0};
            inet_pton(AF_INET, who[i], &a4.sin_addr), inet_pton(AF_INET6, who[i], &a6.sin6_addr);
            int six = i > 2, n = six ? sendto(s6, echo6, 12, 0, (void *)&a6, sizeof a6) : sendto(s, echo, 12, 0, (void *)&a4, sizeof a4);
            if (n < 0)
                printf(" %s", err(n));
            usleep(50000);
            char b[100];
            printf(" %s %s", who[i], recv(six ? s6 : s, b, sizeof b, 0) > 0 ? "yes" : "no");
        }
        puts("");
        (void)!pwrite(f, "0", 1, 0), close(f);
    }
    puts("TEST PASS mcraw4");
}
