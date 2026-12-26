// IPv6 multicast: who hears what a socket of this host sends to a group.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/ipv6.h>
#include <net/if.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#ifndef IPV6_MULTICAST_ALL
#define IPV6_MULTICAST_ALL 29
#endif

static const char *name(int e) { return e ? strerrorname_np(e) : "0"; }
static const char *err(long r) { return r < 0 ? name(errno) : "ok"; }
static int eth, lo;
static char big[70000];
static int opt(int s, int n, int v) { return setsockopt(s, IPPROTO_IPV6, n, &v, sizeof v); }
static struct sockaddr_in6 at(const char *ip, int port, int scope) {
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons(port), .sin6_scope_id = scope};
    inet_pton(AF_INET6, ip, &a.sin6_addr);
    return a;
}
static int join(int s, const char *ip, int dev, int in) {
    struct ipv6_mreq m = {.ipv6mr_interface = dev};
    inet_pton(AF_INET6, ip, &m.ipv6mr_multiaddr);
    return setsockopt(s, IPPROTO_IPV6, in ? IPV6_JOIN_GROUP : IPV6_LEAVE_GROUP, &m, sizeof m);
}
static int sock(const char *ip, int port, int scope) {
    int s = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK, 0), one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in6 a = at(ip, port, scope);
    if (port && bind(s, (void *)&a, sizeof a))
        printf(" bind %s", err(-1));
    opt(s, IPV6_RECVPKTINFO, 1), opt(s, IPV6_RECVHOPLIMIT, 1), opt(s, IPV6_RECVTCLASS, 1);
    return s;
}
static const char *text(struct in6_addr *a) {
    static char t[4][60];
    static int i;
    char *p = t[i = (i + 1) % 4];
    if (IN6_IS_ADDR_LINKLOCAL(a))
        return "link-local"; // made of the device's own
    return inet_ntop(AF_INET6, a, p, 60);
}
// Sends as fast as it can: each is heard once at most, however often a full
// queue had it tried again.
static void flood(int kind, int flags) {
    int r = kind ? socket(AF_INET6, SOCK_RAW, 201) : sock("::", 900, 0), s = kind ? socket(AF_INET6, SOCK_RAW, 201) : sock("::", 0, 0);
    fcntl(s, F_SETFL, 0);
    join(r, "ff02::99", eth, 1);
    int last = -1, twice = 0, got = 0, n;
    struct sockaddr_in6 a = at("ff02::99", kind ? 0 : 900, eth);
    static int d[15000], b[15000];
    for (int i = 0; i < 1500; i++) {
        d[0] = i;
        while (sendto(s, d, kind ? 1400 : sizeof d, flags, (void *)&a, sizeof a) < 0)
            if (errno != EAGAIN && errno != ENOBUFS) {
                printf("  send %s\n", err(-1));
                return;
            }
        while ((n = recv(r, b, sizeof b, MSG_DONTWAIT)) > 0)
            twice += b[0] <= last, last = b[0], got++;
    }
    printf("  %s%s: some heard %d, %d twice\n", kind ? "raw" : "udp", flags ? " without waiting" : "", got > 100, twice);
    close(r), close(s);
}
static void hear(const char *who, int s) {
    static char b[70000];
    char ctl[300];
    for (int k = 0; k < 3; k++) {
        struct sockaddr_in6 f = {0};
        struct iovec v = {b, sizeof b};
        struct msghdr m = {&f, sizeof f, &v, 1, ctl, sizeof ctl, 0};
        int n = recvmsg(s, &m, 0);
        if (n < 0) {
            if (!k)
                printf("    %s: %s\n", who, err(n));
            return;
        }
        printf("    %s: %d from %s scope %d", who, n, text(&f.sin6_addr), f.sin6_scope_id);
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c))
            if (c->cmsg_type == IPV6_PKTINFO) {
                struct in6_pktinfo *p = (void *)CMSG_DATA(c);
                printf(", to %s by %d", text(&p->ipi6_addr), p->ipi6_ifindex);
            } else
                printf(", %s %d", c->cmsg_type == IPV6_HOPLIMIT ? "hops" : "class", *(int *)CMSG_DATA(c));
        puts("");
    }
}
static void say(int s, const char *ip, int scope, int len) {
    struct sockaddr_in6 a = at(ip, 900, scope);
    int r = sendto(s, big, len, 0, (void *)&a, sizeof a);
    printf("  to %s scope %d, %d bytes: %s\n", ip, scope, len, err(r));
    usleep(30000);
}
int main(void) {
    int c = socket(AF_INET6, SOCK_DGRAM, 0), one = 1;
    eth = if_nametoindex("eth0"), lo = if_nametoindex("lo");
    struct ifreq e = {.ifr_name = "lo"};
    ioctl(c, SIOCGIFFLAGS, &e), e.ifr_flags |= IFF_UP, ioctl(c, SIOCSIFFLAGS, &e);
    int f = open("/proc/sys/net/ipv6/conf/eth0/accept_ra", O_WRONLY);
    (void)!write(f, "0", 1), close(f);
    f = open("/proc/sys/net/ipv6/conf/eth0/accept_dad", O_WRONLY);
    (void)!write(f, "0", 1), close(f);
    strcpy(e.ifr_name, "eth0");
    ioctl(c, SIOCGIFFLAGS, &e), e.ifr_flags |= IFF_UP;
    printf("eth0 up %s\n", err(ioctl(c, SIOCSIFFLAGS, &e)));
    struct in6_ifreq a6 = {.ifr6_prefixlen = 64, .ifr6_ifindex = eth};
    inet_pton(AF_INET6, "fd09::1", &a6.ifr6_addr);
    printf("address %s\n", err(ioctl(c, SIOCSIFADDR, &a6)));
    sleep(2);

    const char *groups[] = {"ff02::99", "ff01::99", "ff05::99", "ff0e::99", "ff02::1"};
    puts("groups");
    for (int g = 0; g < 5; g++) {
        int s = sock("::", 0, 0), all = sock("::", 900, 0), none = sock("::", 900, 0), only = sock("::", 900, 0), on = sock(groups[g], 900, eth), other = sock("::", 901, 0);
        printf("  join %s", err(join(all, groups[g], eth, 1)));
        printf(", %s", err(join(on, groups[g], eth, 1)));
        printf(", %s\n", err(join(other, groups[g], eth, 1)));
        opt(only, IPV6_MULTICAST_ALL, 0);
        for (int scope = 0; scope < 3; scope++) {
            say(s, groups[g], scope, 5);
            hear("joined", all), hear("not joined", none), hear("not all", only), hear("bound to it", on), hear("other port", other);
        }
        close(s), close(all), close(none), close(only), close(on), close(other);
    }
    puts("sender's options");
    int r = sock("::", 900, 0), r2 = sock("::", 900, 0), s = sock("::", 0, 0);
    join(r, "ff02::99", eth, 1), join(r2, "ff02::98", eth, 1);
    printf("  if %s\n", err(opt(s, IPV6_MULTICAST_IF, eth)));
    say(s, "ff02::99", 0, 5), hear("got", r), hear("another group's", r2);
    printf("  hops 7 %s, class %s\n", err(opt(s, IPV6_MULTICAST_HOPS, 7)), err(opt(s, IPV6_TCLASS, 0x28)));
    opt(s, IPV6_UNICAST_HOPS, 9);
    say(s, "ff02::99", 0, 5), hear("got", r);
    opt(s, IPV6_MULTICAST_HOPS, 0);
    say(s, "ff02::99", 0, 5), hear("hops 0", r);
    opt(s, IPV6_MULTICAST_HOPS, -1);
    opt(s, IPV6_MULTICAST_LOOP, 0);
    say(s, "ff02::99", 0, 5), hear("no loop", r);
    opt(s, IPV6_MULTICAST_LOOP, 1);
    opt(r, IPV6_MULTICAST_LOOP, 0);
    say(s, "ff02::99", 0, 5), hear("receiver without loop", r);
    say(s, "ff02::99", 0, 0), hear("empty", r);
    say(s, "ff02::99", 0, 1452), hear("full", r);
    say(s, "ff02::99", 0, 1453), hear("in fragments", r);
    say(s, "ff02::99", 0, 20000), hear("in many", r);
    opt(s, IPV6_MTU_DISCOVER, 2);
    say(s, "ff02::99", 0, 1453), hear("whole", r);
    printf("  leave %s", err(join(r, "ff02::99", eth, 0)));
    printf(", again %s\n", err(join(r, "ff02::99", eth, 0)));
    say(s, "ff02::99", 0, 5), hear("left", r);
    close(s);

    puts("connected");
    join(r, "ff02::99", eth, 1);
    s = sock("::", 0, 0);
    struct sockaddr_in6 a = at("ff02::99", 900, eth), b;
    socklen_t n = sizeof b;
    printf("  connect %s", err(connect(s, (void *)&a, sizeof a)));
    printf(", name %s", err(getsockname(s, (void *)&b, &n)));
    printf(" %s scope %d", text(&b.sin6_addr), b.sin6_scope_id);
    n = sizeof b, getpeername(s, (void *)&b, &n);
    printf(", peer %s scope %d, send %s\n", text(&b.sin6_addr), b.sin6_scope_id, err(send(s, "hello", 5, 0)));
    usleep(30000), hear("got", r);
    // The receiver is connected: to the sender, and to another.
    n = sizeof b, getsockname(s, (void *)&b, &n);
    b.sin6_scope_id = eth;
    printf("  receiver connects %s", err(connect(r, (void *)&b, sizeof b)));
    printf(", send %s\n", err(send(s, "hello", 5, 0)));
    usleep(30000), hear("got", r);
    b.sin6_port = htons(1);
    printf("  receiver connects %s", err(connect(r, (void *)&b, sizeof b)));
    printf(", send %s\n", err(send(s, "hello", 5, 0)));
    usleep(30000), hear("got", r);
    close(s), close(r);

    puts("source");
    r = sock("::", 900, 0), join(r, "ff02::99", eth, 1), join(r, "ff0e::99", eth, 1);
    s = sock("fd09::1", 0, 0);
    a = at("fd09::1", 905, 0);
    printf("  bind %s\n", err(bind(s, (void *)&a, sizeof a)));
    say(s, "ff02::99", eth, 5), hear("got", r);
    say(s, "ff0e::99", 0, 5), hear("got", r);
    close(s);
    for (int i = 0; i < 3; i++) {
        s = sock("::", 0, 0);
        char ctl[CMSG_SPACE(sizeof(struct in6_pktinfo))] = {0};
        struct iovec v = {"hello", 5};
        a = at("ff02::99", 900, 0);
        struct msghdr m = {&a, sizeof a, &v, 1, ctl, sizeof ctl, 0};
        struct cmsghdr *h = CMSG_FIRSTHDR(&m);
        h->cmsg_level = IPPROTO_IPV6, h->cmsg_type = IPV6_PKTINFO, h->cmsg_len = CMSG_LEN(sizeof(struct in6_pktinfo));
        struct in6_pktinfo *p = (void *)CMSG_DATA(h);
        p->ipi6_ifindex = i == 1 ? lo : eth;
        if (i == 2)
            inet_pton(AF_INET6, "fd09::1", &p->ipi6_addr);
        printf("  by pktinfo %d%s: %s\n", p->ipi6_ifindex, i == 2 ? " with source" : "", err(sendmsg(s, &m, 0)));
        usleep(30000), hear("got", r);
        close(s);
    }
    s = sock("::", 0, 0);
    setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, "eth0", 4);
    say(s, "ff02::99", 0, 5), hear("got", r);
    say(s, "ff02::99", lo, 5), hear("got", r);
    close(s), close(r);

    puts("IPv4 groups");
    // An IPv6 socket hears of an IPv4 group.
    int c4 = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in in = {.sin_family = AF_INET, .sin_addr = {inet_addr("10.0.2.15")}};
    memcpy(&e.ifr_addr, &in, sizeof in), ioctl(c4, SIOCSIFADDR, &e);
    in.sin_addr.s_addr = inet_addr("255.255.255.0");
    memcpy(&e.ifr_netmask, &in, sizeof in), ioctl(c4, SIOCSIFNETMASK, &e);
    r = sock("::", 900, 0), r2 = sock("::", 900, 0);
    struct ip_mreqn mr = {{inet_addr("224.0.0.99")}, {0}, eth};
    printf("  join %s", err(setsockopt(r, 0, IP_ADD_MEMBERSHIP, &mr, sizeof mr)));
    opt(r2, IPV6_V6ONLY, 1);
    int s4 = socket(AF_INET, SOCK_DGRAM, 0);
    setsockopt(s4, 0, IP_MULTICAST_IF, &mr, sizeof mr);
    struct sockaddr_in g4 = {.sin_family = AF_INET, .sin_port = htons(900), .sin_addr = {inet_addr("224.0.0.99")}};
    printf(", send %s\n", err(sendto(s4, "hello", 5, 0, (void *)&g4, sizeof g4)));
    usleep(30000), hear("got", r), hear("another", r2);
    g4.sin_addr.s_addr = inet_addr("10.0.2.255");
    setsockopt(s4, SOL_SOCKET, SO_BROADCAST, &one, sizeof one);
    printf("  broadcast %s\n", err(sendto(s4, "hello", 5, 0, (void *)&g4, sizeof g4)));
    usleep(30000), hear("got", r), hear("another", r2);
    // It sends to one, too, by its own IPv4 options.
    int opts4[] = {IP_MULTICAST_TTL, IP_MULTICAST_LOOP, IP_MULTICAST_ALL};
    s = sock("::", 0, 0);
    for (int i = 0; i < 3; i++) {
        int v = -1;
        socklen_t n4 = sizeof v;
        printf("  option %d: %s", opts4[i], err(getsockopt(s, 0, opts4[i], &v, &n4)));
        printf(" %d\n", v);
    }
    printf("  if %s\n", err(setsockopt(s, 0, IP_MULTICAST_IF, &mr, sizeof mr)));
    say(s, "::ffff:224.0.0.99", 0, 5), hear("got", r), hear("another", r2);
    one = 1, setsockopt(r2, 0, IP_MULTICAST_ALL, &one, sizeof one);
    say(s, "::ffff:224.0.0.99", 0, 5), hear("got", r), hear("another, all", r2);
    opt(s, IPV6_V6ONLY, 1);
    int only = socket(AF_INET6, SOCK_DGRAM, 0);
    opt(only, IPV6_V6ONLY, 1);
    printf("  IPv6 only"), say(only, "::ffff:224.0.0.99", 0, 5), hear("got", r);
    close(only), close(s);
    close(r), close(r2), close(s4), close(c4);

    puts("on the wire");
    int p = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK, htons(ETH_P_ALL));
    s = sock("::", 0, 0);
    struct { const char *to; int hops, loop; } w[] = {{"ff02::99", -1, 1}, {"ff02::99", 0, 1}, {"ff02::99", 5, 0}, {"ff01::99", 1, 1}, {"ff0e::1234:5678", 9, 1}};
    for (int i = 0; i < 5; i++) {
        opt(s, IPV6_MULTICAST_HOPS, w[i].hops), opt(s, IPV6_MULTICAST_LOOP, w[i].loop);
        say(s, w[i].to, eth, 5);
        unsigned char b2[2000];
        struct sockaddr_ll l;
        socklen_t ln = sizeof l;
        int got;
        while ((got = recvfrom(p, b2, sizeof b2, 0, (void *)&l, &ln)) > 0) {
            if (l.sll_ifindex != eth || b2[12] != 0x86 || b2[20] != 17)
                continue;
            printf("    type %d, to %02x:%02x:%02x:%02x:%02x:%02x %s, hops %d, %d bytes\n", l.sll_pkttype, b2[0], b2[1], b2[2], b2[3], b2[4], b2[5], text((void *)(b2 + 38)), b2[21], got);
        }
    }
    // None goes out with a hop limit of 0, if this host hears it.
    r = sock("::", 900, 0), join(r, "ff02::99", eth, 1);
    opt(s, IPV6_MULTICAST_HOPS, 0);
    for (int on = 0; on < 2; on++) {
        opt(s, IPV6_MULTICAST_LOOP, on);
        say(s, "ff02::99", eth, 5), hear("got", r);
        unsigned char b2[2000];
        int out = 0, got;
        while ((got = recv(p, b2, sizeof b2, 0)) > 0)
            out += b2[12] == 0x86 && b2[20] == 17;
        printf("    loop %d: %d sent\n", on, out);
    }
    opt(s, IPV6_MULTICAST_HOPS, 9);
    close(p), close(r);
    // The hop limit of one message.
    r = sock("::", 900, 0), join(r, "ff02::99", eth, 1), opt(s, IPV6_MULTICAST_LOOP, 1);
    for (int h = -1; h < 4; h += 4) {
        char ctl[CMSG_SPACE(4)] = {0};
        struct iovec v = {"hello", 5};
        a = at("ff02::99", 900, eth);
        struct msghdr m = {&a, sizeof a, &v, 1, ctl, sizeof ctl, 0};
        struct cmsghdr *hd = CMSG_FIRSTHDR(&m);
        hd->cmsg_level = IPPROTO_IPV6, hd->cmsg_type = IPV6_HOPLIMIT, hd->cmsg_len = CMSG_LEN(4);
        *(int *)CMSG_DATA(hd) = h;
        printf("  hop limit %d: %s\n", h, err(sendmsg(s, &m, 0)));
        usleep(30000), hear("got", r);
    }
    close(s), close(r);
    puts("raw");
    // Echo requests to all nodes: the socket hears its own, and this host answers.
    r = socket(AF_INET6, SOCK_RAW | SOCK_NONBLOCK, IPPROTO_ICMPV6);
    struct icmp6_filter flt;
    ICMP6_FILTER_SETBLOCKALL(&flt);
    ICMP6_FILTER_SETPASS(128, &flt), ICMP6_FILTER_SETPASS(129, &flt);
    setsockopt(r, IPPROTO_ICMPV6, ICMP6_FILTER, &flt, sizeof flt);
    const char *to[] = {"ff02::1", "ff02::99", "ff02::99"};
    for (int i = 0; i < 3; i++) {
        if (i == 2)
            printf("  join %s\n", err(join(r, "ff02::99", eth, 1)));
        char echo[12] = {128};
        a = at(to[i], 0, eth);
        printf("  echo to %s: %s\n", to[i], err(sendto(r, echo, 12, 0, (void *)&a, sizeof a)));
        usleep(100000);
        char b2[100], ctl[200];
        struct sockaddr_in6 from;
        struct iovec v = {b2, sizeof b2};
        for (int k = 0; k < 4; k++) {
            struct msghdr m = {&from, sizeof from, &v, 1, ctl, sizeof ctl, 0};
            int got = recvmsg(r, &m, 0);
            if (got < 0)
                break;
            printf("    type %d from %s\n", (unsigned char)b2[0], text(&from.sin6_addr));
        }
    }
    // Loop and hop options, a second listener with and without membership.
    int r3 = socket(AF_INET6, SOCK_RAW | SOCK_NONBLOCK, 200), r4 = socket(AF_INET6, SOCK_RAW | SOCK_NONBLOCK, 200), r5 = socket(AF_INET6, SOCK_RAW | SOCK_NONBLOCK, 200);
    s = socket(AF_INET6, SOCK_RAW | SOCK_NONBLOCK, 200);
    for (int i = 0; i < 6; i++) {
        if (i == 1)
            printf("  join %s\n", err(join(r3, "ff02::55", eth, 1)));
        if (i == 2)
            printf("  not all %s\n", err(opt(r4, IPV6_MULTICAST_ALL, 0)));
        if (i == 3)
            printf("  hops %s\n", err(opt(s, IPV6_MULTICAST_HOPS, 6)));
        if (i == 4)
            printf("  no loop %s\n", err(opt(s, IPV6_MULTICAST_LOOP, 0)));
        if (i == 5) {
            opt(s, IPV6_MULTICAST_LOOP, 1);
            a = at("ff02::55", 0, eth);
            printf("  bind %s\n", err(bind(r5, (void *)&a, sizeof a)));
        }
        a = at("ff02::55", 0, i == 5 ? 0 : eth);
        printf("  protocol 200: %s\n", err(sendto(s, "hello", 5, 0, (void *)&a, sizeof a)));
        usleep(30000), hear("member", r3), hear("other", r4), hear("third", r5);
    }
    close(s), close(r3), close(r4), close(r5), close(r);
    puts("raw, bound");
    r = socket(AF_INET6, SOCK_RAW | SOCK_NONBLOCK, 200), r2 = socket(AF_INET6, SOCK_RAW | SOCK_NONBLOCK, 200), s = socket(AF_INET6, SOCK_RAW | SOCK_NONBLOCK, 200);
    a = at("fd09::1", 0, 0);
    printf("  bind %s", err(bind(r, (void *)&a, sizeof a)));
    a = at("ff02::56", 0, 0);
    printf(", group without scope %s", err(bind(r2, (void *)&a, sizeof a)));
    a = at("ff0e::56", 0, 0);
    printf(", wide group %s\n", err(bind(r2, (void *)&a, sizeof a)));
    join(s, "ff02::55", eth, 1);
    for (int i = 0; i < 3; i++) {
        if (i)
            printf("  %s %s\n", i == 1 ? "not all" : "join", err(i == 1 ? opt(r, IPV6_MULTICAST_ALL, 0) : join(r, "ff02::55", eth, 1)));
        a = at("ff02::55", 0, eth);
        printf("  send %s\n", err(sendto(s, "hello", 5, 0, (void *)&a, sizeof a)));
        usleep(30000), hear("bound", r), hear("to another group", r2);
    }
    int names[] = {IPV6_MULTICAST_IF, IPV6_MULTICAST_HOPS, IPV6_MULTICAST_LOOP, IPV6_MULTICAST_ALL};
    for (int i = 0; i < 4; i++) {
        int v = -1;
        n = sizeof v;
        printf("  option %d: %s", names[i], err(getsockopt(r, IPPROTO_IPV6, names[i], &v, &n)));
        printf(" %d, 300 %s\n", v, err(opt(r, names[i], 300)));
    }
    close(r), close(r2), close(s);
    puts("ping");
    f = open("/proc/sys/net/ipv4/ping_group_range", O_WRONLY);
    (void)!write(f, "0 100", 5), close(f);
    s = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK, IPPROTO_ICMPV6);
    opt(s, IPV6_RECVHOPLIMIT, 1);
    for (int i = 0; i < 4; i++) {
        if (i == 1)
            printf("  if %s\n", err(opt(s, IPV6_MULTICAST_IF, eth)));
        if (i == 2)
            printf("  no loop %s\n", err(opt(s, IPV6_MULTICAST_LOOP, 0)));
        if (i == 3)
            opt(s, IPV6_MULTICAST_LOOP, 1), printf("  join %s\n", err(join(s, "ff02::99", eth, 1)));
        char echo[12] = {128};
        a = at(i == 3 ? "ff02::99" : "ff02::1", 0, i ? 0 : eth);
        printf("  ping: %s\n", err(sendto(s, echo, 12, 0, (void *)&a, sizeof a)));
        usleep(100000), hear("got", s);
    }
    close(s);
    puts("flood");
    for (int i = 0; i < 4; i++)
        flood(i / 2, i & 1 ? MSG_DONTWAIT : 0);
    p = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK, htons(ETH_P_ALL));
    int room = 1 << 20;
    setsockopt(p, SOL_SOCKET, SO_RCVBUFFORCE, &room, sizeof room);
    r = sock("::", 900, 0), s = sock("::", 0, 0), join(r, "ff02::99", eth, 1);
    say(s, "ff02::99", eth, 65500), hear("got", r);
    unsigned char b3[2000];
    int frames = 0, bytes = 0, got3;
    while ((got3 = recv(p, b3, sizeof b3, 0)) > 0)
        if (b3[12] == 0x86 && b3[20] == 44 && b3[0] == 0x33)
            frames++, bytes += got3 - 62;
    printf("  %d fragments of %d bytes\n", frames, bytes);
    close(p), close(r), close(s);
    puts("TEST PASS mcv6");
}
