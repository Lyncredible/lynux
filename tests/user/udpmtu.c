// Datagrams longer than a link takes: IP_MTU_DISCOVER, IPV6_DONTFRAG, IP_MTU,
// and the error queue's word on them.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/errqueue.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static const char *name(int e) { return e ? strerrorname_np(e) : "0"; }
static const char *err(long r) { return r < 0 ? name(errno) : "ok"; }
static int v6;
static char big[70000];
enum { UDP, PING, RAW };
static const char *kinds[] = {"udp", "ping", "raw"};

static int opt(int s, int l, int n, int v) { return setsockopt(s, l, n, &v, sizeof v); }
static void get(int s, int l, int n, const char *w) {
    int v = -1;
    socklen_t z = sizeof v;
    int r = getsockopt(s, l, n, &v, &z);
    printf("  %s %s", w, err(r));
    printf(" %d\n", v);
}
static int soerr(int s) {
    int e = -1;
    socklen_t n = sizeof e;
    getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &n);
    return e;
}
static int ev(int s) {
    struct pollfd p = {s, POLLIN | POLLOUT | POLLPRI, 0};
    poll(&p, 1, 0);
    return p.revents;
}
static socklen_t addr(struct sockaddr_storage *a, int port) {
    memset(a, 0, sizeof *a);
    if (v6) {
        struct sockaddr_in6 *b = (void *)a;
        b->sin6_family = AF_INET6, b->sin6_port = htons(port), b->sin6_addr.s6_addr[15] = 1;
        return sizeof *b;
    }
    struct sockaddr_in *b = (void *)a;
    b->sin_family = AF_INET, b->sin_port = htons(port), b->sin_addr.s_addr = htonl(0x7f000001);
    return sizeof *b;
}
static void queue(int s) {
    char data[300], ctl[512];
    struct sockaddr_storage from;
    memset(&from, 0, sizeof from);
    struct iovec v = {data, sizeof data};
    struct msghdr m = {&from, sizeof from, &v, 1, ctl, sizeof ctl, 0};
    int n = recvmsg(s, &m, MSG_ERRQUEUE | MSG_DONTWAIT);
    printf("    queue %d %s", n, err(n));
    if (n < 0) {
        puts("");
        return;
    }
    printf(" flags %x name %d port %d", m.msg_flags, m.msg_namelen, ntohs(((struct sockaddr_in *)&from)->sin_port));
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        struct sock_extended_err *e = (void *)CMSG_DATA(c);
        printf(" cmsg %d/%d len %zu: %s origin %d %d/%d info %u from family %d", c->cmsg_level, c->cmsg_type, c->cmsg_len, name(e->ee_errno), e->ee_origin, e->ee_type, e->ee_code, e->ee_info, SO_EE_OFFENDER(e)->sa_family);
    }
    puts("");
}
static int make(int kind, int conn, int port) {
    int f = v6 ? AF_INET6 : AF_INET;
    int s = kind == UDP ? socket(f, SOCK_DGRAM, 0) : kind == PING ? socket(f, SOCK_DGRAM, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP) : socket(f, SOCK_RAW, 253);
    struct sockaddr_storage a;
    socklen_t n = addr(&a, port);
    if (conn && connect(s, (void *)&a, n))
        printf("  connect %s\n", err(-1));
    opt(s, SOL_SOCKET, SO_SNDBUF, 200000);
    opt(s, SOL_SOCKET, SO_RCVBUFFORCE, 4 << 20); // it may hear itself
    fcntl(s, F_SETFL, O_NONBLOCK);
    return s;
}
static void sizes(int kind, int discover, int dontfrag, int recverr, int mtu, int conn, int port) {
    int s = make(kind, conn, port), l = v6 ? 41 : 0;
    if (opt(s, l, v6 ? 23 : 10, discover))
        printf("  discover %s\n", err(-1));
    if (dontfrag && opt(s, 41, 62, 1))
        printf("  dontfrag %s\n", err(-1));
    if (recverr)
        opt(s, l, v6 ? 25 : 11, 1);
    int head = (v6 ? 40 : 20) + (kind == UDP ? 8 : 0);
    int n[] = {mtu - head, mtu - head + 1, 3000, 65508, 65520, 65530, 65536};
    memset(big, 0, 16), big[0] = v6 ? 128 : 8;
    struct sockaddr_storage a;
    socklen_t z = addr(&a, kind == RAW && v6 ? 0 : port);
    for (int i = 0; i < 7; i++) {
        if (i == 5 && v6 && kind == RAW)
            continue;
        int r = conn ? send(s, big, n[i], 0) : sendto(s, big, n[i], 0, (void *)&a, z);
        printf("  %d: %s", n[i], err(r));
        usleep(2000);
        printf(", poll %x", ev(s) & ~POLLIN);
        printf(", error %s\n", name(soerr(s)));
        if (recverr)
            queue(s);
    }
    close(s);
}
// With a control message, and to a group and the broadcast address.
static void others(void) {
    int s = make(UDP, 0, 0);
    struct sockaddr_storage a;
    struct iovec v = {big, 3000};
    char ctl[CMSG_SPACE(4)] = {0};
    struct msghdr m = {&a, addr(&a, 7777), &v, 1, ctl, sizeof ctl, 0};
    if (v6) {
        for (int on = 0; on < 2; on++) {
            opt(s, 41, 62, !on);
            struct cmsghdr *c = CMSG_FIRSTHDR(&m);
            c->cmsg_level = 41, c->cmsg_type = 62, c->cmsg_len = CMSG_LEN(4);
            *(int *)CMSG_DATA(c) = on;
            printf("  message says %d: %s\n", on, err(sendmsg(s, &m, 0)));
        }
    } else {
        opt(s, SOL_SOCKET, SO_BROADCAST, 1);
        for (int i = 0; i < 2; i++) {
            ((struct sockaddr_in *)&a)->sin_addr.s_addr = inet_addr(i ? "127.255.255.255" : "224.0.0.1");
            struct in_addr lo = {htonl(0x7f000001)};
            setsockopt(s, 0, IP_MULTICAST_IF, &lo, 4);
            opt(s, 0, 10, 2);
            printf("  %s: %s", i ? "broadcast" : "group", err(sendto(s, big, 1472, 0, (void *)&a, sizeof(struct sockaddr_in))));
            printf(", %s", err(sendto(s, big, 1473, 0, (void *)&a, sizeof(struct sockaddr_in))));
            opt(s, 0, 10, 0);
            printf(", may be cut %s\n", err(sendto(s, big, 1473, 0, (void *)&a, sizeof(struct sockaddr_in))));
        }
    }
    close(s);
}
// By a device that isn't the route's; lo still has its own MTU.
static void devices(void) {
    int sizes[] = {1472, 1473, 3000, 65507, 65508};
    const char *to[] = {"224.0.0.1", "224.0.0.1", "224.0.0.1", "127.0.0.1", "127.0.0.1", "10.0.2.15"};
    const char *by[] = {"", "lo", "eth0", "", "bound to eth0", ""};
    for (int i = 0; i < 6; i++)
        for (int d = 0; d < 3; d += 2) {
            int s = make(UDP, 0, 0);
            struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(7777), .sin_addr = {inet_addr(to[i])}};
            struct ip_mreqn m = {.imr_ifindex = i < 3 && *by[i] ? if_nametoindex(by[i]) : 0};
            if (m.imr_ifindex)
                setsockopt(s, 0, IP_MULTICAST_IF, &m, sizeof m);
            if (i > 3 && *by[i] && setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, "eth0", 5))
                printf("  bind %s\n", err(-1));
            opt(s, 0, 10, d), opt(s, 0, 11, 1);
            printf("  %s, %s, discover %d:", to[i], by[i], d);
            for (int k = 0; k < 5; k++) {
                printf(" %s", err(sendto(s, big, sizes[k], 0, (void *)&a, sizeof a)));
                usleep(50000); // an answer may come from the network
            }
            puts("");
            queue(s);
            close(s);
        }
}
int main(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq q = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    ioctl(s, SIOCSIFFLAGS, &q);
    // A device other than lo; its address is 10.0.2.15 on both kernels.
    struct ifreq e = {.ifr_name = "eth0"};
    if (!ioctl(s, SIOCGIFFLAGS, &e)) {
        e.ifr_flags |= IFF_UP;
        ioctl(s, SIOCSIFFLAGS, &e);
        struct sockaddr_in in = {.sin_family = AF_INET, .sin_addr = {inet_addr("10.0.2.15")}};
        memcpy(&e.ifr_addr, &in, sizeof in), ioctl(s, SIOCSIFADDR, &e);
        in.sin_addr.s_addr = inet_addr("255.255.255.0");
        memcpy(&e.ifr_netmask, &in, sizeof in), ioctl(s, SIOCSIFNETMASK, &e);
        struct rtentry r = {.rt_flags = RTF_UP | RTF_GATEWAY};
        struct sockaddr_in *g = (void *)&r.rt_gateway;
        r.rt_dst.sa_family = r.rt_genmask.sa_family = g->sin_family = AF_INET, g->sin_addr.s_addr = inet_addr("10.0.2.2");
        ioctl(s, SIOCADDRT, &r);
        usleep(200000);
        puts("devices");
        devices();
    }
    q.ifr_mtu = 1500;
    printf("mtu %s\n", err(ioctl(s, SIOCSIFMTU, &q)));
    int f = open("/proc/sys/net/ipv4/ping_group_range", O_WRONLY);
    if (write(f, "0 100", 5) != 5)
        puts("no ping range");
    usleep(100000);
    for (v6 = 0; v6 < 2; v6++) {
        struct sockaddr_storage a;
        int r = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0); // one that hears
        bind(r, (void *)&a, addr(&a, 7777));
        for (int kind = UDP; kind <= RAW; kind++) {
            printf("ip mtu, %s\n", kinds[kind]);
            int s = make(kind, 0, 7777);
            get(s, v6 ? 41 : 0, v6 ? 24 : 14, "unconnected");
            close(s), s = make(kind, 1, 7777);
            get(s, v6 ? 41 : 0, v6 ? 24 : 14, "connected");
            socklen_t z = sizeof a;
            getpeername(s, (void *)&a, &z);
            printf("  peer's port %d\n", ntohs(((struct sockaddr_in *)&a)->sin_port));
            close(s);
            for (int d = 0; d < 6; d++) {
                printf("%s %s, discover %d\n", v6 ? "ipv6" : "ipv4", kinds[kind], d);
                sizes(kind, d, 0, 1, 1500, 1, 7777);
            }
            s = make(kind, 0, 0);
            int l = v6 ? 41 : 0, m = v6 ? 23 : 10;
            for (int d = -1; d < 7; d += 7)
                printf("  discover %d: %s\n", d, err(opt(s, l, m, d)));
            opt(s, l, v6 ? 25 : 11, 5), get(s, l, v6 ? 25 : 11, "recverr 5");
            int flags4[] = {8, 12, 13, 20}, flags6[] = {49, 51, 66, 74};
            for (int i = 0; i < 4 && kind == UDP; i++) {
                int *f = v6 ? flags6 : flags4;
                opt(s, l, f[i], 5), get(s, l, f[i], "flag 5");
            }
            close(s);
            printf("%s %s, unconnected\n", v6 ? "ipv6" : "ipv4", kinds[kind]);
            sizes(kind, 2, 0, 1, 1500, 0, 7777);
            printf("%s %s, no recverr\n", v6 ? "ipv6" : "ipv4", kinds[kind]);
            sizes(kind, 2, 0, 0, 1500, 1, 7777);
            if (v6) {
                printf("ipv6 %s, dontfrag\n", kinds[kind]);
                s = make(kind, 0, 0);
                get(s, 41, 62, "at first");
                printf("  set %s\n", err(opt(s, 41, 62, 5)));
                get(s, 41, 62, "then");
                close(s);
                sizes(kind, 0, 1, 1, 1500, 1, 7777);
            }
        }
        puts(v6 ? "ipv6 messages" : "ipv4 groups");
        others();
        close(r);
    }
    puts("TEST PASS udpmtu");
}
