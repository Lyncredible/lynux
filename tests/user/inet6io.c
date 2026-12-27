// The address ioctls of IPv6 sockets, scope ids of link-local senders and
// peers, and refused binds and connects, which change nothing.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_addr.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
static int eth, u;
static const char *name(int e) { return e ? strerrorname_np(e) : "ok"; }
static struct sockaddr_in6 at(const char *a, int scope, int port) {
    struct sockaddr_in6 x = {AF_INET6, htons(port)};
    inet_pton(AF_INET6, a, &x.sin6_addr);
    x.sin6_scope_id = scope;
    return x;
}
static void sysctl(const char *n, const char *v) {
    char p[100];
    sprintf(p, "/proc/sys/net/ipv6/conf/eth0/%s", n);
    FILE *f = fopen(p, "w");
    if (f)
        fputs(v, f), fclose(f);
}
static void flags(const char *n, int up) {
    struct ifreq q = {0};
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    strcpy(q.ifr_name, n);
    ioctl(s, SIOCGIFFLAGS, &q);
    q.ifr_flags = up ? q.ifr_flags | IFF_UP : q.ifr_flags & ~IFF_UP;
    ioctl(s, SIOCSIFFLAGS, &q);
    close(s);
}
static void addr(int cmd, const char *a) {
    struct {
        struct nlmsghdr h;
        struct ifaddrmsg a;
        struct rtattr r;
        struct in6_addr ip;
    } q = {{sizeof q, cmd, NLM_F_REQUEST | NLM_F_ACK | (cmd == RTM_NEWADDR ? NLM_F_CREATE : 0)}, {AF_INET6, 64, IFA_F_NODAD, 0, eth}, {20, IFA_LOCAL}};
    char b[1000];
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    inet_pton(AF_INET6, a, &q.ip);
    send(s, &q, sizeof q, 0);
    recv(s, b, sizeof b, 0);
    close(s);
    printf("%s %s: %s\n", cmd == RTM_NEWADDR ? "add" : "del", a, name(-((struct nlmsgerr *)NLMSG_DATA(b))->error));
    usleep(200000);
}
static void new(int type) {
    if (u > 0)
        close(u);
    u = socket(AF_INET6, type, 0);
}
// The device the socket is bound to, and its addresses.
static void state(void) {
    int d = -1;
    socklen_t l = 4;
    struct sockaddr_in6 a = {0}, b = {0};
    char x[64];
    getsockopt(u, SOL_SOCKET, SO_BINDTOIFINDEX, &d, &l);
    l = sizeof a;
    getsockname(u, (void *)&a, &l);
    printf(", dev %d, from %s%%%d", d, inet_ntop(AF_INET6, &a.sin6_addr, x, sizeof x), a.sin6_scope_id);
    l = sizeof b;
    if (!getpeername(u, (void *)&b, &l))
        printf(", to %s%%%d", inet_ntop(AF_INET6, &b.sin6_addr, x, sizeof x), b.sin6_scope_id);
    puts("");
}
static void con(const char *a, int scope) {
    struct sockaddr_in6 x = at(a, scope, 9);
    int r = connect(u, (void *)&x, sizeof x);
    printf("  connect %s%%%d: %s", a, scope, name(r ? errno : 0));
    state();
}
static void bnd(const char *a, int scope) {
    struct sockaddr_in6 x = at(a, scope, 0);
    int r = bind(u, (void *)&x, sizeof x);
    printf("  bind %s%%%d: %s", a, scope, name(r ? errno : 0));
    state();
}
static void snd(const char *a, int scope) {
    struct sockaddr_in6 x = at(a, scope, 9);
    int r = sendto(u, "x", 1, 0, (void *)&x, sizeof x);
    printf("  send %s%%%d: %s", a, scope, name(r < 0 ? errno : 0));
    state();
}
static void undo(void) {
    struct sockaddr x = {AF_UNSPEC};
    printf("  disconnect: %s", name(connect(u, &x, sizeof x) ? errno : 0));
    state();
}
// SIOCSIFADDR and SIOCDIFADDR with a struct in6_ifreq.
struct in6_ifr {
    struct in6_addr addr;
    unsigned plen;
    int index;
};
static void ifa(int s, int cmd, const char *a, unsigned plen, int index) {
    struct in6_ifr r = {.plen = plen, .index = index};
    inet_pton(AF_INET6, a, &r.addr);
    int e = ioctl(s, cmd, &r) ? errno : 0;
    printf("  %s %s/%d on %d: %s\n", cmd == SIOCSIFADDR ? "SIFADDR" : "DIFADDR", a, plen, index, name(e));
    usleep(200000);
}
// Sorted: Linux's order varies.
static int order(const void *a, const void *b) { return strcmp(a, b); }
static void addrs(void) {
    char b[50][100];
    int n = 0;
    FILE *f = fopen("/proc/net/if_inet6", "r");
    while (f && n < 50 && fgets(b[n], sizeof b[n], f))
        n++;
    if (f)
        fclose(f);
    qsort(b, n, sizeof b[0], order);
    for (int i = 0; i < n; i++)
        printf("  A %s", b[i]);
}
// Receive one datagram on `s`: its sender.
static void got(const char *w, int s) {
    struct sockaddr_in6 a = {0};
    socklen_t l = sizeof a;
    char b[200], x[64];
    struct timeval tv = {1, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    int n = recvfrom(s, b, sizeof b, 0, (void *)&a, &l);
    printf("  %s: %s from %s%%%d\n", w, name(n < 0 ? errno : 0), inet_ntop(AF_INET6, &a.sin6_addr, x, sizeof x), a.sin6_scope_id);
}
// Wait until no address is tentative: 1 to 2 seconds.
static void settled(void) {
    for (int i = 0, wait = 1; wait && i < 100; i++) {
        char b[200];
        unsigned f;
        FILE *p = fopen("/proc/net/if_inet6", "r");
        for (wait = 0; p && fgets(b, sizeof b, p);)
            wait |= sscanf(b, "%*s %*s %*s %*s %x", &f) == 1 && f & IFA_F_TENTATIVE;
        if (p)
            fclose(p);
        if (wait)
            usleep(50000);
    }
}
int main(void) {
    setbuf(stdout, NULL);
    mkdir("/proc", 0755);
    mount("proc", "/proc", "proc", 0, 0);
    sysctl("accept_ra", "0");
    sysctl("addr_gen_mode", "1");
    eth = if_nametoindex("eth0");
    flags("lo", 1);
    flags("eth0", 0);
    flags("eth0", 1);
    usleep(1500000);
    puts("ioctls");
    int s = socket(AF_INET6, SOCK_DGRAM, 0);
    ifa(s, SIOCSIFADDR, "fd00:1::1", 64, eth);
    ifa(s, SIOCSIFADDR, "fd00:1::1", 64, eth);
    ifa(s, SIOCSIFADDR, "fd00:1::1", 80, eth);
    ifa(s, SIOCSIFADDR, "fe80::1", 64, eth);
    ifa(s, SIOCSIFADDR, "fd00:3::1", 129, eth);
    ifa(s, SIOCSIFADDR, "fd00:3::1", 64, 77);
    ifa(s, SIOCSIFADDR, "fd00:3::1", 64, 0);
    ifa(s, SIOCSIFADDR, "ff02::9", 64, eth);
    ifa(s, SIOCSIFADDR, "::", 64, eth);
    ifa(s, SIOCSIFADDR, "fd00:3::1", 128, 1);
    ifa(s, SIOCSIFADDR, "fd00:4::1", 0, 1);
    settled();
    addrs();
    ifa(s, SIOCDIFADDR, "fd00:3::1", 64, 1);
    ifa(s, SIOCDIFADDR, "fd00:3::1", 128, eth);
    ifa(s, SIOCDIFADDR, "fd00:3::1", 128, 77);
    ifa(s, SIOCDIFADDR, "fd00:3::1", 129, 1);
    ifa(s, SIOCDIFADDR, "fd00:3::1", 128, 1);
    ifa(s, SIOCDIFADDR, "fd00:4::1", 0, 1);
    addrs();
    static const int cmds[] = {SIOCGIFADDR, SIOCGIFNETMASK, SIOCSIFNETMASK, SIOCGIFBRDADDR, SIOCSIFBRDADDR, SIOCGIFDSTADDR, SIOCDIFADDR, SIOCGIFINDEX, SIOCGIFMTU};
    for (int f = 0; f < 3; f++) {
        int t = f == 2 ? socket(AF_UNIX, SOCK_DGRAM, 0) : socket(f ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
        for (int i = 0; i < 9; i++) {
            struct ifreq q = {.ifr_name = "lo"};
            q.ifr_addr.sa_family = AF_INET;
            if (f == 1 && cmds[i] == SIOCDIFADDR)
                continue;
            // Not to change anything.
            if (cmds[i] == SIOCSIFNETMASK || cmds[i] == SIOCSIFBRDADDR)
                strcpy(q.ifr_name, "nope");
            printf("  family %d ioctl %x: %s\n", f, cmds[i], name(ioctl(t, cmds[i], &q) ? errno : 0));
        }
        close(t);
    }
    seteuid(1000);
    ifa(s, SIOCSIFADDR, "fd00:5::1", 64, eth);
    ifa(s, SIOCDIFADDR, "fd00:1::1", 64, eth);
    seteuid(0);
    puts("refused");
    new(SOCK_DGRAM);
    bnd("::", 0);
    bnd("fe80::1", eth);
    bnd("fe80::1", 1);
    new(SOCK_DGRAM);
    bnd("fe80::1", eth);
    bnd("fe80::1", 1);
    new(SOCK_STREAM);
    bnd("fd00:1::1", 0);
    bnd("fe80::1", eth);
    listen(u, 1);
    con("fe80::1", eth);
    con("fe80::1", 0);
    con("fd00:1::1", 0);
    new(SOCK_STREAM | SOCK_NONBLOCK);
    con("fd00:1::55", 0);
    con("fe80::1", eth);
    con("fe80::1", 0);
    con("fd00:1::55", 0);
    puts("senders");
    int types[] = {SOCK_DGRAM, SOCK_STREAM};
    for (int i = 0; i < 2; i++) {
        int r = socket(AF_INET6, types[i], 0);
        struct sockaddr_in6 me = at("::", 0, 4000), to = at("fe80::1", eth, 4000);
        bind(r, (void *)&me, sizeof me);
        listen(r, 1);
        new(types[i]);
        printf("  connect: %s", name(connect(u, (void *)&to, sizeof to) ? errno : 0));
        state();
        send(u, "x", 1, 0);
        if (types[i] == SOCK_DGRAM) {
            got("datagram", r);
            to = at("fd00:1::1", 0, 4000);
            new(SOCK_DGRAM);
            sendto(u, "x", 1, 0, (void *)&to, sizeof to);
            got("datagram", r);
        } else {
            struct sockaddr_in6 p = {0};
            socklen_t l = sizeof p;
            int c = accept(r, (void *)&p, &l);
            printf("  accept: scope %d", p.sin6_scope_id);
            int old = u;
            u = c;
            state();
            u = old;
            close(c);
        }
        close(r);
    }
    puts("ping");
    FILE *f = fopen("/proc/sys/net/ipv4/ping_group_range", "w");
    fputs("0 0", f);
    fclose(f);
    for (int raw = 0; raw < 2; raw++)
        for (int k = 0; k <= eth; k++) {
            unsigned char echo[8] = {128, 0, 0, 0, 0, 9, 0, 1};
            struct sockaddr_in6 to = at("fe80::1", k, 0);
            u = socket(AF_INET6, raw ? SOCK_RAW : SOCK_DGRAM, IPPROTO_ICMPV6);
            int r = sendto(u, echo, 8, 0, (void *)&to, sizeof to);
            printf("  raw %d echo to %%%d: %s", raw, k, name(r < 0 ? errno : 0));
            state();
            if (r > 0)
                got("answer", u);
            close(u);
            u = socket(AF_INET6, raw ? SOCK_RAW : SOCK_DGRAM, IPPROTO_ICMPV6);
            con("fe80::1", k);
            close(u);
            u = socket(AF_INET6, raw ? SOCK_RAW : SOCK_DGRAM, IPPROTO_ICMPV6);
            bnd("fe80::1", k);
            close(u);
        }
    puts("raw and ping");
    for (int raw = 0; raw < 2; raw++) {
        int ty = raw ? SOCK_RAW : SOCK_DGRAM;
        unsigned char echo[8] = {128, 0, 0, 0, 0, 9, 0, 1};
        u = socket(AF_INET6, ty, IPPROTO_ICMPV6);
        con("::", 0);
        int r = send(u, echo, 8, 0);
        printf("  echo: %s\n", name(r < 0 ? errno : 0));
        got("answer", u);
        bnd("fe80::1", eth);
        con("fd00:1::1", 0);
        con("fd00:9::1", 0);
        close(u);
        u = socket(AF_INET6, ty, IPPROTO_ICMPV6);
        bnd("::1", 0);
        con("ff05::1", 0);
        con("fd00:9::1", 0);
        close(u);
        for (int k = 0; k < 4; k++) {
            int dev = k == 3 ? 77 : k;
            u = socket(AF_INET6, ty, IPPROTO_ICMPV6);
            r = setsockopt(u, IPPROTO_IPV6, IPV6_MULTICAST_IF, &dev, sizeof dev);
            printf("  IPV6_MULTICAST_IF %d: %s", dev, name(r ? errno : 0));
            socklen_t l = sizeof dev;
            r = getsockopt(u, IPPROTO_IPV6, IPV6_MULTICAST_IF, &dev, &l);
            printf(", get %s %d\n", name(r ? errno : 0), dev);
            struct sockaddr_in6 to = at("ff02::1", 0, 0);
            r = sendto(u, echo, 8, 0, (void *)&to, sizeof to);
            printf("  send: %s\n", name(r < 0 ? errno : 0));
            con("ff02::1", 0);
            close(u);
        }
    }
    puts("::1 elsewhere");
    ifa(s, SIOCSIFADDR, "::1", 128, eth);
    ifa(s, SIOCSIFADDR, "::1", 128, 1);
    ifa(s, SIOCDIFADDR, "::1", 128, 1);
    ifa(s, SIOCSIFADDR, "::1", 128, eth);
    ifa(s, SIOCSIFADDR, "::1", 128, 1);
    puts("TEST PASS inet6io");
}
