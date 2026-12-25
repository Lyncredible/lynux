// IPv4 routes with a TOS and routes that throw, without policy rules: which
// router what is sent goes by. As ruletx.c.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
static int nl, tap;
static char m[1024];
static struct nlmsghdr *h = (void *)m;
static const char *name(int e) { return e ? strerrorname_np(e) : "ok"; }
static void put(int ty, const void *d, int n) {
    struct rtattr *a = (void *)(m + NLMSG_ALIGN(h->nlmsg_len));
    a->rta_type = ty, a->rta_len = RTA_LENGTH(n);
    memcpy(RTA_DATA(a), d, n);
    h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + RTA_ALIGN(a->rta_len);
}
static void ip(int ty, int fam, const char *s) {
    unsigned char b[16];
    inet_pton(fam, s, b);
    put(ty, b, fam == AF_INET ? 4 : 16);
}
static void *start(int ty, int fl, int len) {
    memset(m, 0, sizeof m);
    h->nlmsg_len = NLMSG_LENGTH(len), h->nlmsg_type = ty, h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | fl;
    return NLMSG_DATA(h);
}
static int talk(void) {
    char r[4096];
    send(nl, m, h->nlmsg_len, 0);
    recv(nl, r, sizeof r, 0);
    return -((struct nlmsgerr *)NLMSG_DATA((struct nlmsghdr *)r))->error;
}
static void addr(int fam, const char *a, int len) {
    *(struct ifaddrmsg *)start(RTM_NEWADDR, NLM_F_CREATE, sizeof(struct ifaddrmsg)) = (struct ifaddrmsg){fam, len, fam == AF_INET6 ? IFA_F_NODAD : 0, 0, 2};
    ip(IFA_LOCAL, fam, a), ip(IFA_ADDRESS, fam, a);
    talk();
}
static void route(int ty, const char *via, int tos, int table, int type) {
    int two = 2;
    *(struct rtmsg *)start(ty, ty == RTM_NEWROUTE ? NLM_F_CREATE | NLM_F_EXCL : 0, sizeof(struct rtmsg)) = (struct rtmsg){.rtm_family = AF_INET, .rtm_tos = tos, .rtm_protocol = RTPROT_BOOT, .rtm_type = type};
    put(RTA_TABLE, &table, 4);
    if (via)
        ip(RTA_GATEWAY, AF_INET, via), put(RTA_OIF, &two, 4);
    int e = talk();
    if (e)
        printf("route tos %#x table %d: %s\n", tos, table, name(e));
}
// The router a packet to `to` goes by, and its source. QEMU's 10.0.2.2 and .3
// (fec0::2 and ::3) have hardware addresses that end so.
static void asked(int fam, const void *to) {
    unsigned char b[2048];
    char s[64];
    struct pollfd p = {tap, POLLIN};
    int v6 = fam == AF_INET6, w = v6 ? 16 : 4, at = v6 ? 22 : 26;
    for (int left = 20; left > 0;) {
        if (poll(&p, 1, 10) <= 0) {
            left--;
            continue;
        }
        struct sockaddr_ll a;
        socklen_t l = sizeof a;
        int n = recvfrom(tap, b, sizeof b, MSG_DONTWAIT, (void *)&a, &l);
        if (n < 42 || a.sll_pkttype != PACKET_OUTGOING || a.sll_ifindex != 2)
            continue;
        if (memcmp(b + 12, v6 ? "\x86\xdd" : "\x08\x00", 2) || memcmp(b + at + w, to, w))
            continue;
        printf(" by router %d from %s tos %#x ttl %d", b[5], inet_ntop(fam, b + at, s, sizeof s), b[15], b[22]);
        return;
    }
    printf(" not sent");
}
static void flush(void) {
    char b[2048];
    while (recv(tap, b, sizeof b, MSG_DONTWAIT) > 0)
        ;
}
enum { MARK = 1, TOS = 2, USER = 4, BIND = 8, PORT = 16, CON = 32, DEV = 64 };
static int tos = 0x10;
#define PING 99
static void one(int fam, int type, int how) {
    int v6 = fam == AF_INET6, k = 5, e;
    struct sockaddr_storage to = {fam}, me = {fam};
    socklen_t len = v6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
    void *ta = v6 ? (void *)&((struct sockaddr_in6 *)&to)->sin6_addr : (void *)&((struct sockaddr_in *)&to)->sin_addr;
    void *ma = v6 ? (void *)&((struct sockaddr_in6 *)&me)->sin6_addr : (void *)&((struct sockaddr_in *)&me)->sin_addr;
    // Another destination each time: no answer is remembered.
    static int n;
    char t[64];
    snprintf(t, sizeof t, v6 ? "2001:db8::%x" : "198.51.100.%d", ++n % 250 + 1);
    inet_pton(fam, t, ta);
    ((struct sockaddr_in *)&to)->sin_port = htons(80);
    int ping = type == PING, proto = type == SOCK_RAW || ping ? (v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP) : 0;
    int s = socket(fam, (ping ? SOCK_DGRAM : type) | SOCK_NONBLOCK, proto);
    printf("  %s%s%s%s%s%s%s%s:", type == SOCK_DGRAM ? "udp" : type == SOCK_STREAM ? "tcp" : ping ? "ping" : "raw", how & MARK ? " mark" : "", how & TOS ? " tos" : "", how & USER ? " user" : "", how & BIND ? " bound" : "", how & PORT ? " port" : "", how & CON ? " connected" : "", how & DEV ? " dev" : "");
    if (how & MARK)
        setsockopt(s, SOL_SOCKET, SO_MARK, &k, 4);
    k = tos;
    if (how & TOS && type >= SOCK_RAW) {
        int t = tos + 20;
        setsockopt(s, IPPROTO_IP, IP_TTL, &t, 4);
    }
    if (how & TOS)
        setsockopt(s, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_TCLASS : IP_TOS, &k, 4);
    if (how & USER)
        fchown(s, 1000, 0);
    if (how & DEV)
        setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, "eth0", 5);
    if (how & (BIND | PORT)) {
        if (how & BIND)
            inet_pton(fam, v6 ? "fec0::16" : "10.0.2.16", ma);
        if (how & PORT)
            ((struct sockaddr_in *)&me)->sin_port = htons(1000);
        k = 1;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &k, 4);
        if (bind(s, (void *)&me, len))
            printf(" bind %s", name(errno));
    }
    flush();
    unsigned char b[8] = {v6 ? 128 : 8};
    if (type == SOCK_RAW)
        ((struct sockaddr_in *)&to)->sin_port = 0;
    if (type == SOCK_STREAM || how & CON) {
        e = connect(s, (void *)&to, len) ? errno : 0;
        printf(" connect %s", name(e));
        len = sizeof me;
        if (!getsockname(s, (void *)&me, &len))
            printf(" from %s", inet_ntop(fam, ma, t, sizeof t));
        if (type != SOCK_STREAM)
            printf(" send %s", name(send(s, b, 8, 0) < 0 ? errno : 0));
    } else {
        e = sendto(s, b, 8, 0, (void *)&to, len) < 0 ? errno : 0;
        printf(" send %s", name(e));
    }
    asked(fam, ta);
    puts("");
    close(s);
}
static void all(const char *what) {
    puts(what);
    static const int type[] = {SOCK_DGRAM, SOCK_STREAM, SOCK_RAW, PING};
    for (int i = 0; i < 4; i++) {
        one(AF_INET, type[i], 0), one(AF_INET, type[i], BIND);
        if (type[i] != SOCK_STREAM)
            one(AF_INET, type[i], CON), one(AF_INET, type[i], CON | TOS);
        for (tos = 0x10; tos < 0x18; tos += 3)
            printf(" %#x", tos), one(AF_INET, type[i], TOS);
        tos = 0x10;
    }
    for (int i = 0; i < 4; i++)
        if (type[i] != SOCK_STREAM)
            one(AF_INET, type[i], TOS | DEV);
}
static struct sockaddr_in at(const char *a, int port) {
    struct sockaddr_in s = {AF_INET, htons(port)};
    inet_aton(a, &s.sin_addr);
    return s;
}
// What one send or connect leaves for the next.
static void steps(int kind, int what) {
    int s = socket(AF_INET, (kind == 1 ? SOCK_RAW : SOCK_DGRAM) | SOCK_NONBLOCK, kind ? IPPROTO_ICMP : 0);
    int port = kind ? 0 : 80;
    struct sockaddr_in far = at("198.51.100.1", port), near = at("10.0.2.2", port), lo = at("127.0.0.1", port), me;
    socklen_t l = sizeof me;
    unsigned char b[8] = {8};
    printf("  %s", kind == 2 ? "ping" : kind ? "raw" : "udp");
#define DO(x) printf(" %s", name((x) < 0 ? errno : 0))
#define SEND(to) DO(sendto(s, b, 8, 0, (void *)&to, sizeof to))
#define CONNECT(to) DO(connect(s, (void *)&to, sizeof to)), getsockname(s, (void *)&me, &l), printf(" from %s", inet_ntoa(me.sin_addr))
    flush();
    switch (what) {
    case 0:
        printf(" dev, off the link and on it:");
        setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, "eth0", 5);
        SEND(far), SEND(near);
        break;
    case 1:
        printf(" connected to lo, then away:");
        CONNECT(lo), CONNECT(near), DO(send(s, b, 8, 0));
        break;
    case 2:
        printf(" connected to lo, sent away:");
        CONNECT(lo), SEND(near);
        break;
    case 3:
        printf(" bound to lo, sent away:");
        lo.sin_port = 0;
        DO(bind(s, (void *)&lo, sizeof lo)), SEND(near), CONNECT(near);
        break;
    case 4:
        printf(" dev lo, sent away:");
        setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, "lo", 3);
        SEND(near);
    }
    asked(AF_INET, &near.sin_addr);
    puts("");
    close(s);
}
// A connected raw socket hears what comes to the address it got.
static void heard(void) {
    int r = socket(AF_INET, SOCK_RAW | SOCK_NONBLOCK, 253), s = socket(AF_INET, SOCK_RAW, 253);
    struct sockaddr_in one = at("127.0.0.1", 0), two = at("127.0.0.2", 0);
    char b[64];
    connect(r, (void *)&one, sizeof one), bind(s, (void *)&one, sizeof one);
    sendto(s, "2", 1, 0, (void *)&two, sizeof two), sendto(s, "1", 1, 0, (void *)&one, sizeof one);
    usleep(50000);
    for (int n; (n = recv(r, b, sizeof b, 0)) > 0;)
        printf("  heard %c\n", b[n - 1]);
}
static void set(const char *p, const char *v) {
    FILE *f = fopen(p, "w");
    if (f)
        fputs(v, f), fclose(f);
}
int main(void) {
    setbuf(stdout, NULL);
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    set("/proc/sys/net/ipv6/conf/eth0/accept_ra", "0");
    set("/proc/sys/net/ipv4/ping_group_range", "0 100");
    static const char *const dev[] = {"lo", "eth0"};
    for (int i = 0; i < 2; i++) {
        struct ifreq q = {.ifr_flags = 0};
        strcpy(q.ifr_name, dev[i]);
        ioctl(s, SIOCSIFFLAGS, &q);
        q.ifr_flags = IFF_UP | (i ? IFF_MULTICAST : 0);
        ioctl(s, SIOCSIFFLAGS, &q);
    }
    sleep(2);
    addr(AF_INET, "10.0.2.15", 24), addr(AF_INET, "10.0.2.16", 24), addr(AF_INET, "10.0.2.17", 24);
    tap = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    int new = RTM_NEWROUTE, del = RTM_DELROUTE;
    route(new, "10.0.2.2", 0, 254, 1);
    all("plain");
    route(new, "10.0.2.3", 0x10, 254, 1);
    all("tos 0x10 by 3");
    route(del, "10.0.2.3", 0x10, 254, 1), route(new, 0, 0x10, 254, 7);
    all("tos 0x10 unreachable");
    route(del, 0, 0x10, 254, 7), route(new, 0, 0x10, 254, 8);
    all("tos 0x10 prohibited");
    route(del, 0, 0x10, 254, 8), route(new, "10.0.2.3", 0, 253, 1);
    all("the default table has another");
    route(new, 0, 0x10, 254, 9);
    all("tos 0x10 thrown");
    route(del, 0, 0x10, 254, 9), route(del, "10.0.2.2", 0, 254, 1);
    all("only the default table");
    route(new, 0, 0, 254, 9);
    all("all thrown");
    route(del, 0, 0, 254, 9), route(del, "10.0.2.3", 0, 253, 1), route(new, "10.0.2.3", 0x10, 254, 1);
    all("only tos 0x10");
    route(del, "10.0.2.3", 0x10, 254, 1);
    all("only the link's route");
    for (int i = 0; i < 15; i++)
        steps(i % 3, i / 3);
    heard();
    // The options' values.
    for (int k = 0; k < 4; k++) {
        int v6 = k & 1, l = v6 ? IPPROTO_IPV6 : IPPROTO_IP;
        int s = socket(v6 ? AF_INET6 : AF_INET, k < 2 ? SOCK_RAW : SOCK_DGRAM, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP);
        printf("options of %s%s\n", k < 2 ? "raw" : "ping", v6 ? "6" : "");
        for (int o = 0; o < 2; o++) {
            int n = v6 ? (o ? IPV6_TCLASS : IPV6_UNICAST_HOPS) : o ? IP_TOS : IP_TTL;
            static const int vals[] = {-2, -1, 0, 1, 0x13, 0xb8, 255, 256, 0x101};
            for (unsigned i = 0; i < 9 * 4; i++) {
                int v = vals[i % 9], g = -9, len = i / 9 == 0 ? 4 : i / 9 == 1 ? 1 : i / 9 == 2 ? 3 : 0;
                socklen_t gl = 4, pl = 4;
                int e = setsockopt(s, l, n, &v, len) ? errno : 0, prio = -1;
                getsockopt(s, l, n, &g, &gl);
                getsockopt(s, SOL_SOCKET, SO_PRIORITY, &prio, &pl);
                printf("  %s %d len %d: %s, %d prio %d\n", o ? "tos" : "ttl", v, len, name(e), g, prio);
            }
        }
        close(s);
    }
    puts("TEST PASS tostx");
}
