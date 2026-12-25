// IPv6 routes over netlink: adding, replacing, removing, looking up, and
// what goes with an address or interface.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_packet.h>
#include <linux/rtnetlink.h>
#include <net/ethernet.h>
#include <linux/if_addr.h>
#include <net/route.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <unistd.h>
static int nl, s, dev = 1, mon = -1;
static char m[1024];
static struct nlmsghdr *h = (void *)m;
static const char *name(int e) { return e ? strerrorname_np(e) : "ok"; }
static void put(int ty, const void *d, int n) {
    struct rtattr *a = (void *)(m + NLMSG_ALIGN(h->nlmsg_len));
    a->rta_type = ty;
    a->rta_len = RTA_LENGTH(n);
    memcpy(RTA_DATA(a), d, n);
    h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + RTA_ALIGN(a->rta_len);
}
static int talk(void) {
    static char r[8192];
    send(nl, m, h->nlmsg_len, 0);
    recv(nl, r, sizeof r, 0);
    struct nlmsghdr *x = (void *)r;
    if (x->nlmsg_type == NLMSG_ERROR)
        return -((struct nlmsgerr *)NLMSG_DATA(x))->error;
    memcpy(m, r, x->nlmsg_len);
    return 0;
}
// "10.1.0.0/16 via 10.0.2.2 dev 2 metric 5 scope 253 type 7 src .. table .. proto .."
static int rt(int cmd, int fl, const char *spec) {
    char b[200], *t, *v;
    strcpy(b, spec);
    memset(m, 0, sizeof m);
    struct rtmsg *r = NLMSG_DATA(h);
    h->nlmsg_len = NLMSG_LENGTH(sizeof *r);
    h->nlmsg_type = cmd;
    h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | fl;
    r->rtm_family = AF_INET6;
    r->rtm_table = RT_TABLE_MAIN;
    r->rtm_protocol = cmd == RTM_DELROUTE ? 0 : RTPROT_BOOT;
    r->rtm_type = cmd == RTM_DELROUTE ? 0 : RTN_UNICAST;
    int scope = -1, gw = 0;
    t = strtok(b, " ");
    char *p = strchr(t, '/');
    r->rtm_dst_len = p ? atoi(p + 1) : 128;
    if (p)
        *p = 0;
    struct in6_addr a = in6addr_any;
    inet_pton(AF_INET6, t, &a);
    if (r->rtm_dst_len)
        put(RTA_DST, &a, 16);
    while ((t = strtok(0, " "))) {
        v = strtok(0, " ");
        int n = atoi(v);
        inet_pton(AF_INET6, v, &a);
        if (!strcmp(t, "via"))
            put(RTA_GATEWAY, &a, 16), gw = 1;
        else if (!strcmp(t, "src"))
            put(RTA_PREFSRC, &a, 16);
        else if (!strcmp(t, "dev"))
            put(RTA_OIF, &n, 4);
        else if (!strcmp(t, "metric"))
            put(RTA_PRIORITY, &n, 4);
        else if (!strcmp(t, "scope"))
            scope = n;
        else if (!strcmp(t, "type"))
            r->rtm_type = n;
        else if (!strcmp(t, "table"))
            r->rtm_table = n;
        else if (!strcmp(t, "proto"))
            r->rtm_protocol = n;
        else if (!strcmp(t, "flags"))
            r->rtm_flags = n;
    }
    // As iproute2 does.
    r->rtm_scope = scope >= 0 ? scope : cmd == RTM_DELROUTE ? RT_SCOPE_NOWHERE : gw || r->rtm_type > 1 ? 0 : RT_SCOPE_LINK;
    return talk();
}
static void body(struct nlmsghdr *x) {
    struct rtmsg *r = NLMSG_DATA(x);
    struct rtattr *a = RTM_RTA(r);
    int n = RTM_PAYLOAD(x);
    char d[64] = "::";
    printf("t%d %d p%d s%d f%x", r->rtm_table, r->rtm_type, r->rtm_protocol, r->rtm_scope, r->rtm_flags & ~RTNH_F_LINKDOWN);
    for (; RTA_OK(a, n); a = RTA_NEXT(a, n)) {
        char i[64] = "";
        if (RTA_PAYLOAD(a) == 16)
            inet_ntop(AF_INET6, RTA_DATA(a), i, sizeof i);
        if (a->rta_type == RTA_DST)
            strcpy(d, i);
        if (a->rta_type == RTA_GATEWAY)
            printf(" via %s", i);
        if (a->rta_type == RTA_PREFSRC)
            printf(" src %s", i);
        if (a->rta_type == RTA_OIF)
            printf(" dev %d", *(int *)RTA_DATA(a));
        if (a->rta_type == RTA_PRIORITY)
            printf(" metric %d", *(int *)RTA_DATA(a));
        if (a->rta_type == RTA_CACHEINFO && ((struct rta_cacheinfo *)RTA_DATA(a))->rta_error)
            printf(" error %d", ((struct rta_cacheinfo *)RTA_DATA(a))->rta_error);
        if (a->rta_type == RTA_MULTIPATH) {
            struct rtnexthop *n = RTA_DATA(a);
            for (int l = RTA_PAYLOAD(a); RTNH_OK(n, l); l -= RTNH_ALIGN(n->rtnh_len), n = RTNH_NEXT(n)) {
                struct rtattr *g = RTNH_DATA(n);
                inet_ntop(AF_INET6, RTA_DATA(g), i, sizeof i);
                printf(" hop %d f%x w%d via %s", n->rtnh_ifindex, n->rtnh_flags & ~RTNH_F_LINKDOWN, n->rtnh_hops, i);
            }
        }
        if (a->rta_type == RTA_PREF)
            printf(" pref %d", *(char *)RTA_DATA(a));
    }
    printf(" to %s/%d\n", d, r->rtm_dst_len);
}
// Linux adds an address in the background.
static void settle(void) { usleep(200000); }
// The notifications since the last look.
static void news(void) {
    static char b[8192];
    int n;
    while (mon >= 0 && (n = recv(mon, b, sizeof b, MSG_DONTWAIT)) > 0) {
        struct nlmsghdr *x = (void *)b;
        if (x->nlmsg_type != RTM_NEWROUTE && x->nlmsg_type != RTM_DELROUTE)
            continue;
        printf("  > %s %x%s ", x->nlmsg_type == RTM_NEWROUTE ? "new" : "del", x->nlmsg_flags, x->nlmsg_pid ? " by us" : "");
        body(x);
    }
}
static void listen6(void) {
    struct sockaddr_nl a = {.nl_family = AF_NETLINK, .nl_groups = RTMGRP_IPV6_ROUTE};
    if (mon >= 0)
        close(mon);
    mon = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    bind(mon, (void *)&a, sizeof a);
}
static void dump(void) {
    memset(m, 0, sizeof m);
    struct rtmsg *r = NLMSG_DATA(h);
    h->nlmsg_len = NLMSG_LENGTH(sizeof *r);
    h->nlmsg_type = RTM_GETROUTE;
    h->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    r->rtm_family = AF_INET6;
    send(nl, m, h->nlmsg_len, 0);
    static char b[32768];
    for (;;) {
        int n = recv(nl, b, sizeof b, 0);
        for (struct nlmsghdr *x = (void *)b; NLMSG_OK(x, n); x = NLMSG_NEXT(x, n)) {
            if (x->nlmsg_type != RTM_NEWROUTE)
                return;
            printf("  "), body(x);
        }
    }
}
static void get(const char *to, int dev) {
    memset(m, 0, sizeof m);
    struct rtmsg *r = NLMSG_DATA(h);
    h->nlmsg_len = NLMSG_LENGTH(sizeof *r);
    h->nlmsg_type = RTM_GETROUTE;
    h->nlmsg_flags = NLM_F_REQUEST;
    r->rtm_family = AF_INET6;
    r->rtm_dst_len = 128;
    struct in6_addr a;
    inet_pton(AF_INET6, to, &a);
    put(RTA_DST, &a, 16);
    if (dev)
        put(RTA_OIF, &dev, 4);
    int e = talk();
    printf("get %s dev %d: ", to, dev);
    if (e)
        puts(name(e));
    else
        body(h);
}
static void con(const char *to) {
    int u = socket(AF_INET6, SOCK_DGRAM, 0), t = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in6 x = {AF_INET6, htons(9)}, me = {0};
    char i[64];
    inet_pton(AF_INET6, to, &x.sin6_addr);
    socklen_t l = sizeof me;
    int r = connect(u, (void *)&x, sizeof x), e = errno;
    getsockname(u, (void *)&me, &l);
    printf("connect %s: %s from %s", to, name(r ? e : 0), inet_ntop(AF_INET6, &me.sin6_addr, i, sizeof i));
    r = sendto(u, "x", 1, 0, (void *)&x, sizeof x), e = errno;
    printf(", send %s", name(r < 0 ? e : 0));
    r = connect(t, (void *)&x, sizeof x), e = errno;
    printf(", tcp %s\n", name(r ? e : 0));
    close(u);
    close(t);
}
static void flags(const char *n, int on, int off) {
    struct ifreq q;
    memset(&q, 0, sizeof q);
    strcpy(q.ifr_name, n);
    ioctl(s, SIOCGIFFLAGS, &q);
    q.ifr_flags = (q.ifr_flags | on) & ~off;
    ioctl(s, SIOCSIFFLAGS, &q);
}
static void addr(int cmd, const char *a, int plen) {
    memset(m, 0, sizeof m);
    struct ifaddrmsg *r = NLMSG_DATA(h);
    h->nlmsg_len = NLMSG_LENGTH(sizeof *r);
    h->nlmsg_type = cmd;
    h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | (cmd == RTM_NEWADDR ? NLM_F_CREATE | NLM_F_EXCL : 0);
    r->ifa_family = AF_INET6;
    r->ifa_prefixlen = plen;
    r->ifa_index = dev;
    r->ifa_flags = IFA_F_NODAD;
    struct in6_addr x;
    inet_pton(AF_INET6, a, &x);
    put(IFA_LOCAL, &x, 16);
    printf("%s address %s/%d: %s\n", cmd == RTM_NEWADDR ? "add" : "del", a, plen, name(talk()));
    settle();
    news();
}
static void ctl(int cmd, const char *w, const char *dst, int plen, const char *gw, int fl, int metric, int dev) {
    struct in6_rtmsg r;
    memset(&r, 0, sizeof r);
    inet_pton(AF_INET6, dst, &r.rtmsg_dst);
    if (gw)
        inet_pton(AF_INET6, gw, &r.rtmsg_gateway);
    r.rtmsg_dst_len = plen;
    r.rtmsg_flags = fl;
    r.rtmsg_metric = metric;
    r.rtmsg_ifindex = dev;
    int e = ioctl(s, cmd, &r) ? errno : 0;
    printf("ioctl %s %s/%d: %s\n", w, dst, plen, name(e));
    news();
}
static void proc(void) {
    char b[300];
    FILE *f = fopen("/proc/net/ipv6_route", "r");
    puts("ipv6_route");
    while (f && fgets(b, sizeof b, f))
        // Not the counts of references and uses.
        printf("  P %.32s %.2s %.32s %.8s %s", b, b + 33, b + 72, b + 105, b + 132);
    if (f)
        fclose(f);
    // Not the allocations and dst entries. Before the new namespace, routes
    // may have been discarded at boot.
    f = fopen("/proc/net/rt6_stats", "r");
    if (f && fgets(b, sizeof b, f))
        printf("  P %.9s %.4s %.4s\n", b, b + 15, dev == 1 ? b + 30 : "");
    if (f)
        fclose(f);
}
#define NEW (NLM_F_CREATE | NLM_F_EXCL)
#define ADD(f, x) printf("add %x %s: %s\n", f, x, name(rt(RTM_NEWROUTE, f, x))), news()
#define DEL(x) printf("del %s: %s\n", x, name(rt(RTM_DELROUTE, 0, x))), news()

static void sysctl(const char *n, const char *v) {
    char p[100];
    sprintf(p, "/proc/sys/net/ipv6/conf/eth0/%s", n);
    FILE *f = fopen(p, "w");
    if (f)
        fputs(v, f), fclose(f);
}
// Where a datagram to `to` goes on the wire: the hardware address and source.
static void leaves(const char *to) {
    int p = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)), u = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 x = {AF_INET6, htons(4242)};
    inet_pton(AF_INET6, to, &x.sin6_addr);
    int r = sendto(u, "x", 1, 0, (void *)&x, sizeof x), e = errno;
    printf("wire %s: %s", to, name(r < 0 ? e : 0));
    struct timeval tv = {0, 100000};
    setsockopt(p, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    for (int i = 0; i < 20; i++) {
        unsigned char b[2000];
        char a[64];
        struct sockaddr_ll l;
        socklen_t n = sizeof l;
        if (recvfrom(p, b, sizeof b, 0, (void *)&l, &n) < 62 || l.sll_pkttype != PACKET_OUTGOING)
            continue;
        // IPv6, UDP, our port.
        if (b[12] != 0x86 || b[13] != 0xdd || b[20] != 17 || b[56] != 4242 >> 8 || b[57] != (4242 & 255))
            continue;
        printf(" to %02x:%02x:%02x:%02x:%02x:%02x from %s", b[0], b[1], b[2], b[3], b[4], b[5], inet_ntop(AF_INET6, b + 22, a, sizeof a));
        break;
    }
    puts("");
    close(p);
    close(u);
}
// Gateways need an interface other than lo.
static void wire(void) {
    // No addresses but ours.
    sysctl("accept_ra", "0");
    sysctl("addr_gen_mode", "1");
    dev = if_nametoindex("eth0");
    flags("eth0", 0, IFF_UP);
    flags("eth0", IFF_UP, 0);
    // At most one change of a link a second is acted on.
    usleep(1500000);
    puts("eth0");
    listen6();
    dump();
    ADD(NEW, "::/0 via fe80::9 dev 2");
    addr(RTM_NEWADDR, "fd00:1::1", 64);
    dump();
    puts("eth0 gateways");
    ADD(NEW, "::/0 via fe80::8 dev 2");
    ADD(NLM_F_CREATE | NLM_F_APPEND, "::/0 via fe80::8 dev 2");
    ADD(NEW, "::/0 via fd00:1::2 metric 5");
    ADD(NEW, "fd60::/64 via fe80::9");
    ADD(NEW, "fd60::/64 via fd00:1::1");
    ADD(NEW, "fd60::/64 via fd00:1::2 dev 1");
    ADD(NEW, "fd60::/64 via fd00:1::2 dev 2");
    ADD(NLM_F_CREATE, "fd60::/64 via fd00:1::3 dev 2");
    ADD(NLM_F_CREATE | NLM_F_APPEND, "fd60::/64 via fd00:1::4 dev 2");
    ADD(NLM_F_CREATE | NLM_F_APPEND, "fd60::/64 dev 2");
    ADD(NLM_F_CREATE, "fd60::/64 via fd00:1::4 dev 2 proto 9");
    dump();
    ADD(NLM_F_CREATE | NLM_F_REPLACE, "fd60::/64 via fd00:1::5 dev 2");
    dump();
    ADD(NLM_F_CREATE | NLM_F_REPLACE, "fd60::/64 dev 2 proto 7");
    dump();
    ADD(NEW, "fd61::/64 via 2001:db8::1 dev 2");
    ADD(NEW, "fd61::/64 via 2001:db8::1 dev 2 flags 4");
    ADD(NEW, "fd62::/64 via fd61::7");
    ADD(NEW, "fd62::/64 via fd61::7 dev 2");
    ADD(NEW, "fd62::/64 via fd00:1::2 type 7");
    ADD(NEW, "fd63::/64 dev 2 flags 4");
    ADD(NEW, "fd64::/64 via ff02::2 dev 2");
    ADD(NEW, "fd64::/64 via fe80::2 dev 2 flags 1");
    ADD(NEW, "fd64::/64 via fe80::2 dev 2 table 253");
    ADD(NEW, "fd65::1/128 dev 2 table 255");
    ADD(NEW, "fd65::2/128 dev 2 type 2");
    ADD(NEW, "fd65::3/128 dev 2 type 2 table 255");
    ADD(NEW, "fd66::/64 dev 2 metric 0");
    ADD(NEW, "fd66::/64 dev 2 type 12");
    ADD(NEW, "fd66::/64 dev 2 type 10");
    dump();
    proc();
    static const char *const to[] = {"2001:db8::1", "fd00:1::7", "fd60::1", "fd61::1", "fd62::1", "fd64::1", "fd65::2", "fd65::3", "ff02::1", "fe80::5", "fd00:1::"};
    for (int i = 0; i < 11; i++) {
        get(to[i], 0);
        get(to[i], 2);
        if (i != 8)
            con(to[i]);
    }
    get("2001:db8::1", 1);
    ADD(NEW, "fd67::/64 via fd00:1::2");
    ADD(NLM_F_CREATE, "fd67::/64 via fd00:1::3");
    ADD(NLM_F_CREATE, "fd67::/64 via fd00:1::4");
    ADD(NLM_F_CREATE, "fd67::/64 via fd00:1::4 metric 3");
    DEL("fd67::/64 via fd00:1::3");
    DEL("fd67::/64 metric 1024");
    DEL("fd67::/64");
    ADD(NEW, "fd67::/64 dev 9 type 7");
    ADD(NEW, "fd67::/64 via 2001:db8::1 type 7");
    ADD(NEW, "fd67::/64 via 2001:db8::1 type 7 dev 2");
    ADD(NEW, "fd68::/64 type 7 src fd00::5");
    ADD(NEW, "fd68::/64 dev 2 type 0");
    ADD(NEW, "fd68::/64 dev 2 flags 512");
    DEL("::/0 metric 9");
    DEL("::/0 via fe80::77");
    DEL("fd68::5/64");
    con("ff02::1");
    con("ff05::1");
    puts("eth0 addresses");
    addr(RTM_NEWADDR, "fd00:2::1", 128);
    addr(RTM_DELADDR, "fd00:2::1", 128);
    addr(RTM_NEWADDR, "fd00:1::8", 80);
    addr(RTM_NEWADDR, "fd00:1::7", 80);
    addr(RTM_DELADDR, "fd00:1::8", 80);
    addr(RTM_DELADDR, "fd00:1::7", 80);
    addr(RTM_NEWADDR, "fe80::1", 64);
    con("2001:db8::1");
    get("fe80::5", 0);
    get("fe80::5", 2);
    addr(RTM_NEWADDR, "fd00:1::9", 64);
    ADD(NEW, "fd70::/64 dev 2 src fd00:1::9");
    con("fd70::1");
    addr(RTM_DELADDR, "fd00:1::9", 64);
    con("fd70::1");
    dump();
    // QEMU's router answers at fec0::2.
    addr(RTM_NEWADDR, "fec0::15", 64);
    ADD(NEW, "fd71::/48 via fec0::2");
    ADD(NEW, "fd71:0:0:1::/64 via fec0::2 src fd00:1::1");
    ADD(NEW, "fd71:0:0:2::/64 type 6");
    ADD(NEW, "fd71:0:0:3::/64 type 7");
    ADD(NEW, "fd71:0:0:4::/64 type 9");
    ADD(NEW, "fd71:0:0:5::/64 dev 1");
    leaves("fec0::2");
    leaves("fd71::1");
    leaves("fd71:0:0:1::1");
    leaves("fd71:0:0:2::1");
    leaves("fd71:0:0:3::1");
    leaves("fd71:0:0:4::1");
    leaves("fd71:0:0:5::1");
    leaves("ff05::1234");
    ADD(NEW, "fd71:0:0:6::/64 type 9 table 255");
    leaves("fd71:0:0:6::1");
    DEL("fd71:0:0:6::/64 table 255");
    DEL("fd71:0:0:2::/64");
    leaves("fd71:0:0:2::1");
    DEL("fd71:0:0:5::/64");
    addr(RTM_DELADDR, "fec0::15", 64);
    leaves("fd71::1");
    addr(RTM_DELADDR, "fd00:1::1", 64);
    addr(RTM_DELADDR, "fe80::1", 64);
    puts("eth0 bare");
    dump();
    con("2001:db8::1");
    flags("eth0", 0, IFF_UP);
    settle();
    puts("eth0 down");
    news();
    dump();
    flags("eth0", IFF_UP, 0);
    usleep(1500000);
    puts("eth0 up");
    news();
    dump();
    proc();
    dev = 1;
}

int main(void) {
    setbuf(stdout, NULL);
    mkdir("/proc", 0755);
    mount("proc", "/proc", "proc", 0, 0);
    s = socket(AF_INET6, SOCK_DGRAM, 0);
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    wire();
    close(s);
    close(nl);
    unshare(CLONE_NEWNET);
    s = socket(AF_INET6, SOCK_DGRAM, 0);
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    listen6();
    puts("down");
    ADD(NEW, "fd10::/64 dev 1");
    flags("lo", IFF_UP, 0);
    settle();
    news();
    addr(RTM_NEWADDR, "fd00::1", 64);
    puts("up");
    dump();
    proc();
    con("fd00::2");
    con("2001:db8::1");
    puts("gateways");
    ADD(NEW, "::/0 via 2001:db8::9");
    ADD(NEW, "::/0 via 2001:db8::9 dev 1");
    ADD(NEW, "::/0 via 2001:db8::9 dev 1 flags 4");
    DEL("::/0");
    ADD(NEW, "::/0 via fd00::1");
    ADD(NEW, "::/0 via ::1");
    ADD(NEW, "::/0 via ff02::1 dev 1");
    ADD(NEW, "::/0 via fe80::1");
    ADD(NEW, "::/0 via fe80::1 dev 1");
    dump();
    DEL("::/0");
    DEL("::/0 dev 1");
    DEL("::/0 metric 5");
    DEL("::/0 proto 9");
    DEL("::/0 table 77");
    ADD(NEW, "::/0 via fd00::9");
    ADD(NEW, "::/0 via fd00::9 dev 9");
    dump();
    get("2001:db8::1", 0);
    con("2001:db8::1");
    puts("checks");
    ADD(NEW, "fd10::1/64 dev 1");
    ADD(NEW, "fd10::/129 dev 1");
    ADD(NEW, "fd10::/64");
    ADD(NEW, "fd10::/64 dev 9");
    ADD(NEW, "fd10::/64 dev 1 src fd00::7");
    ADD(NEW, "fd10::/64 dev 1 src fd00::1");
    ADD(NEW, "ff05::/16 dev 1");
    ADD(NEW, "fe80::/64 dev 1");
    dump();
    puts("again");
    ADD(NEW, "fd10::/64 dev 1");
    ADD(NLM_F_CREATE, "fd10::/64 dev 1");
    ADD(NLM_F_CREATE, "fd10::/64 via fd00::4");
    ADD(NLM_F_CREATE | NLM_F_APPEND, "fd10::/64 via fd00::5");
    ADD(NLM_F_CREATE, "fd10::/64 dev 1 metric 5");
    ADD(NLM_F_CREATE | NLM_F_REPLACE, "fd10::/64 via fd00::6 metric 5");
    ADD(NLM_F_REPLACE, "fd11::/64 dev 1");
    ADD(0, "fd11::/64 dev 1");
    ADD(NLM_F_CREATE | NLM_F_REPLACE, "fd11::/64 dev 1 proto 4");
    dump();
    get("fd10::1", 0);
    puts("deletes");
    DEL("fd10::/64 metric 7");
    DEL("fd10::/64 metric 5");
    DEL("fd10::/64 via fd00::77");
    DEL("fd10::/64 proto 9");
    DEL("fd10::/64");
    DEL("fd10::/64");
    DEL("fd10::/64");
    DEL("fd10::/64");
    DEL("fd11::/63");
    DEL("fd00::/64");
    dump();
    puts("types");
    ADD(NEW, "fd21::/64 type 6");
    ADD(NEW, "fd22::/64 type 7");
    ADD(NEW, "fd23::/64 type 8");
    ADD(NEW, "fd24::/64 type 9");
    ADD(NEW, "fd25::/64 type 2 dev 1");
    ADD(NEW, "fd26::/64 type 3 dev 1");
    ADD(NEW, "fd27::/64 type 5 dev 1");
    ADD(NEW, "fd28::/64 type 7 dev 1");
    ADD(NEW, "fd29::/64 dev 1 table 100");
    ADD(NEW, "fd21::/96 dev 1");
    dump();
    proc();
    static const char *const to[] = {"fd21::1", "fd21:0:0:0:1::", "fd22::1", "fd23::1", "fd24::1", "fd25::1", "fd27::1", "fd29::1", "::1", "fd00::1", "ff02::1"};
    for (int i = 0; i < 11; i++) {
        get(to[i], 0);
        if (i < 10)
            con(to[i]);
    }
    puts("ioctls");
    ctl(SIOCADDRT, "add", "fd30::", 64, 0, RTF_UP, 1, 1);
    ctl(SIOCADDRT, "add", "fd30::", 64, 0, RTF_UP, 1, 1);
    ctl(SIOCADDRT, "add", "fd31::", 64, "fd00::9", RTF_UP | RTF_GATEWAY, 0, 0);
    ctl(SIOCADDRT, "add", "fd32::1", 128, 0, RTF_UP | RTF_HOST, 7, 1);
    ctl(SIOCADDRT, "add", "fd33::", 64, 0, RTF_UP | RTF_REJECT, 1, 1);
    ctl(SIOCADDRT, "add", "fd34::", 64, 0, RTF_UP, 1, 0);
    ctl(SIOCADDRT, "add", "fd34::", 130, 0, RTF_UP, 1, 1);
    dump();
    con("fd33::1");
    ctl(SIOCDELRT, "del", "fd30::", 64, 0, RTF_UP, 2, 1);
    ctl(SIOCDELRT, "del", "fd30::", 64, 0, RTF_UP, 1, 1);
    ctl(SIOCDELRT, "del", "fd31::", 64, "fd00::8", RTF_UP | RTF_GATEWAY, 0, 0);
    ctl(SIOCDELRT, "del", "fd31::", 64, 0, RTF_UP, 0, 0);
    puts("addresses");
    addr(RTM_NEWADDR, "fd40::1", 64);
    ADD(NEW, "fd41::/64 via fd40::2");
    ADD(NEW, "fd42::/64 dev 1 src fd40::1");
    addr(RTM_DELADDR, "fd40::1", 64);
    dump();
    addr(RTM_DELADDR, "fd00::1", 64);
    puts("without any");
    dump();
    proc();
    ADD(NEW, "fd43::/64 type 7");
    ADD(NEW, "fd43::/64 type 7 metric 9 via 2001:db8::1");
    flags("lo", 0, IFF_UP);
    puts("down");
    news();
    ADD(NEW, "fd44::/64 type 7");
    ADD(NEW, "fd45::/64 type 7 dev 1");
    ADD(NEW, "fd46::/64 type 2 dev 1");
    // An IPv4 address that changes leaves those alone.
    struct ifreq q = {.ifr_name = "lo"};
    struct sockaddr_in x4 = {AF_INET, 0, {inet_addr("127.0.0.3")}};
    memcpy(&q.ifr_addr, &x4, sizeof x4);
    printf("add 127.0.0.3: %s\n", name(ioctl(socket(AF_INET, SOCK_DGRAM, 0), SIOCSIFADDR, &q) ? errno : 0));
    // Many tables, each for a while.
    int bad = 0;
    for (int i = 1000; i < 1600; i++) {
        char b[64];
        sprintf(b, "fd48::/64 type 7 table %d", i);
        bad += rt(RTM_NEWROUTE, NEW, b) != 0;
        bad += rt(RTM_DELROUTE, 0, b) != 0;
    }
    listen6();
    printf("add and del in 600 tables: %d failed\n", bad);
    dump();
    seteuid(1000);
    ADD(NEW, "fd50::/64 dev 1");
    ctl(SIOCADDRT, "add", "fd50::", 64, 0, RTF_UP, 1, 1);
    puts("TEST PASS routes6");
}
