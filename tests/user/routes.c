// IPv4 routes over netlink: adding, replacing, removing, looking up, and
// what goes with an address or interface.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_packet.h>
#include <linux/rtnetlink.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
static int nl, s;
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
    r->rtm_family = AF_INET;
    r->rtm_table = RT_TABLE_MAIN;
    r->rtm_protocol = cmd == RTM_DELROUTE ? 0 : RTPROT_BOOT;
    r->rtm_type = cmd == RTM_DELROUTE ? 0 : RTN_UNICAST;
    int scope = -1, gw = 0;
    t = strtok(b, " ");
    char *p = strchr(t, '/');
    r->rtm_dst_len = p ? atoi(p + 1) : 32;
    if (p)
        *p = 0;
    in_addr_t a = inet_addr(t);
    if (r->rtm_dst_len || a)
        put(RTA_DST, &a, 4);
    while ((t = strtok(0, " "))) {
        v = strtok(0, " ");
        int n = atoi(v);
        a = inet_addr(v);
        if (!strcmp(t, "via"))
            put(RTA_GATEWAY, &a, 4), gw = 1;
        else if (!strcmp(t, "src"))
            put(RTA_PREFSRC, &a, 4);
        else if (!strcmp(t, "dev"))
            put(RTA_OIF, &n, 4);
        else if (!strcmp(t, "metric"))
            put(RTA_PRIORITY, &n, 4);
        else if (!strcmp(t, "scope"))
            scope = n;
        else if (!strcmp(t, "type"))
            r->rtm_type = n;
        else if (!strcmp(t, "flags"))
            r->rtm_flags = n;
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
    char d[20] = "0.0.0.0";
    printf("t%d %d p%d s%d f%x", r->rtm_table, r->rtm_type, r->rtm_protocol, r->rtm_scope, r->rtm_flags & ~RTNH_F_LINKDOWN);
    for (; RTA_OK(a, n); a = RTA_NEXT(a, n)) {
        char i[20];
        inet_ntop(AF_INET, RTA_DATA(a), i, sizeof i);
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
    }
    printf(" to %s/%d\n", d, r->rtm_dst_len);
}
static void dump(void) {
    memset(m, 0, sizeof m);
    struct rtmsg *r = NLMSG_DATA(h);
    h->nlmsg_len = NLMSG_LENGTH(sizeof *r);
    h->nlmsg_type = RTM_GETROUTE;
    h->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    r->rtm_family = AF_INET;
    send(nl, m, h->nlmsg_len, 0);
    static char b[32768];
    for (;;) {
        int n = recv(nl, b, sizeof b, 0);
        for (struct nlmsghdr *x = (void *)b; NLMSG_OK(x, n); x = NLMSG_NEXT(x, n)) {
            if (x->nlmsg_type != RTM_NEWROUTE)
                return;
            if (((struct rtmsg *)NLMSG_DATA(x))->rtm_table != RT_TABLE_LOCAL)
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
    r->rtm_family = AF_INET;
    r->rtm_dst_len = 32;
    in_addr_t a = inet_addr(to);
    put(RTA_DST, &a, 4);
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
    int u = socket(AF_INET, SOCK_DGRAM, 0), t = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in x = {AF_INET, htons(9)}, me = {0};
    x.sin_addr.s_addr = inet_addr(to);
    socklen_t l = sizeof me;
    int r = connect(u, (void *)&x, sizeof x), e = errno;
    getsockname(u, (void *)&me, &l);
    printf("connect %s: %s from %s", to, name(r ? e : 0), inet_ntoa(me.sin_addr));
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
static int addr(const char *n, int cmd, const char *a) {
    struct ifreq q;
    memset(&q, 0, sizeof q);
    strcpy(q.ifr_name, n);
    struct sockaddr_in x = {AF_INET};
    x.sin_addr.s_addr = inet_addr(a);
    memcpy(&q.ifr_addr, &x, sizeof x);
    return ioctl(s, cmd, &q) ? errno : 0;
}
// How many IPv4 packets to `to` leave by eth0.
static void leaks(const char *to) {
    int c = socket(AF_PACKET, SOCK_DGRAM | SOCK_NONBLOCK, htons(ETH_P_ALL)), n = 0;
    struct sockaddr_ll on = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL), .sll_ifindex = 2};
    bind(c, (void *)&on, sizeof on);
    int t = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0), r = socket(AF_INET, SOCK_RAW, 253);
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in x = {AF_INET, htons(9)};
    x.sin_addr.s_addr = inet_addr(to);
    connect(t, (void *)&x, sizeof x);
    sendto(r, "x", 1, 0, (void *)&x, sizeof x);
    sendto(u, "x", 1, 0, (void *)&x, sizeof x);
    usleep(2000000); // Lynux asks for one neighbour a second.
    unsigned char b[2000];
    struct sockaddr_ll f;
    for (;;) {
        socklen_t l = sizeof f;
        int k = recvfrom(c, b, sizeof b, 0, (void *)&f, &l);
        if (k < 0)
            break;
        n += k >= 20 && f.sll_protocol == htons(ETH_P_IP) && !memcmp(b + 16, &x.sin_addr, 4);
    }
    printf("leave for %s: %s\n", to, n ? "some" : "none");
    close(c), close(t), close(r), close(u);
}
#define NEW (NLM_F_CREATE | NLM_F_EXCL)
#define ADD(f, x) printf("add %x %s: %s\n", f, x, name(rt(RTM_NEWROUTE, f, x)))
#define DEL(x) printf("del %s: %s\n", x, name(rt(RTM_DELROUTE, 0, x)))
// The hardware address a datagram goes to.
static void frame(const char *to) {
    int p = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)), c = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(9)};
    inet_pton(AF_INET, to, &a.sin_addr);
    int e = sendto(c, "x", 1, 0, (void *)&a, sizeof a) < 0 ? errno : 0;
    printf("%s: send %s", to, name(e));
    unsigned char f[2048];
    struct timeval tv = {0, 300000};
    setsockopt(p, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    int n;
    for (int i = 0; i < 50 && (n = recv(p, f, sizeof f, 0)) > 0; i++)
        if (n >= 34 && f[12] == 8 && !f[13] && !memcmp(f + 30, &a.sin_addr, 4)) {
            printf(", to %02x:%02x:%02x:%02x:%02x:%02x", f[0], f[1], f[2], f[3], f[4], f[5]);
            break;
        }
    puts("");
    close(p), close(c);
}

int main(void) {
    setbuf(stdout, NULL);
    s = socket(AF_INET, SOCK_DGRAM, 0);
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    flags("lo", IFF_UP, 0);
    flags("eth0", 0, IFF_UP);
    addr("eth0", SIOCSIFADDR, "10.0.2.15");
    addr("eth0", SIOCSIFNETMASK, "255.255.255.0");
    puts("down");
    dump();
    ADD(NEW, "10.50.0.0/16 dev 2");
    flags("eth0", IFF_UP, 0);
    puts("up");
    dump();
    con("8.8.8.8");
    ADD(NEW, "0.0.0.0/0 via 9.9.9.9");
    ADD(NEW, "0.0.0.0/0 via 9.9.9.9 dev 2");
    ADD(NEW, "0.0.0.0/0 via 9.9.9.9 dev 2 flags 4");
    DEL("0.0.0.0/0");
    ADD(NEW, "0.0.0.0/0 via 10.0.2.15");
    ADD(NEW, "0.0.0.0/0 via 10.0.2.255");
    ADD(NEW, "0.0.0.0/0 via 127.0.0.1");
    ADD(NEW, "0.0.0.0/0 via 224.0.0.1");
    ADD(NEW, "0.0.0.0/0 via 10.0.2.2 dev 1");
    ADD(NEW, "0.0.0.0/0 via 10.0.2.2 scope 253");
    ADD(NEW, "0.0.0.0/0 via 10.0.2.2");
    ADD(NEW, "0.0.0.0/0 via 10.0.2.2");
    ADD(NEW, "0.0.0.0/0 via 10.0.2.3");
    ADD(NLM_F_CREATE, "0.0.0.0/0 via 10.0.2.2");
    ADD(NLM_F_CREATE, "0.0.0.0/0 via 10.0.2.3");
    ADD(NLM_F_CREATE | NLM_F_APPEND, "0.0.0.0/0 via 10.0.2.4");
    ADD(NEW, "0.0.0.0/0 via 10.0.2.5 metric 7");
    dump();
    get("8.8.8.8", 0);
    ADD(NLM_F_CREATE | NLM_F_REPLACE, "0.0.0.0/0 via 10.0.2.6");
    ADD(NLM_F_REPLACE, "0.0.0.0/0 via 10.0.2.6 metric 9");
    ADD(NLM_F_REPLACE, "10.77.0.0/16 dev 2");
    dump();
    DEL("0.0.0.0/0 via 10.0.2.2");
    DEL("0.0.0.0/0 via 10.0.2.99");
    DEL("0.0.0.0/0 metric 7");
    DEL("0.0.0.0/0");
    dump();
    ADD(NEW, "10.50.0.0/16 dev 2");
    ADD(NEW, "10.50.1.0/24 via 10.0.2.3 metric 3");
    ADD(NEW, "10.50.1.0/24 via 10.0.2.4 metric 2 proto 4");
    ADD(NEW, "10.50.2.1/24 dev 2");
    ADD(NEW, "10.50.2.0/33 dev 2");
    ADD(NEW, "10.50.2.0/24");
    ADD(NEW, "10.50.2.0/24 dev 9");
    ADD(NEW, "10.50.2.0/24 dev 2 src 10.0.2.99");
    ADD(NEW, "10.50.2.0/24 dev 2 src 127.0.0.1");
    ADD(NEW, "10.50.3.0/24 type 6");
    ADD(NEW, "10.50.4.0/24 type 7");
    ADD(NEW, "10.50.5.0/24 type 8");
    ADD(NEW, "10.50.6.0/24 type 9");
    ADD(NEW, "10.50.7.0/24 type 2 dev 2 scope 254");
    ADD(NEW, "10.50.8.0/24 dev 1");
    ADD(NEW, "10.50.9.0/24 dev 2 table 100");
    ADD(NEW, "10.0.2.64/26 via 10.0.2.7");
    ADD(NEW, "10.0.2.200/32 via 10.0.2.8");
    dump();
    static const char *const to[] = {"10.50.0.1", "10.50.1.1", "10.50.2.1", "10.50.3.1", "10.50.4.1", "10.50.5.1", "10.50.6.1", "10.50.7.1", "10.50.8.1", "10.50.9.1", "10.0.2.70", "10.0.2.200", "10.0.2.9", "10.0.2.15", "8.8.8.8", "255.255.255.255", "10.0.2.255", "224.1.1.1"};
    for (int i = 0; i < 18; i++) {
        get(to[i], 0);
        con(to[i]);
    }
    get("8.8.8.8", 2);
    get("10.0.2.15", 2);
    get("10.50.1.1", 1);
    puts("another address");
    printf("%s ", name(addr("eth0:1", SIOCSIFADDR, "192.168.5.5")));
    ADD(NEW, "10.60.0.0/16 via 192.168.5.1");
    ADD(NEW, "10.61.0.0/16 dev 2 src 192.168.5.5");
    dump();
    puts("without it");
    struct ifreq q;
    memset(&q, 0, sizeof q);
    strcpy(q.ifr_name, "eth0:1");
    ioctl(s, SIOCSIFFLAGS, &q);
    dump();
    puts("without any");
    addr("eth0", SIOCSIFADDR, "0.0.0.0");
    dump();
    con("10.0.2.2");
    addr("eth0", SIOCSIFADDR, "10.0.2.15");
    puts("back");
    dump();
    ADD(NEW, "10.50.3.0/24 type 6");
    ADD(NEW, "10.50.0.0/16 dev 2");
    flags("eth0", 0, IFF_UP);
    puts("down");
    dump();
    puts("no address, lo changes");
    flags("eth0", IFF_UP, 0);
    addr("eth0", SIOCSIFADDR, "0.0.0.0");
    ADD(NEW, "10.0.2.2/32 dev 2");
    addr("lo:1", SIOCSIFADDR, "10.9.0.1");
    addr("lo:1", SIOCSIFNETMASK, "255.255.255.0");
    dump();
    puts("to lo, not to the gateway");
    addr("eth0", SIOCSIFADDR, "10.0.2.15");
    addr("eth0", SIOCSIFNETMASK, "255.255.255.0");
    ADD(NEW, "0.0.0.0/0 via 10.0.2.2");
    leaks("8.8.4.4");
    ADD(NEW, "8.8.8.8/32 dev 1");
    leaks("8.8.8.8");
    leaks("10.9.0.77");
    puts("odd gateways");
    static const char *const odd[] = {"255.255.255.255", "224.0.0.5", "0.1.2.3", "240.1.1.1", "10.0.2.255"};
    char b[128];
    for (int i = 0; i < 5; i++) {
        sprintf(b, "10.%d.0.0/16 via %s dev 2 flags 4", 70 + i, odd[i]);
        ADD(NEW, b);
    }
    // On the link by a route.
    ADD(NEW, "255.255.255.255/32 dev 2 scope 253");
    ADD(NEW, "224.0.0.5/32 dev 2 scope 253");
    ADD(NEW, "0.1.2.0/24 dev 2 scope 253");
    for (int i = 0; i < 3; i++) {
        sprintf(b, "10.%d.0.0/16 via %s", 80 + i, odd[i]);
        ADD(NEW, b);
        sprintf(b, "10.%d.0.1", 80 + i);
        frame(b);
    }
    puts("TEST PASS routes");
}
