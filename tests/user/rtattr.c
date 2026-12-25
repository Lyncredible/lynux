// Route attributes over netlink: metrics, lifetimes, router preference and
// several next hops, for IPv4 and IPv6, and how routes are told of.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static struct { struct nlmsghdr h; char b[4000]; } q;
static int nl, eth;
static const char *name(int e) { return e ? strerrorname_np(e) : "ok"; }
static void head(int type, int flags, const void *body, int n) {
    memset(&q, 0, sizeof q);
    q.h.nlmsg_type = type;
    q.h.nlmsg_flags = NLM_F_REQUEST | flags;
    q.h.nlmsg_len = NLMSG_LENGTH(n);
    memcpy(q.b, body, n);
}
static struct rtattr *put(int type, const void *v, int n) {
    struct rtattr *r = (void *)((char *)&q + NLMSG_ALIGN(q.h.nlmsg_len));
    r->rta_type = type;
    r->rta_len = RTA_LENGTH(n);
    if (n)
        memcpy(RTA_DATA(r), v, n);
    q.h.nlmsg_len = NLMSG_ALIGN(q.h.nlmsg_len) + RTA_ALIGN(r->rta_len);
    return r;
}
static void end(struct rtattr *r) { r->rta_len = (char *)&q + q.h.nlmsg_len - (char *)r; }
static void num(int type, unsigned v) { put(type, &v, 4); }
static void ip(int type, int fam, const char *s) {
    char b[16];
    inet_pton(fam, s, b);
    put(type, b, fam == AF_INET ? 4 : 16);
}

static void attrs(struct rtattr *r, int n, int fam) {
    for (; RTA_OK(r, n); r = RTA_NEXT(r, n)) {
        char t[64];
        unsigned char *d = RTA_DATA(r);
        int k = RTA_PAYLOAD(r), ty = r->rta_type & 0x3fff;
        printf(" %d%s=", ty, r->rta_type & 0x8000 ? "n" : "");
        if (ty == RTA_METRICS) {
            printf("[");
            int m = k;
            for (struct rtattr *x = (void *)d; RTA_OK(x, m); x = RTA_NEXT(x, m))
                if (RTA_PAYLOAD(x) == 4 && x->rta_type != 16)
                    printf(" %d:%u", x->rta_type, *(unsigned *)RTA_DATA(x));
                else
                    printf(" %d:%.*s", x->rta_type, (int)RTA_PAYLOAD(x), (char *)RTA_DATA(x));
            printf(" ]");
        } else if (ty == RTA_MULTIPATH) {
            printf("[");
            int m = k;
            for (struct rtnexthop *h = (void *)d; RTNH_OK(h, m); m -= RTNH_ALIGN(h->rtnh_len), h = RTNH_NEXT(h)) {
                printf(" {if %d weight %d flags %x", h->rtnh_ifindex, h->rtnh_hops, h->rtnh_flags);
                attrs(RTNH_DATA(h), h->rtnh_len - sizeof *h, fam);
                printf("}");
            }
            printf(" ]");
        } else if (ty == RTA_CACHEINFO) {
            struct rta_cacheinfo *c = (void *)d;
            printf("exp %d err %d", (c->rta_expires + 50) / 100, c->rta_error);
        } else if (k == 4 && (fam == AF_INET6 || ty != RTA_DST && ty != RTA_GATEWAY && ty != RTA_PREFSRC))
            printf("%u", *(unsigned *)d);
        else if (k == 4 || k == 16)
            printf("%s", inet_ntop(k == 4 ? AF_INET : AF_INET6, d, t, sizeof t));
        else
            for (int i = 0; i < k; i++)
                printf("%02x", d[i]);
    }
}

// Print what arrives on `s`: routes and errors, of `table` only if set.
static void drain(int s, const char *w, int table) {
    static char b[65536];
    struct pollfd p = {s, POLLIN, 0};
    while (poll(&p, 1, 40) > 0) {
        int n = recv(s, b, sizeof b, 0);
        for (struct nlmsghdr *h = (void *)b; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
            struct rtmsg *m = NLMSG_DATA(h);
            if (h->nlmsg_type == NLMSG_ERROR) {
                int *e = NLMSG_DATA(h);
                struct nlmsghdr *in = (void *)(e + 1);
                printf(" %s", name(-*e));
                if (h->nlmsg_flags & NLM_F_ACK_TLVS) {
                    struct rtattr *r = (void *)((char *)h + NLMSG_ALIGN(20 + (h->nlmsg_flags & NLM_F_CAPPED ? 16 : in->nlmsg_len)));
                    int k = (char *)h + h->nlmsg_len - (char *)r;
                    for (; RTA_OK(r, k); r = RTA_NEXT(r, k))
                        if (r->rta_type == NLMSGERR_ATTR_MSG)
                            printf(" \"%s\"", (char *)RTA_DATA(r));
                        else if (r->rta_type == NLMSGERR_ATTR_OFFS)
                            printf(" at %d", *(int *)RTA_DATA(r));
                }
                puts("");
            } else if (h->nlmsg_type == RTM_NEWROUTE || h->nlmsg_type == RTM_DELROUTE) {
                if (table && m->rtm_table != table)
                    continue;
                printf("    %s%s /%d table %d proto %d scope %d type %d flags %x", w, h->nlmsg_type == RTM_NEWROUTE ? "" : " del", m->rtm_dst_len, m->rtm_table, m->rtm_protocol, m->rtm_scope, m->rtm_type, m->rtm_flags);
                if (h->nlmsg_flags & ~NLM_F_MULTI)
                    printf(" (%x)", h->nlmsg_flags);
                attrs(RTM_RTA(m), h->nlmsg_len - NLMSG_LENGTH(sizeof *m), m->rtm_family);
                puts("");
            }
        }
    }
}

static int fam;
static void dump(void) {
    struct nlmsghdr h = q.h;
    head(RTM_GETROUTE, NLM_F_DUMP, &(struct rtmsg){.rtm_family = fam}, sizeof(struct rtmsg));
    send(nl, &q, q.h.nlmsg_len, 0);
    drain(nl, "has", 99);
    q.h = h;
}
static int ev;
// Send what was built, with table 99 told of and shown after.
static void go(const char *w) {
    printf("  %s:", w);
    send(nl, &q, q.h.nlmsg_len, 0);
    drain(nl, "", 0);
    drain(ev, "told", 99);
}
static void start(int type, int flags, const char *dst, int plen) {
    struct rtmsg m = {.rtm_family = fam, .rtm_dst_len = plen, .rtm_table = 99, .rtm_protocol = RTPROT_STATIC, .rtm_type = RTN_UNICAST};
    if (type == RTM_DELROUTE)
        m.rtm_protocol = m.rtm_type = 0, m.rtm_scope = RT_SCOPE_NOWHERE;
    else if (fam == AF_INET && flags & 1 << 16)
        m.rtm_scope = RT_SCOPE_LINK;
    head(type, NLM_F_ACK | (flags & 0xffff), &m, sizeof m);
    ip(RTA_DST, fam, dst);
}
#define NEW (NLM_F_CREATE | NLM_F_EXCL)
#define LINK (1 << 16)
static const char *D(int i) {
    static char b[4][40];
    static int k;
    k = (k + 1) % 4;
    sprintf(b[k], fam == AF_INET ? "10.9.%d.0" : "fd09:%d::", i);
    return b[k];
}
static const char *G(int i) {
    static char b[4][40];
    static int k;
    k = (k + 1) % 4;
    sprintf(b[k], fam == AF_INET ? "10.1.1.%d" : "fd01::%d", i);
    return b[k];
}
static int P(void) { return fam == AF_INET ? 24 : 32; }
static void del(int i) {
    start(RTM_DELROUTE, 0, D(i), P());
    go("del");
}
static void hop(int oif, int weight, int flags, const char *gw) {
    struct rtnexthop h = {.rtnh_len = sizeof h, .rtnh_ifindex = oif, .rtnh_hops = weight, .rtnh_flags = flags};
    char *p = (char *)&q + NLMSG_ALIGN(q.h.nlmsg_len);
    q.h.nlmsg_len = NLMSG_ALIGN(q.h.nlmsg_len) + sizeof h;
    if (gw)
        ip(RTA_GATEWAY, fam, gw);
    h.rtnh_len = (char *)&q + q.h.nlmsg_len - p;
    memcpy(p, &h, sizeof h);
}

static void metrics(void) {
    puts(" metrics");
    static const struct { const char *w; int t; unsigned v; } M[] = {{"mtu", RTAX_MTU, 1400}, {"mtu 100000", RTAX_MTU, 100000}, {"window", RTAX_WINDOW, 5000}, {"rtt", RTAX_RTT, 800}, {"ssthresh", RTAX_SSTHRESH, 9}, {"cwnd", RTAX_CWND, 7}, {"advmss", RTAX_ADVMSS, 1000}, {"advmss 70000", RTAX_ADVMSS, 70000}, {"hoplimit", RTAX_HOPLIMIT, 33}, {"hoplimit 300", RTAX_HOPLIMIT, 300}, {"initcwnd", RTAX_INITCWND, 20}, {"features", RTAX_FEATURES, 1}, {"features 128", RTAX_FEATURES, 128}, {"rto_min", RTAX_RTO_MIN, 50}, {"quickack", RTAX_QUICKACK, 1}, {"type 0", 0, 5}, {"type 18", 18, 5}, {"type 40", 40, 5}, {"mtu 0", RTAX_MTU, 0}};
    for (unsigned i = 0; i < sizeof M / sizeof *M; i++) {
        start(RTM_NEWROUTE, NEW | LINK, D(1), P());
        num(RTA_OIF, eth);
        struct rtattr *r = put(RTA_METRICS, 0, 0);
        num(M[i].t, M[i].v);
        end(r);
        go(M[i].w);
        dump();
        del(1);
    }
    start(RTM_NEWROUTE, NEW | LINK, D(1), P());
    num(RTA_OIF, eth);
    struct rtattr *r = put(RTA_METRICS, 0, 0);
    num(RTAX_HOPLIMIT, 9);
    num(RTAX_MTU, 1300);
    num(RTAX_MTU, 1200);
    put(RTAX_CC_ALGO, "cubic", 6);
    end(r);
    go("several");
    dump();
    start(RTM_NEWROUTE, NEW | LINK, D(2), P());
    num(RTA_OIF, eth);
    r = put(RTA_METRICS, 0, 0);
    put(RTAX_CC_ALGO, "nosuch", 7);
    end(r);
    go("unknown congestion control");
    start(RTM_NEWROUTE, NEW | LINK, D(2), P());
    num(RTA_OIF, eth);
    r = put(RTA_METRICS, 0, 0);
    put(RTAX_MTU, "ab", 2);
    end(r);
    go("short mtu");
    // Without metrics, and changed ones.
    start(RTM_NEWROUTE, NEW | LINK, D(1), P());
    num(RTA_OIF, eth);
    go("again");
    start(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE | LINK, D(1), P());
    num(RTA_OIF, eth);
    r = put(RTA_METRICS, 0, 0);
    num(RTAX_MTU, 1280);
    end(r);
    go("replaced");
    dump();
    del(1);
}

static void lives(void) {
    puts(" lifetimes and preference");
    static const int E[] = {100, 0, -1, 1, 1000000};
    for (int i = 0; i < 5; i++) {
        char w[30];
        start(RTM_NEWROUTE, NEW | LINK, D(1), P());
        num(RTA_OIF, eth);
        num(RTA_EXPIRES, E[i]);
        sprintf(w, "expires %d", E[i]);
        go(w);
        dump();
        if (E[i] == 1) {
            sleep(3);
            puts("  3 s later");
            drain(ev, "told", 99);
            dump();
        }
        del(1);
    }
    for (int i = 0; i < 5; i++) {
        char w[30];
        start(RTM_NEWROUTE, NEW | LINK, D(1), P());
        num(RTA_OIF, eth);
        put(RTA_PREF, &i, 1);
        sprintf(w, "preference %d", i);
        go(w);
        dump();
        del(1);
    }
    start(RTM_NEWROUTE, NEW | LINK, D(1), P());
    num(RTA_OIF, eth);
    num(RTA_EXPIRES, 100);
    go("expires 100");
    start(RTM_NEWROUTE, NLM_F_CREATE | LINK, D(1), P());
    num(RTA_OIF, eth);
    num(RTA_EXPIRES, 200);
    go("again, expires 200");
    dump();
    start(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE | LINK, D(1), P());
    num(RTA_OIF, eth);
    num(RTA_EXPIRES, 50);
    go("replaced, expires 50");
    dump();
    del(1);
}

static void multipath(void) {
    puts(" next hops");
    struct rtattr *r;
#define MP(w, f, i, ...) do { start(RTM_NEWROUTE, f, D(i), P()); r = put(RTA_MULTIPATH, 0, 0); __VA_ARGS__; end(r); go(w); } while (0)
    MP("two", NEW, 1, hop(0, 0, 0, G(2)), hop(eth, 4, 0, G(3)));
    dump();
    MP("again", NEW, 1, hop(0, 0, 0, G(2)), hop(eth, 4, 0, G(3)));
    MP("replaced by three", NLM_F_CREATE | NLM_F_REPLACE, 1, hop(eth, 0, 0, G(4)), hop(eth, 0, 0, G(5)), hop(eth, 255, 0, G(6)));
    dump();
    MP("appended", NLM_F_CREATE | NLM_F_APPEND, 1, hop(eth, 0, 0, G(7)), hop(eth, 0, 0, G(8)));
    dump();
    start(RTM_DELROUTE, 0, D(1), P());
    ip(RTA_GATEWAY, fam, G(5));
    go("del by one gateway");
    dump();
    start(RTM_DELROUTE, 0, D(1), P());
    r = put(RTA_MULTIPATH, 0, 0);
    hop(eth, 0, 0, G(4));
    hop(eth, 0, 0, G(6));
    end(r);
    go("del two of them");
    dump();
    del(1);
    dump();
    del(1);
    MP("two again", NEW, 1, hop(eth, 0, 0, G(2)), hop(eth, 0, 0, G(3)));
    MP("another", NLM_F_CREATE, 1, hop(eth, 0, 0, G(4)), hop(eth, 0, 0, G(5)));
    MP("another, one known", NLM_F_CREATE, 1, hop(eth, 0, 0, G(6)), hop(eth, 0, 0, G(5)));
    dump();
    del(1);
    dump();
    del(1);
    del(1);
    MP("one", NEW, 1, hop(eth, 3, 0, G(2)));
    dump();
    del(1);
    MP("the same twice", NEW, 1, hop(eth, 0, 0, G(2)), hop(eth, 0, 0, G(2)));
    dump();
    del(1);
    MP("one far away", NEW, 1, hop(eth, 0, 0, G(2)), hop(0, 0, 0, fam == AF_INET ? "10.77.1.1" : "fd77::1"));
    dump();
    MP("link 77", NEW, 1, hop(77, 0, 0, G(2)), hop(eth, 0, 0, G(3)));
    MP("onlink", NEW, 1, hop(eth, 0, RTNH_F_ONLINK, fam == AF_INET ? "10.77.1.1" : "fd77::1"), hop(eth, 0, 0, G(3)));
    dump();
    del(1);
    MP("dead", NEW, 1, hop(eth, 0, RTNH_F_DEAD, G(2)), hop(eth, 0, 0, G(3)));
    dump();
    del(1);
    MP("without gateway", NEW | LINK, 1, hop(eth, 0, 0, 0), hop(eth, 0, 0, G(3)));
    dump();
    del(1);
    MP("only links", NEW | LINK, 1, hop(eth, 0, 0, 0), hop(1, 0, 0, 0));
    dump();
    del(1);
    // One way goes down with lo.
    if (fam == AF_INET) {
        struct ifreq f = {.ifr_name = "lo"};
        int c = socket(AF_INET, SOCK_DGRAM, 0);
        for (int i = 1; i >= -1; i -= 1) {
            f.ifr_flags = i ? IFF_UP | IFF_LOOPBACK : 0;
            ioctl(c, SIOCSIFFLAGS, &f);
            usleep(100000);
            if (i == 1)
                MP("links", NEW | LINK, 1, hop(eth, 0, 0, 0), hop(1, 2, 0, 0));
            printf("  lo %s\n", i ? "up" : "down");
            drain(ev, "told", 99);
            dump();
        }
        close(c);
        del(1);
    }
    MP("none", NEW, 1, (void)0);
    MP("cut short", NEW, 1, hop(eth, 0, 0, G(2)), ((struct rtnexthop *)RTA_DATA(r))->rtnh_len = 200);
    MP("length 4", NEW, 1, hop(eth, 0, 0, G(2)), ((struct rtnexthop *)RTA_DATA(r))->rtnh_len = 4);
    start(RTM_NEWROUTE, NEW, D(1), P());
    ip(RTA_GATEWAY, fam, G(9));
    num(RTA_OIF, eth);
    r = put(RTA_MULTIPATH, 0, 0);
    hop(eth, 0, 0, G(2));
    hop(eth, 0, 0, G(3));
    end(r);
    go("and a gateway");
    dump();
    del(1);
    start(RTM_NEWROUTE, NEW, D(1), P());
    r = put(RTA_MULTIPATH, 0, 0);
    hop(eth, 0, 0, G(2));
    hop(eth, 1, 0, G(3));
    end(r);
    r = put(RTA_METRICS, 0, 0);
    num(RTAX_MTU, 1400);
    end(r);
    num(RTA_PRIORITY, 7);
    ip(RTA_PREFSRC, fam, G(1));
    num(RTA_EXPIRES, 100);
    go("with everything");
    dump();
    del(1);
    // Metrics in a lookup.
    start(RTM_NEWROUTE, NEW, D(5), P());
    ((struct rtmsg *)q.b)->rtm_table = RT_TABLE_MAIN;
    ip(RTA_GATEWAY, fam, G(2));
    r = put(RTA_METRICS, 0, 0);
    num(RTAX_MTU, 1400);
    num(RTAX_INITCWND, 5);
    end(r);
    go("in the main table");
    head(RTM_GETROUTE, 0, &(struct rtmsg){.rtm_family = fam, .rtm_dst_len = fam == AF_INET ? 32 : 128}, sizeof(struct rtmsg));
    ip(RTA_DST, fam, fam == AF_INET ? "10.9.5.1" : "fd09:5::1");
    go("get");
    start(RTM_DELROUTE, 0, D(5), P());
    ((struct rtmsg *)q.b)->rtm_table = RT_TABLE_MAIN;
    go("del");
    // Which way a lookup goes.
    start(RTM_NEWROUTE, NEW, D(5), P());
    ((struct rtmsg *)q.b)->rtm_table = RT_TABLE_MAIN;
    r = put(RTA_MULTIPATH, 0, 0);
    hop(eth, 0, 0, G(2));
    hop(eth, 0, 0, G(3));
    end(r);
    go("in the main table");
    int seen = 0;
    for (int i = 1; i < 40; i++) {
        char a[40];
        static char b[4000];
        sprintf(a, fam == AF_INET ? "10.9.5.%d" : "fd09:5::%d", i);
        head(RTM_GETROUTE, 0, &(struct rtmsg){.rtm_family = fam, .rtm_dst_len = fam == AF_INET ? 32 : 128}, sizeof(struct rtmsg));
        ip(RTA_DST, fam, a);
        send(nl, &q, q.h.nlmsg_len, 0);
        int n = recv(nl, b, sizeof b, 0);
        struct nlmsghdr *h = (void *)b;
        if (!NLMSG_OK(h, n) || h->nlmsg_type != RTM_NEWROUTE)
            continue;
        int k = h->nlmsg_len - NLMSG_LENGTH(sizeof(struct rtmsg));
        for (struct rtattr *x = RTM_RTA(NLMSG_DATA(h)); RTA_OK(x, k); x = RTA_NEXT(x, k))
            if (x->rta_type == RTA_GATEWAY)
                seen |= 1 << ((unsigned char *)RTA_DATA(x))[RTA_PAYLOAD(x) - 1];
    }
    printf("  gateways used: %x\n", seen);
    start(RTM_DELROUTE, 0, D(5), P());
    ((struct rtmsg *)q.b)->rtm_table = RT_TABLE_MAIN;
    go("del");
}

int main(void) {
    int one = 1, g[] = {RTNLGRP_IPV4_ROUTE, RTNLGRP_IPV6_ROUTE};
    setbuf(stdout, NULL);
    struct ifreq r = {.ifr_name = "eth0", .ifr_flags = IFF_UP | IFF_BROADCAST | IFF_MULTICAST};
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    ioctl(c, SIOCSIFFLAGS, &r);
    eth = if_nametoindex("eth0");
    printf("eth0 %d\n", eth);
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    setsockopt(nl, SOL_NETLINK, NETLINK_EXT_ACK, &one, 4);
    head(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE, &(struct ifaddrmsg){AF_INET, 24, 0, 0, eth}, sizeof(struct ifaddrmsg));
    ip(IFA_LOCAL, AF_INET, "10.1.1.1");
    go("10.1.1.1");
    head(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE, &(struct ifaddrmsg){AF_INET6, 64, IFA_F_NODAD, 0, eth}, sizeof(struct ifaddrmsg));
    ip(IFA_LOCAL, AF_INET6, "fd01::1");
    go("fd01::1");
    sleep(1);
    ev = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    bind(ev, (void *)&(struct sockaddr_nl){.nl_family = AF_NETLINK}, sizeof(struct sockaddr_nl));
    for (int i = 0; i < 2; i++)
        setsockopt(ev, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &g[i], 4);
    for (int i = 0; i < 2; i++) {
        fam = i ? AF_INET6 : AF_INET;
        printf("%s\n", i ? "IPv6" : "IPv4");
        metrics();
        lives();
        multipath();
    }
    puts("TEST PASS rtattr");
}
