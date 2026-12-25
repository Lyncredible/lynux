// What NETLINK_CAP_ACK, NETLINK_EXT_ACK and NETLINK_GET_STRICT_CHK change in
// rtnetlink's answers, and NLM_F_ECHO.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_addr.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static struct { struct nlmsghdr h; char b[1000]; } q;
static int nl;
static const char *name(int e) { return e ? strerrorname_np(e) : "ok"; }

static void head(int type, int flags, const void *body, int n) {
    memset(&q, 0, sizeof q);
    q.h.nlmsg_type = type;
    q.h.nlmsg_flags = NLM_F_REQUEST | flags;
    q.h.nlmsg_seq = 7;
    q.h.nlmsg_len = NLMSG_LENGTH(n);
    memcpy(q.b, body, n);
}
static void put(int type, const void *v, int n) {
    struct rtattr *r = (void *)((char *)&q + NLMSG_ALIGN(q.h.nlmsg_len));
    r->rta_type = type;
    r->rta_len = RTA_LENGTH(n);
    memcpy(RTA_DATA(r), v, n);
    q.h.nlmsg_len = NLMSG_ALIGN(q.h.nlmsg_len) + RTA_ALIGN(r->rta_len);
}
static void ip(int type, int fam, const char *s) {
    char b[16];
    inet_pton(fam, s, b);
    put(type, b, fam == AF_INET ? 4 : 16);
}

static void ext(struct nlmsghdr *h, int off) {
    char *p = (char *)h + NLMSG_ALIGN(off), *end = (char *)h + h->nlmsg_len;
    while (p + 4 <= end) {
        struct nlattr *a = (void *)p;
        int t = a->nla_type & NLA_TYPE_MASK;
        if (a->nla_len < 4)
            break;
        if (t == NLMSGERR_ATTR_MSG)
            printf(" \"%.*s\"", a->nla_len - 4, p + 4);
        else if (t == NLMSGERR_ATTR_OFFS || t == NLMSGERR_ATTR_MISS_TYPE || t == NLMSGERR_ATTR_MISS_NEST)
            printf(" %s %d", t == NLMSGERR_ATTR_OFFS ? "at" : t == NLMSGERR_ATTR_MISS_TYPE ? "missing" : "nest", *(int *)(p + 4));
        else {
            printf(" policy%s ", a->nla_type & NLA_F_NESTED ? "" : ", not nested");
            for (int i = 4; i < a->nla_len; i++)
                printf("%02x", (unsigned char)p[i]);
        }
        p += NLA_ALIGN(a->nla_len);
    }
}

// Send it, and show the answers: the errors in full, others by type.
static void ask(const char *w) {
    static char b[65536];
    struct pollfd p = {nl, POLLIN, 0};
    printf("  %s:", w);
    if (send(nl, &q, q.h.nlmsg_len, 0) < 0)
        printf(" send %s", name(errno));
    int last = -1, count = 0;
    while (poll(&p, 1, 1) > 0) {
        int n = recv(nl, b, sizeof b, 0);
        if (n < 0) {
            printf(" recv %s", name(errno));
            break;
        }
        for (struct nlmsghdr *h = (void *)b; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
            int *e = NLMSG_DATA(h);
            if (count && last != h->nlmsg_type)
                printf(" %d*%d", last, count), count = 0;
            if (h->nlmsg_type == NLMSG_ERROR) {
                printf(" [%s flags %x len %d", name(-*e), h->nlmsg_flags, h->nlmsg_len);
                struct nlmsghdr *in = (void *)(e + 1);
                printf(" of %d", in->nlmsg_len);
                if (h->nlmsg_flags & NLM_F_ACK_TLVS)
                    ext(h, 20 + (h->nlmsg_flags & NLM_F_CAPPED ? 16 : in->nlmsg_len));
                printf("]");
            } else if (h->nlmsg_type == NLMSG_DONE) {
                printf(" [done %s flags %x len %d", name(-*e), h->nlmsg_flags, h->nlmsg_len);
                if (h->nlmsg_flags & NLM_F_ACK_TLVS)
                    ext(h, 20);
                printf("]");
            } else {
                last = h->nlmsg_type;
                count++;
                if (h->nlmsg_flags & ~NLM_F_MULTI)
                    printf(" (flags %x)", h->nlmsg_flags);
                // A lookup's answer: the header and the attributes.
                struct rtmsg *m = NLMSG_DATA(h);
                if (h->nlmsg_type == RTM_NEWROUTE && !(h->nlmsg_flags & (NLM_F_MULTI | NLM_F_CREATE))) {
                    printf(" {/%d from /%d table %d proto %d scope %d type %d flags %x:", m->rtm_dst_len, m->rtm_src_len, m->rtm_table, m->rtm_protocol, m->rtm_scope, m->rtm_type, m->rtm_flags);
                    int k = h->nlmsg_len - NLMSG_LENGTH(sizeof *m);
                    for (struct rtattr *r = RTM_RTA(m); RTA_OK(r, k); r = RTA_NEXT(r, k)) {
                        printf(" %d=", r->rta_type);
                        for (unsigned i = 0; i < RTA_PAYLOAD(r); i++)
                            // Not the uses and times.
                            if (r->rta_type == RTA_CACHEINFO && (i < 8 || i >= 24))
                                printf("..");
                            else
                                printf("%02x", ((unsigned char *)RTA_DATA(r))[i]);
                    }
                    printf("}");
                }
            }
        }
    }
    if (count)
        printf(" %d*%d", last, count);
    puts("");
}

static struct ifaddrmsg A(int fam, int plen, int index) {
    return (struct ifaddrmsg){.ifa_family = fam, .ifa_prefixlen = plen, .ifa_index = index};
}
#define HEAD(t, f, ...) do { __typeof__(__VA_ARGS__) x_ = __VA_ARGS__; head(t, f, &x_, sizeof x_); } while (0)

static void all(void) {
    int one = 1, no = 77, big = 100000;
    struct rtmsg r4 = {.rtm_family = AF_INET, .rtm_dst_len = 24, .rtm_table = RT_TABLE_MAIN, .rtm_protocol = RTPROT_BOOT, .rtm_type = RTN_UNICAST, .rtm_scope = RT_SCOPE_LINK};
    struct rtmsg r6 = {.rtm_family = AF_INET6, .rtm_dst_len = 64, .rtm_table = RT_TABLE_MAIN, .rtm_protocol = RTPROT_BOOT, .rtm_type = RTN_UNICAST};
    struct ifinfomsg li = {.ifi_index = 1}, bad = {.ifi_index = 77};
    // Addresses.
    HEAD(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, A(AF_INET, 24, 1)); ip(IFA_LOCAL, AF_INET, "10.9.0.1"); ask("add 10.9.0.1");
    ask("again");
    HEAD(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ECHO, A(AF_INET, 24, 1)); ip(IFA_LOCAL, AF_INET, "10.9.1.1"); ask("add 10.9.1.1, echo");
    HEAD(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE, A(AF_INET, 24, 1)); ask("add none");
    HEAD(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE, A(AF_INET, 33, 1)); ip(IFA_LOCAL, AF_INET, "10.9.0.2"); ask("add /33");
    HEAD(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE, A(AF_INET, 24, 77)); ip(IFA_LOCAL, AF_INET, "10.9.0.2"); ask("add on none");
    HEAD(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE, A(AF_INET, 24, 1)); put(IFA_LOCAL, "abc", 2); ask("add short");
    HEAD(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE, A(AF_INET, 24, 1)); ip(IFA_LOCAL, AF_INET, "10.9.0.2"); struct ifa_cacheinfo c = {.ifa_valid = 5, .ifa_prefered = 9}; put(IFA_CACHEINFO, &c, sizeof c); ask("add prefer longer");
    c.ifa_valid = c.ifa_prefered = 0;
    HEAD(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE, A(AF_INET, 24, 1)); ip(IFA_LOCAL, AF_INET, "10.9.0.2"); put(IFA_CACHEINFO, &c, sizeof c); ask("add for 0 s");
    HEAD(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE, A(AF_INET, 24, 1)); ip(IFA_LOCAL, AF_INET, "10.9.0.2"); put(IFA_LABEL, "a-label-too-long-for-it", 24); ask("add long label");
    HEAD(RTM_DELADDR, NLM_F_ACK, A(AF_INET, 24, 1)); ip(IFA_LOCAL, AF_INET, "10.9.7.7"); ask("del missing");
    HEAD(RTM_DELADDR, NLM_F_ACK, A(AF_INET, 24, 77)); ip(IFA_LOCAL, AF_INET, "10.9.0.1"); ask("del on none");
    HEAD(RTM_DELADDR, NLM_F_ACK | NLM_F_ECHO, A(AF_INET, 24, 1)); ip(IFA_LOCAL, AF_INET, "10.9.1.1"); ask("del, echo");
    HEAD(RTM_DELADDR, 0, A(AF_INET, 24, 1)); ip(IFA_LOCAL, AF_INET, "10.9.0.1"); ask("del, no ack");
    HEAD(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, A(AF_INET6, 64, 1)); ip(IFA_LOCAL, AF_INET6, "fd09::1"); ask("add fd09::1");
    ask("again");
    HEAD(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE, A(AF_INET6, 64, 1)); ask("add none");
    HEAD(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE, A(AF_INET6, 129, 1)); ip(IFA_LOCAL, AF_INET6, "fd09::2"); ask("add /129");
    HEAD(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE, A(AF_INET6, 64, 77)); ip(IFA_LOCAL, AF_INET6, "fd09::2"); ask("add on none");
    HEAD(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE, A(AF_INET6, 64, 1)); ip(IFA_LOCAL, AF_INET6, "fd09::2"); put(IFA_CACHEINFO, &c, sizeof c); ask("add for 0 s");
    HEAD(RTM_DELADDR, NLM_F_ACK, A(AF_INET6, 64, 1)); ip(IFA_LOCAL, AF_INET6, "fd09::7"); ask("del missing");
    HEAD(RTM_DELADDR, NLM_F_ACK, A(AF_INET6, 64, 77)); ip(IFA_LOCAL, AF_INET6, "fd09::1"); ask("del on none");
    HEAD(RTM_DELADDR, NLM_F_ACK, A(AF_INET6, 64, 1)); ip(IFA_LOCAL, AF_INET6, "fd09::1"); ask("del");
    // Routes.
    HEAD(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, r4); ip(RTA_DST, AF_INET, "10.8.0.0"); put(RTA_OIF, &one, 4); ask("route 10.8.0.0");
    ask("again");
    HEAD(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE | NLM_F_ECHO, r4); ip(RTA_DST, AF_INET, "10.8.1.0"); put(RTA_OIF, &one, 4); ask("route, echo");
    HEAD(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE, r4); ip(RTA_DST, AF_INET, "10.8.0.1"); put(RTA_OIF, &one, 4); ask("route with host bits");
    HEAD(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE, r4); ip(RTA_DST, AF_INET, "10.8.2.0"); put(RTA_OIF, &no, 4); ask("route on none");
    HEAD(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE, r4); ip(RTA_DST, AF_INET, "10.8.2.0"); ask("route nowhere");
    HEAD(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE, r4); ip(RTA_DST, AF_INET, "10.8.2.0"); ip(RTA_GATEWAY, AF_INET, "10.200.0.1"); ask("route by far gateway");
    r4.rtm_scope = 0;
    HEAD(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE, r4); ip(RTA_DST, AF_INET, "10.8.2.0"); ip(RTA_GATEWAY, AF_INET, "10.200.0.1"); ask("route by far gateway, scope 0");
    HEAD(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE, r4); ip(RTA_DST, AF_INET, "10.8.2.0"); put(RTA_OIF, &one, 4); ip(RTA_PREFSRC, AF_INET, "9.9.9.9"); ask("route bad source");
    r4.rtm_dst_len = 33;
    HEAD(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE, r4); ip(RTA_DST, AF_INET, "10.8.2.0"); put(RTA_OIF, &one, 4); ask("route /33");
    r4.rtm_dst_len = 24, r4.rtm_type = 99;
    HEAD(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE, r4); ip(RTA_DST, AF_INET, "10.8.2.0"); put(RTA_OIF, &one, 4); ask("route type 99");
    r4.rtm_type = 0, r4.rtm_scope = RT_SCOPE_NOWHERE;
    HEAD(RTM_DELROUTE, NLM_F_ACK, r4); ip(RTA_DST, AF_INET, "10.8.9.0"); ask("del missing");
    HEAD(RTM_DELROUTE, NLM_F_ACK | NLM_F_ECHO, r4); ip(RTA_DST, AF_INET, "10.8.1.0"); ask("del, echo");
    HEAD(RTM_DELROUTE, NLM_F_ACK, r4); ip(RTA_DST, AF_INET, "10.8.0.0"); ask("del");
    HEAD(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, r6); ip(RTA_DST, AF_INET6, "fd08::"); put(RTA_OIF, &one, 4); ask("route fd08::");
    ask("again");
    HEAD(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE, r6); ip(RTA_DST, AF_INET6, "fd08:1::"); put(RTA_OIF, &no, 4); ask("route on none");
    HEAD(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE, r6); ip(RTA_DST, AF_INET6, "fd08:1::"); ip(RTA_GATEWAY, AF_INET6, "fd77::1"); ask("route by far gateway");
    HEAD(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE, r6); ip(RTA_DST, AF_INET6, "fd08:1::"); ip(RTA_GATEWAY, AF_INET6, "fe80::1"); ask("route by link-local gateway");
    HEAD(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE, r6); ip(RTA_DST, AF_INET6, "fd08:1::"); ask("route nowhere");
    HEAD(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE, r6); ip(RTA_DST, AF_INET6, "fd08:1::"); put(RTA_OIF, &one, 4); ip(RTA_PREFSRC, AF_INET6, "fd99::9"); ask("route bad source");
    r6.rtm_dst_len = 129;
    HEAD(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE, r6); ip(RTA_DST, AF_INET6, "fd08:1::"); put(RTA_OIF, &one, 4); ask("route /129");
    r6.rtm_dst_len = 64;
    HEAD(RTM_DELROUTE, NLM_F_ACK, r6); ip(RTA_DST, AF_INET6, "fd08:9::"); ask("del missing");
    HEAD(RTM_DELROUTE, NLM_F_ACK | NLM_F_ECHO, r6); ip(RTA_DST, AF_INET6, "fd08::"); ask("del, echo");
    // Links.
    HEAD(RTM_SETLINK, NLM_F_ACK, bad); ask("set link 77");
    HEAD(RTM_SETLINK, NLM_F_ACK, li); put(IFLA_MTU, &big, 4); ask("mtu 100000");
    big = -5;
    HEAD(RTM_SETLINK, NLM_F_ACK, li); put(IFLA_MTU, &big, 4); ask("mtu -5");
    big = 65536;
    HEAD(RTM_SETLINK, NLM_F_ACK, li); put(IFLA_MTU, &big, 4); ask("mtu 65536");
    HEAD(RTM_GETLINK, NLM_F_ACK, bad); ask("get link 77");
    HEAD(RTM_GETLINK, NLM_F_ACK, li); ask("get link 1");
    HEAD(RTM_GETLINK, 0, (struct ifinfomsg){0}); ask("get link 0");
    // Dumps.
    HEAD(RTM_GETLINK, NLM_F_DUMP, (struct ifinfomsg){0}); ask("links");
    HEAD(RTM_GETLINK, NLM_F_DUMP | NLM_F_ACK, (struct ifinfomsg){0}); ask("links, ack");
    HEAD(RTM_GETLINK, NLM_F_DUMP, li); ask("links of 1");
    HEAD(RTM_GETLINK, NLM_F_DUMP, (struct rtgenmsg){0}); ask("links, short header");
    HEAD(RTM_GETADDR, NLM_F_DUMP, (struct ifaddrmsg){0}); ask("addresses");
    HEAD(RTM_GETADDR, NLM_F_DUMP, A(AF_INET, 0, 1)); ask("addresses of 1");
    HEAD(RTM_GETADDR, NLM_F_DUMP, A(AF_INET, 0, 77)); ask("addresses of 77");
    HEAD(RTM_GETADDR, NLM_F_DUMP, A(AF_INET6, 0, 77)); ask("IPv6 addresses of 77");
    HEAD(RTM_GETADDR, NLM_F_DUMP, A(AF_INET, 24, 0)); ask("addresses, /24");
    HEAD(RTM_GETADDR, NLM_F_DUMP, A(AF_INET6, 24, 0)); ask("IPv6 addresses, /24");
    HEAD(RTM_GETADDR, NLM_F_DUMP, (struct rtgenmsg){AF_INET}); ask("addresses, short header");
    HEAD(RTM_GETADDR, NLM_F_DUMP, A(AF_INET, 0, 0)); ip(IFA_LOCAL, AF_INET, "127.0.0.1"); ask("addresses, attribute");
    HEAD(RTM_GETADDR, NLM_F_ACK, A(AF_INET, 0, 1)); ask("get IPv4 address");
    HEAD(RTM_GETADDR, NLM_F_ACK, A(AF_INET6, 0, 1)); ip(IFA_ADDRESS, AF_INET6, "::1"); ask("get ::1");
    HEAD(RTM_GETADDR, NLM_F_ACK, A(AF_INET6, 0, 1)); ip(IFA_ADDRESS, AF_INET6, "::9"); ask("get ::9");
    for (int f = 0; f < 2; f++) {
        struct rtmsg r = {.rtm_family = f ? AF_INET6 : AF_INET};
        HEAD(RTM_GETROUTE, NLM_F_DUMP, r); ask(f ? "IPv6 routes" : "routes");
        r.rtm_table = RT_TABLE_LOCAL;
        HEAD(RTM_GETROUTE, NLM_F_DUMP, r); ask("local table");
        r.rtm_table = 99;
        HEAD(RTM_GETROUTE, NLM_F_DUMP, r); ask("table 99");
        r.rtm_table = 0, r.rtm_protocol = RTPROT_BOOT;
        HEAD(RTM_GETROUTE, NLM_F_DUMP, r); ask("of protocol boot");
        r.rtm_protocol = 0, r.rtm_type = RTN_BROADCAST;
        HEAD(RTM_GETROUTE, NLM_F_DUMP, r); ask("of type broadcast");
        r.rtm_type = 0, r.rtm_dst_len = 8;
        HEAD(RTM_GETROUTE, NLM_F_DUMP, r); ask("/8");
        r.rtm_dst_len = 0;
        HEAD(RTM_GETROUTE, NLM_F_DUMP, r); put(RTA_OIF, &one, 4); ask("of link 1");
        HEAD(RTM_GETROUTE, NLM_F_DUMP, r); put(RTA_OIF, &no, 4); ask("of link 77");
        HEAD(RTM_GETROUTE, NLM_F_DUMP, r); ip(RTA_DST, r.rtm_family, f ? "::1" : "127.0.0.1"); ask("with a destination");
        HEAD(RTM_GETROUTE, NLM_F_ACK, r); ip(RTA_DST, r.rtm_family, f ? "::1" : "127.0.0.1"); ask("get, /0");
        r.rtm_dst_len = f ? 128 : 32;
        HEAD(RTM_GETROUTE, NLM_F_ACK, r); ip(RTA_DST, r.rtm_family, f ? "::1" : "127.0.0.1"); ask("get");
        HEAD(RTM_GETROUTE, NLM_F_ACK, r); ip(RTA_DST, r.rtm_family, f ? "2001:db8::1" : "9.9.9.9"); ask("get unreachable");
        HEAD(RTM_GETROUTE, NLM_F_ACK, r); ask("get nothing");
    }
    // All families, header flags and filters.
    for (int f = 0; f < 3; f++) {
        struct rtmsg r = {.rtm_family = f == 0 ? 0 : f == 1 ? AF_INET : AF_INET6};
        int t = RT_TABLE_LOCAL, none = 99;
        printf("  family %d\n", r.rtm_family);
        HEAD(RTM_GETROUTE, NLM_F_DUMP, r); ask("routes");
        HEAD(RTM_GETROUTE, NLM_F_DUMP, r); put(RTA_TABLE, &t, 4); ask("table 255");
        HEAD(RTM_GETROUTE, NLM_F_DUMP, r); put(RTA_TABLE, &none, 4); ask("table 99");
        HEAD(RTM_GETROUTE, NLM_F_DUMP, r); put(RTA_PRIORITY, &one, 4); ask("metric");
        HEAD(RTM_GETROUTE, NLM_F_DUMP, r); put(RTA_OIF, &one, 2); ask("short link");
        HEAD(RTM_GETROUTE, NLM_F_DUMP, (struct rtgenmsg){r.rtm_family}); ask("short header");
        r.rtm_scope = 1; HEAD(RTM_GETROUTE, NLM_F_DUMP, r); ask("scope 1"); r.rtm_scope = 0;
        r.rtm_tos = 4; HEAD(RTM_GETROUTE, NLM_F_DUMP, r); ask("tos 4"); r.rtm_tos = 0;
        r.rtm_flags = RTM_F_CLONED; HEAD(RTM_GETROUTE, NLM_F_DUMP, r); ask("cloned");
        r.rtm_flags = RTM_F_PREFIX; HEAD(RTM_GETROUTE, NLM_F_DUMP, r); ask("prefix");
        r.rtm_flags = RTM_F_NOTIFY; HEAD(RTM_GETROUTE, NLM_F_DUMP, r); ask("notify");
        HEAD(RTM_GETADDR, NLM_F_DUMP, A(r.rtm_family, 0, 0)); ask("addresses");
        HEAD(RTM_GETADDR, NLM_F_DUMP, A(r.rtm_family, 0, 1)); ask("addresses of 1");
        HEAD(RTM_GETADDR, NLM_F_DUMP, A(r.rtm_family, 0, 77)); ask("addresses of 77");
        struct ifaddrmsg a = A(r.rtm_family, 0, 0);
        a.ifa_scope = 1; HEAD(RTM_GETADDR, NLM_F_DUMP, a); ask("addresses, scope");
        if (!f)
            continue;
        r.rtm_flags = 0;
        r.rtm_dst_len = f == 1 ? 32 : 128;
        const char *d = f == 1 ? "127.0.0.1" : "::1";
        r.rtm_table = 254; HEAD(RTM_GETROUTE, NLM_F_ACK, r); ip(RTA_DST, r.rtm_family, d); ask("get, table"); r.rtm_table = 0;
        r.rtm_type = 1; HEAD(RTM_GETROUTE, NLM_F_ACK, r); ip(RTA_DST, r.rtm_family, d); ask("get, type"); r.rtm_type = 0;
        r.rtm_flags = RTM_F_CLONED; HEAD(RTM_GETROUTE, NLM_F_ACK, r); ip(RTA_DST, r.rtm_family, d); ask("get, cloned");
        r.rtm_flags = RTM_F_LOOKUP_TABLE; HEAD(RTM_GETROUTE, NLM_F_ACK, r); ip(RTA_DST, r.rtm_family, d); ask("get, lookup"); r.rtm_flags = 0;
        HEAD(RTM_GETROUTE, NLM_F_ACK, r); ip(RTA_DST, r.rtm_family, d); put(RTA_PRIORITY, &one, 4); ask("get, metric");
        HEAD(RTM_GETROUTE, NLM_F_ACK, r); put(RTA_DST, "ab", 2); ask("get short");
        HEAD(RTM_GETROUTE, NLM_F_ACK, r); ip(RTA_DST, r.rtm_family, d); put(RTA_OIF, &no, 4); ask("get by link 77");
        HEAD(RTM_GETROUTE, NLM_F_ACK, (struct rtgenmsg){r.rtm_family}); ask("get, short header");
    }
    // Lookups with each attribute empty or short.
    for (int f = 0; f < 2; f++)
        for (int t = 1; t < 32; t++)
            for (int n = 0; n < 4; n += 2) {
                char w[40];
                HEAD(RTM_GETROUTE, 0, (struct rtmsg){.rtm_family = f ? AF_INET6 : AF_INET, .rtm_dst_len = f ? 128 : 32, .rtm_src_len = t == RTA_SRC ? f ? 128 : 32 : 0});
                if (t != RTA_DST)
                    ip(RTA_DST, f ? AF_INET6 : AF_INET, f ? "::1" : "127.0.0.1");
                put(t, "\0\0", n);
                sprintf(w, "%s attribute %d of %d", f ? "IPv6" : "IPv4", t, n);
                ask(w);
            }
    li.ifi_change = 0, li.ifi_index = 1, li.ifi_flags = 1;
    HEAD(RTM_GETLINK, NLM_F_ACK, li); ask("get link, flags"); li.ifi_flags = 0;
    HEAD(RTM_GETLINK, NLM_F_ACK, li); put(IFLA_MTU, &one, 4); ask("get link, mtu");
    HEAD(RTM_GETLINK, NLM_F_ACK, (struct ifinfomsg){0}); put(IFLA_IFNAME, "nosuch", 7); ask("get link nosuch");
    HEAD(RTM_GETLINK, NLM_F_ACK, (struct ifinfomsg){0}); put(IFLA_IFNAME, "a-name-too-long-for-it", 23); ask("get link long name");
    HEAD(RTM_GETLINK, NLM_F_ACK, (struct rtgenmsg){0}); ask("get link, short header");
    HEAD(RTM_GETLINK, NLM_F_DUMP, (struct ifinfomsg){0}); put(IFLA_MTU, &one, 4); ask("links, mtu");
    HEAD(RTM_GETLINK, NLM_F_DUMP, (struct ifinfomsg){.ifi_flags = 1}); ask("links, flags");
    HEAD(RTM_SETLINK, NLM_F_ACK, li); put(IFLA_MTU, &one, 2); ask("short mtu");
    HEAD(RTM_SETLINK, NLM_F_ACK, (struct rtgenmsg){0}); ask("set link, short header");
    // Attributes too short.
    static const struct { int t, a; } T[] = {{RTM_NEWADDR, IFA_ADDRESS}, {RTM_NEWADDR, IFA_BROADCAST}, {RTM_NEWADDR, IFA_CACHEINFO}, {RTM_NEWADDR, IFA_FLAGS}, {RTM_NEWADDR, IFA_RT_PRIORITY}, {RTM_NEWADDR, IFA_PROTO}, {RTM_NEWADDR, IFA_LABEL}, {RTM_DELADDR, IFA_LOCAL}, {RTM_NEWROUTE, RTA_DST}, {RTM_NEWROUTE, RTA_OIF}, {RTM_NEWROUTE, RTA_GATEWAY}, {RTM_NEWROUTE, RTA_PRIORITY}, {RTM_NEWROUTE, RTA_PREFSRC}, {RTM_NEWROUTE, RTA_METRICS}, {RTM_NEWROUTE, RTA_MULTIPATH}, {RTM_NEWROUTE, RTA_TABLE}, {RTM_NEWROUTE, RTA_PREF}, {RTM_NEWROUTE, RTA_EXPIRES}, {RTM_DELROUTE, RTA_OIF}};
    for (int f = 0; f < 2; f++)
        for (unsigned i = 0; i < sizeof T / sizeof *T; i++) {
            char w[40];
            int fam = f ? AF_INET6 : AF_INET;
            if (T[i].t <= RTM_DELADDR)
                HEAD(T[i].t, NLM_F_ACK, A(fam, 24, 1));
            else
                HEAD(T[i].t, NLM_F_ACK, (struct rtmsg){.rtm_family = fam, .rtm_dst_len = 24});
            put(T[i].a, "", 0);
            sprintf(w, "%d type %d empty %d", fam, T[i].t, T[i].a);
            ask(w);
        }
    HEAD(RTM_NEWADDR, NLM_F_ACK, (struct rtgenmsg){AF_INET}); ask("add, short header");
    HEAD(RTM_NEWADDR, NLM_F_ACK, (struct rtgenmsg){AF_INET6}); ask("add, short header, IPv6");
    HEAD(RTM_NEWROUTE, NLM_F_ACK, (struct rtgenmsg){AF_INET}); ask("route, short header");
    HEAD(RTM_NEWROUTE, NLM_F_ACK, (struct rtgenmsg){AF_INET6}); ask("route, short header, IPv6");
    HEAD(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE | NLM_F_ECHO, A(AF_INET6, 64, 1)); ip(IFA_LOCAL, AF_INET6, "fd0a::1"); ask("IPv6 address, echo");
    HEAD(RTM_DELADDR, NLM_F_ACK | NLM_F_ECHO, A(AF_INET6, 64, 1)); ip(IFA_LOCAL, AF_INET6, "fd0a::1"); ask("del, echo");
    int grp = RTNLGRP_IPV4_ROUTE;
    r4.rtm_type = RTN_UNICAST, r4.rtm_scope = RT_SCOPE_LINK;
    setsockopt(nl, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &grp, 4);
    HEAD(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE | NLM_F_ECHO, r4); ip(RTA_DST, AF_INET, "10.7.0.0"); put(RTA_OIF, &one, 4); ask("route, echo and listening");
    HEAD(RTM_DELROUTE, NLM_F_ACK, r4); ip(RTA_DST, AF_INET, "10.7.0.0"); ask("del, listening");
    setsockopt(nl, SOL_NETLINK, NETLINK_DROP_MEMBERSHIP, &grp, 4);
    big = 65536;
    HEAD(RTM_SETLINK, NLM_F_ACK | NLM_F_ECHO, li); put(IFLA_MTU, &big, 4); ask("mtu, echo");
    big = 65535;
    HEAD(RTM_SETLINK, NLM_F_ACK | NLM_F_ECHO, li); put(IFLA_MTU, &big, 4); ask("other mtu, echo");
    big = 65536;
    HEAD(RTM_SETLINK, NLM_F_ACK, li); put(IFLA_MTU, &big, 4); ask("mtu back");
    // Odd ones.
    HEAD(250, NLM_F_ACK, li); ask("type 250");
    head(RTM_NEWADDR, NLM_F_ACK, "", 0); ask("no body");
    HEAD(RTM_NEWADDR, NLM_F_ACK, A(99, 0, 1)); ask("family 99");
    head(NLMSG_NOOP, NLM_F_ACK, "", 0); ask("no-op");
}

// Each way a route or an address is refused.
static void route(const char *w, int fam, struct rtmsg r, const char *dst, const char *gw, int oif, const char *src) {
    r.rtm_family = fam;
    if (!r.rtm_table)
        r.rtm_table = RT_TABLE_MAIN;
    r.rtm_protocol = RTPROT_BOOT;
    HEAD(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, r);
    if (dst)
        ip(RTA_DST, fam, dst);
    if (gw)
        ip(RTA_GATEWAY, fam, gw);
    if (oif)
        put(RTA_OIF, &oif, 4);
    if (src)
        ip(RTA_PREFSRC, fam, src);
    ask(w);
}
#define R(t, l, s, ...) (struct rtmsg){.rtm_type = t, .rtm_dst_len = l, .rtm_scope = s, ##__VA_ARGS__}

static void refused(struct ifreq *lo) {
    HEAD(RTM_NEWADDR, NLM_F_CREATE, A(AF_INET, 24, 1)); ip(IFA_LOCAL, AF_INET, "10.1.1.1"); ip(IFA_BROADCAST, AF_INET, "10.1.1.255"); ask("10.1.1.1");
    HEAD(RTM_NEWADDR, NLM_F_CREATE, A(AF_INET6, 64, 1)); ip(IFA_LOCAL, AF_INET6, "fd01::1"); ask("fd01::1");
    puts("  IPv4");
    for (int t = 5; t < 13; t++) {
        char w[20];
        sprintf(w, "type %d, gateway", t);
        route(w, AF_INET, R(t, 24, 0), "10.2.0.0", "10.1.1.2", 0, 0);
        sprintf(w, "type %d, link", t);
        route(w, AF_INET, R(t, 24, 254), "10.3.0.0", 0, 1, 0);
    }
    route("local, scope 0", AF_INET, R(RTN_LOCAL, 24, 0), "10.2.1.0", 0, 1, 0);
    route("broadcast, scope 0", AF_INET, R(RTN_BROADCAST, 24, 0), "10.2.1.0", 0, 1, 0);
    route("scope 255", AF_INET, R(1, 24, 255), "10.2.1.0", 0, 1, 0);
    route("host scope, gateway", AF_INET, R(1, 24, 254), "10.2.1.0", "10.1.1.2", 1, 0);
    route("host scope, no link", AF_INET, R(1, 24, 254), "10.2.1.0", 0, 0, 0);
    route("link scope, gateway", AF_INET, R(1, 24, 253), "10.2.1.0", "10.1.1.2", 1, 0);
    route("gateway is broadcast", AF_INET, R(1, 24, 0), "10.2.1.0", "10.1.1.255", 0, 0);
    route("gateway is own", AF_INET, R(1, 24, 0), "10.2.1.0", "10.1.1.1", 0, 0);
    route("gateway, link 77", AF_INET, R(1, 24, 0), "10.2.1.0", "10.1.1.2", 77, 0);
    route("onlink, no link", AF_INET, R(1, 24, 0, .rtm_flags = RTNH_F_ONLINK), "10.2.1.0", "10.50.1.2", 0, 0);
    route("onlink, link scope", AF_INET, R(1, 24, 253, .rtm_flags = RTNH_F_ONLINK), "10.2.1.0", "10.50.1.2", 1, 0);
    route("onlink, own", AF_INET, R(1, 24, 0, .rtm_flags = RTNH_F_ONLINK), "10.2.1.0", "10.1.1.1", 1, 0);
    route("onlink, multicast", AF_INET, R(1, 24, 0, .rtm_flags = RTNH_F_ONLINK), "10.2.1.0", "224.1.1.1", 1, 0);
    route("onlink, no gateway", AF_INET, R(1, 24, 253, .rtm_flags = RTNH_F_ONLINK), "10.2.8.0", 0, 1, 0);
    route("tos 3", AF_INET, R(1, 24, 253, .rtm_tos = 3), "10.2.1.0", 0, 1, 0);
    route("no destination", AF_INET, R(1, 24, 253), 0, 0, 1, 0);
    route("dead flag", AF_INET, R(1, 24, 253, .rtm_flags = RTNH_F_DEAD), "10.2.1.0", 0, 1, 0);
    route("cloned", AF_INET, R(1, 24, 253, .rtm_flags = RTM_F_CLONED), "10.2.7.0", 0, 1, 0);
    route("source length", AF_INET, R(1, 24, 253, .rtm_src_len = 8), "10.2.6.0", 0, 1, 0);
    route("by gateway", AF_INET, R(1, 24, 0), "10.4.0.0", "10.1.1.2", 0, 0);
    for (int f = 0; f < 3; f++) {
        struct rtmsg g = {.rtm_family = AF_INET, .rtm_dst_len = 32, .rtm_flags = f == 1 ? RTM_F_LOOKUP_TABLE : f == 2 ? RTM_F_FIB_MATCH : 0};
        int uid = 5;
        printf("  flags %x\n", g.rtm_flags);
        HEAD(RTM_GETROUTE, 0, g); ip(RTA_DST, AF_INET, "10.4.0.9"); ask("get by gateway");
        HEAD(RTM_GETROUTE, 0, g); ip(RTA_DST, AF_INET, "10.4.0.9"); ip(RTA_SRC, AF_INET, "127.0.0.1"); ask("get from 127.0.0.1");
        HEAD(RTM_GETROUTE, 0, g); ip(RTA_DST, AF_INET, "10.4.0.9"); ip(RTA_SRC, AF_INET, "9.9.9.9"); ask("get from 9.9.9.9");
        HEAD(RTM_GETROUTE, 0, g); ip(RTA_DST, AF_INET, "10.1.1.255"); put(RTA_UID, &uid, 4); ask("get broadcast, uid 5");
        HEAD(RTM_GETROUTE, 0, g); ip(RTA_DST, AF_INET, "224.1.1.1"); put(RTA_OIF, (int[]){1}, 4); ask("get multicast");
        HEAD(RTM_GETROUTE, 0, g); ask("get nothing");
        HEAD(RTM_GETROUTE, 0, g); ip(RTA_DST, AF_INET, "255.255.255.255"); put(RTA_OIF, (int[]){1}, 4); ask("get 255.255.255.255");
        HEAD(RTM_GETROUTE, 0, g); ip(RTA_DST, AF_INET, "127.3.3.3"); ask("get 127.3.3.3");
        HEAD(RTM_GETROUTE, 0, g); ip(RTA_DST, AF_INET, "88.1.1.1"); ask("get unreachable");
        g.rtm_family = AF_INET6, g.rtm_dst_len = 128;
        HEAD(RTM_GETROUTE, 0, g); ip(RTA_DST, AF_INET6, "fd01::1"); ask("get fd01::1");
        HEAD(RTM_GETROUTE, 0, g); ip(RTA_DST, AF_INET6, "fd01::1"); ip(RTA_SRC, AF_INET6, "::1"); ask("get from ::1");
        HEAD(RTM_GETROUTE, 0, g); ip(RTA_DST, AF_INET6, "fd01::1"); ip(RTA_SRC, AF_INET6, "fd99::1"); ask("get from fd99::1");
        HEAD(RTM_GETROUTE, 0, g); ip(RTA_DST, AF_INET6, "2001:db8::1"); ask("get unreachable");
    }
    puts("  IPv6");
    for (int t = 5; t < 13; t++) {
        char w[20];
        sprintf(w, "type %d, gateway", t);
        route(w, AF_INET6, R(t, 64, 0), "fd02::", "fd01::2", 0, 0);
        sprintf(w, "type %d, link", t);
        char d[] = "fd03:0::";
        d[5] = '0' + t - 4;
        route(w, AF_INET6, R(t, 64, 0), d, 0, 1, 0);
    }
    route("gateway is own", AF_INET6, R(1, 64, 0), "fd04::", "fd01::1", 0, 0);
    route("gateway is own, link", AF_INET6, R(1, 64, 0), "fd04::", "fd01::1", 1, 0);
    route("gateway on lo", AF_INET6, R(1, 64, 0), "fd04::", "fd01::2", 0, 0);
    route("gateway, link 77", AF_INET6, R(1, 64, 0), "fd04::", "fd01::2", 77, 0);
    route("gateway multicast", AF_INET6, R(1, 64, 0), "fd04::", "ff02::5", 1, 0);
    route("gateway ::", AF_INET6, R(1, 64, 0), "fd04::", "::", 1, 0);
    route("link-local gateway on lo", AF_INET6, R(1, 64, 0), "fd04::", "fe80::5", 1, 0);
    route("onlink, no link", AF_INET6, R(1, 64, 0, .rtm_flags = RTNH_F_ONLINK), "fd04::", "fd55::2", 0, 0);
    route("onlink, own", AF_INET6, R(1, 64, 0, .rtm_flags = RTNH_F_ONLINK), "fd04::", "fd01::1", 1, 0);
    route("onlink, lo", AF_INET6, R(1, 64, 0, .rtm_flags = RTNH_F_ONLINK), "fd04::", "fd55::1", 1, 0);
    route("tos", AF_INET6, R(1, 64, 0, .rtm_tos = 4), "fd04::", 0, 1, 0);
    route("source length 129", AF_INET6, R(1, 64, 0, .rtm_src_len = 129), "fd04::", 0, 1, 0);
    route("cloned", AF_INET6, R(1, 64, 0, .rtm_flags = RTM_F_CLONED), "fd04::", 0, 1, 0);
    route("dead flag", AF_INET6, R(1, 64, 0, .rtm_flags = RTNH_F_DEAD), "fd04::", 0, 1, 0);
    puts("  addresses");
    static const char *const v6[] = {"ff02::9", "::", "::1", "fe80::1", "::ffff:1.2.3.4"};
    for (int i = 0; i < 5; i++) {
        HEAD(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, A(AF_INET6, 128, 1)); ip(IFA_LOCAL, AF_INET6, v6[i]); ask(v6[i]);
        q.h.nlmsg_type = RTM_DELADDR; ask("deleted");
    }
    HEAD(RTM_NEWADDR, NLM_F_ACK | NLM_F_REPLACE, A(AF_INET, 24, 1)); ip(IFA_LOCAL, AF_INET, "10.1.7.1"); ask("replace none");
    q.h.nlmsg_type = RTM_DELADDR; ask("deleted");
    HEAD(RTM_NEWADDR, NLM_F_ACK | NLM_F_REPLACE, A(AF_INET6, 64, 1)); ip(IFA_LOCAL, AF_INET6, "fd01::7"); ask("replace none");
    q.h.nlmsg_type = RTM_DELADDR; ask("deleted");
    HEAD(RTM_DELADDR, NLM_F_ACK, A(AF_INET6, 129, 1)); ip(IFA_LOCAL, AF_INET6, "fd01::1"); ask("del /129");
    HEAD(RTM_DELADDR, NLM_F_ACK, A(AF_INET6, 64, 1)); ask("del none given");
    HEAD(RTM_DELROUTE, NLM_F_ACK, (struct rtmsg){.rtm_family = AF_INET, .rtm_dst_len = 24, .rtm_table = 99}); ip(RTA_DST, AF_INET, "10.8.9.0"); ask("del, table 99");
    HEAD(RTM_DELROUTE, NLM_F_ACK, (struct rtmsg){.rtm_family = AF_INET, .rtm_dst_len = 24, .rtm_table = 254}); ip(RTA_DST, AF_INET, "10.8.9.1"); ask("del, host bits");
    HEAD(RTM_DELROUTE, NLM_F_ACK, (struct rtmsg){.rtm_family = AF_INET6, .rtm_dst_len = 64, .rtm_table = 99}); ip(RTA_DST, AF_INET6, "fd08::"); ask("IPv6 del, table 99");
    HEAD(RTM_NEWROUTE, NLM_F_ACK, (struct rtmsg){.rtm_family = AF_INET, .rtm_dst_len = 24, .rtm_table = 254, .rtm_type = 1, .rtm_scope = 253}); ip(RTA_DST, AF_INET, "10.8.9.0"); int one = 1; put(RTA_OIF, &one, 4); ask("add without CREATE");
    HEAD(RTM_NEWROUTE, NLM_F_ACK, (struct rtmsg){.rtm_family = AF_INET6, .rtm_dst_len = 64, .rtm_table = 254, .rtm_type = 1}); ip(RTA_DST, AF_INET6, "fd08:3::"); put(RTA_OIF, &one, 4); ask("IPv6 add without CREATE");
    HEAD(RTM_DELROUTE, NLM_F_ACK, (struct rtmsg){.rtm_family = AF_INET6, .rtm_dst_len = 64, .rtm_table = 254}); ip(RTA_DST, AF_INET6, "fd08:3::"); ask("del");
    HEAD(RTM_NEWROUTE, NLM_F_ACK | NLM_F_REPLACE, (struct rtmsg){.rtm_family = AF_INET6, .rtm_dst_len = 64, .rtm_table = 254, .rtm_type = 1}); ip(RTA_DST, AF_INET6, "fd08:4::"); put(RTA_OIF, &one, 4); ask("IPv6 replace none");
    HEAD(RTM_NEWLINK, NLM_F_ACK | NLM_F_CREATE, (struct ifinfomsg){0}); put(IFLA_IFNAME, "nosuch", 7); ask("new link");
    HEAD(RTM_NEWLINK, NLM_F_ACK, (struct ifinfomsg){0}); put(IFLA_IFNAME, "nosuch", 7); ask("change link nosuch");
    HEAD(RTM_NEWLINK, NLM_F_ACK, (struct ifinfomsg){0}); ask("change no link");
    HEAD(RTM_DELLINK, NLM_F_ACK, (struct ifinfomsg){.ifi_index = 1}); ask("delete lo");
    HEAD(RTM_DELLINK, NLM_F_ACK, (struct ifinfomsg){.ifi_index = 77}); ask("delete link 77");
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    lo->ifr_flags = 0;
    ioctl(c, SIOCSIFFLAGS, lo);
    usleep(100000);
    puts("  lo down");
    HEAD(RTM_GETROUTE, NLM_F_ACK, (struct rtmsg){.rtm_family = AF_INET, .rtm_dst_len = 32}); ip(RTA_DST, AF_INET, "10.7.7.7"); ask("get");
    route("link", AF_INET, R(1, 24, 253), "10.2.1.0", 0, 1, 0);
    route("onlink", AF_INET, R(1, 24, 0, .rtm_flags = RTNH_F_ONLINK), "10.2.1.0", "10.1.1.2", 1, 0);
    route("IPv6 link", AF_INET6, R(1, 64, 0), "fd04::", 0, 1, 0);
    route("IPv6 onlink", AF_INET6, R(1, 64, 0, .rtm_flags = RTNH_F_ONLINK), "fd04::", "fd01::2", 1, 0);
}

int main(void) {
    setbuf(stdout, NULL);
    // Only lo, whatever the machine has.
    if (unshare(CLONE_NEWNET))
        printf("unshare: %s\n", name(errno));
    struct ifreq r = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_LOOPBACK | IFF_RUNNING};
    ioctl(socket(AF_INET, SOCK_DGRAM, 0), SIOCSIFFLAGS, &r);
    usleep(100000);
    static const struct { const char *w; int o[3]; } S[] = {{"plain", {0}}, {"cap", {1}}, {"ext", {0, 1}}, {"cap ext", {1, 1}}, {"ext strict", {0, 1, 1}}};
    for (int i = 0; i < 5; i++) {
        nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
        setsockopt(nl, SOL_NETLINK, NETLINK_CAP_ACK, &S[i].o[0], 4);
        setsockopt(nl, SOL_NETLINK, NETLINK_EXT_ACK, &S[i].o[1], 4);
        setsockopt(nl, SOL_NETLINK, NETLINK_GET_STRICT_CHK, &S[i].o[2], 4);
        printf(" %s\n", S[i].w);
        all();
        if (i == 3) {
            puts(" refused");
            refused(&r);
            r.ifr_flags = IFF_UP | IFF_LOOPBACK | IFF_RUNNING;
            ioctl(socket(AF_INET, SOCK_DGRAM, 0), SIOCSIFFLAGS, &r);
            HEAD(RTM_DELADDR, 0, A(AF_INET, 24, 1)); ip(IFA_LOCAL, AF_INET, "10.1.1.1"); ask("10.1.1.1 gone");
        }
        close(nl);
    }
    puts("TEST PASS nlopts");
}
