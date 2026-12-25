// IPv6 addresses an interface gives itself: link-local ones, duplicate
// address detection, and the conf settings that govern them.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_addr.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
static int nl, eth;
static const char *name(int e) { return e ? strerrorname_np(e) : "ok"; }
static void show(const char *w) {
    static char b[60][200];
    static const char *f[] = {"/proc/net/if_inet6", "/proc/net/ipv6_route"};
    printf(" %s\n", w);
    for (int k = 0; k < 2; k++) {
        int n = 0;
        FILE *p = fopen(f[k], "r");
        while (p && n < 60 && fgets(b[n], 200, p))
            n++;
        fclose(p);
        qsort(b, n, 200, (int (*)(const void *, const void *))strcmp);
        for (int i = 0; i < n; i++)
            if (strstr(b[i], "eth0")) {
                // A route's reference count depends on who used it.
                if (k)
                    memset(b[i] + 114, '-', 8);
                printf("  %c %s", "AR"[k], b[i]);
            }
    }
}
static void up(int on) {
    struct ifreq r = {.ifr_name = "eth0", .ifr_flags = on ? IFF_UP : 0};
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    printf(" %s: %s\n", on ? "up" : "down", name(ioctl(s, SIOCSIFFLAGS, &r) ? errno : 0));
    close(s);
}
static int how = NLM_F_CREATE;
static void addr(int cmd, const char *a, int flags) {
    struct {
        struct nlmsghdr h;
        struct ifaddrmsg a;
        struct rtattr r;
        struct in6_addr ip;
        struct rtattr f;
        int flags;
    } q = {{sizeof q, cmd, NLM_F_REQUEST | NLM_F_ACK | how, 1}, {AF_INET6, 64, 0, 0, eth}, {20, IFA_LOCAL}, {}, {8, IFA_FLAGS}, flags};
    char b[1000];
    inet_pton(AF_INET6, a, &q.ip);
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    send(s, &q, sizeof q, 0);
    recv(s, b, sizeof b, 0);
    close(s);
    printf(" %s %s %x: %s\n", cmd == RTM_NEWADDR ? "add" : "del", a, flags, name(-((struct nlmsgerr *)NLMSG_DATA(b))->error));
}
// After a wait that lets checks finish, which they do in any order, by
// address.
static void events(int ms) {
    static char out[60][200];
    int k = 0;
    char b[4000], x[64];
    struct pollfd p = {nl, POLLIN, 0};
    usleep(ms * 1000);
    while (poll(&p, 1, 0) > 0) {
        int n = recv(nl, b, sizeof b, 0);
        for (struct nlmsghdr *h = (void *)b; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type != RTM_NEWADDR && h->nlmsg_type != RTM_DELADDR)
                continue;
            struct ifaddrmsg *a = NLMSG_DATA(h);
            int l = IFA_PAYLOAD(h), fl = -1, proto = -1;
            x[0] = 0;
            for (struct rtattr *r = IFA_RTA(a); RTA_OK(r, l); r = RTA_NEXT(r, l)) {
                if (r->rta_type == IFA_ADDRESS)
                    inet_ntop(AF_INET6, RTA_DATA(r), x, sizeof x);
                if (r->rta_type == IFA_FLAGS)
                    fl = *(int *)RTA_DATA(r);
                if (r->rta_type == IFA_PROTO)
                    proto = *(unsigned char *)RTA_DATA(r);
            }
            if (k < 60)
                snprintf(out[k++], 200, "  E %s %s/%d flags %x scope %d proto %d\n", h->nlmsg_type == RTM_NEWADDR ? "new" : "del", x, a->ifa_prefixlen, fl, a->ifa_scope, proto);
        }
    }
    // A stable sort.
    for (int i = 1; ms >= 1000 && i < k; i++)
        for (int j = i; j > 0 && strncmp(out[j - 1] + 8, out[j] + 8, strcspn(out[j] + 8, " ")) > 0; j--) {
            char t[200];
            memcpy(t, out[j], 200);
            memcpy(out[j], out[j - 1], 200);
            memcpy(out[j - 1], t, 200);
        }
    for (int i = 0; i < k; i++)
        fputs(out[i], stdout);
}
static void conf(const char *k, const char *v) {
    char p[100], b[50] = "";
    snprintf(p, sizeof p, "/proc/sys/net/ipv6/conf/%s", k);
    int f = open(p, O_RDWR);
    if (f < 0) {
        printf(" %s: %s\n", k, name(errno));
        return;
    }
    if (v)
        printf(" %s = %s: %s\n", k, v, name(write(f, v, strlen(v)) < 0 ? errno : 0));
    int n = pread(f, b, 49, 0);
    printf("  %s: %.*s\n", k, n > 0 ? n - 1 : 0, b);
    close(f);
}
static void bnd(const char *a) {
    int s = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 x = {AF_INET6, 0, 0, IN6ADDR_ANY_INIT, eth};
    inet_pton(AF_INET6, a, &x.sin6_addr);
    printf(" bind %s: %s\n", a, name(bind(s, (void *)&x, sizeof x) ? errno : 0));
    close(s);
}
// The routes on eth0 as netlink has them, and all by default.
static void routes(const char *w) {
    static char out[60][300];
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE), n, k = 0, done = 0;
    struct { struct nlmsghdr h; struct rtmsg r; } q = {{sizeof q, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, 1}, {.rtm_family = AF_INET6}};
    static char b[65536];
    printf(" %s\n", w);
    send(s, &q, sizeof q, 0);
    while (!done && (n = recv(s, b, sizeof b, 0)) > 0)
        for (struct nlmsghdr *h = (void *)b; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type != RTM_NEWROUTE) {
                done = 1;
                break;
            }
            struct rtmsg *r = NLMSG_DATA(h);
            int l = RTM_PAYLOAD(h), oif = 0, prio = 0, pref = -1, table = 0;
            char dst[64] = "::", gw[64] = "", x[200] = "";
            for (struct rtattr *a = RTM_RTA(r); RTA_OK(a, l); a = RTA_NEXT(a, l)) {
                int *v = RTA_DATA(a);
                if (a->rta_type == RTA_DST)
                    inet_ntop(AF_INET6, v, dst, sizeof dst);
                else if (a->rta_type == RTA_GATEWAY)
                    inet_ntop(AF_INET6, v, gw, sizeof gw);
                else if (a->rta_type == RTA_OIF)
                    oif = *v;
                else if (a->rta_type == RTA_PRIORITY)
                    prio = *v;
                else if (a->rta_type == RTA_TABLE)
                    table = *v;
                else if (a->rta_type == RTA_PREF)
                    pref = *(unsigned char *)v;
                else if (a->rta_type == RTA_CACHEINFO) {
                    struct rta_cacheinfo *c = (void *)v;
                    // In minutes, rounded up.
                    sprintf(x + strlen(x), " expires %d error %d", c->rta_expires ? (c->rta_expires / 100 + 59) / 60 : 0, c->rta_error);
                } else if (a->rta_type == RTA_METRICS) {
                    int m = RTA_PAYLOAD(a);
                    for (struct rtattr *y = (void *)v; RTA_OK(y, m); y = RTA_NEXT(y, m))
                        sprintf(x + strlen(x), " metric%d %d", y->rta_type, *(int *)RTA_DATA(y));
                } else
                    sprintf(x + strlen(x), " attr%d", a->rta_type);
            }
            if (oif == eth && k < 60)
                snprintf(out[k++], 300, "  N %s/%d gw '%s' table %d proto %d scope %d type %d flags %x prio %d pref %d%s\n", dst, r->rtm_dst_len, gw, table, r->rtm_protocol, r->rtm_scope, r->rtm_type, r->rtm_flags, prio, pref, x);
        }
    close(s);
    qsort(out, k, 300, (int (*)(const void *, const void *))strcmp);
    for (int i = 0; i < k; i++)
        fputs(out[i], stdout);
}

// eth0's addresses with their lifetimes in minutes.
static void lives(const char *w) {
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE), n, done = 0;
    struct { struct nlmsghdr h; struct ifaddrmsg r; } q = {{sizeof q, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, 1}, {.ifa_family = AF_INET6}};
    static char b[65536];
    printf(" %s\n", w);
    send(s, &q, sizeof q, 0);
    while (!done && (n = recv(s, b, sizeof b, 0)) > 0)
        for (struct nlmsghdr *h = (void *)b; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type != RTM_NEWADDR) {
                done = 1;
                break;
            }
            struct ifaddrmsg *m = NLMSG_DATA(h);
            int l = IFA_PAYLOAD(h), fl = 0, proto = -1, metric = -1;
            unsigned v = 0, p = 0;
            char x[64] = "";
            for (struct rtattr *a = IFA_RTA(m); RTA_OK(a, l); a = RTA_NEXT(a, l)) {
                if (a->rta_type == IFA_ADDRESS)
                    inet_ntop(AF_INET6, RTA_DATA(a), x, sizeof x);
                if (a->rta_type == IFA_FLAGS)
                    fl = *(int *)RTA_DATA(a);
                if (a->rta_type == IFA_PROTO)
                    proto = *(unsigned char *)RTA_DATA(a);
                if (a->rta_type == IFA_RT_PRIORITY)
                    metric = *(int *)RTA_DATA(a);
                if (a->rta_type == IFA_CACHEINFO) {
                    struct ifa_cacheinfo *c = RTA_DATA(a);
                    p = c->ifa_prefered, v = c->ifa_valid;
                }
            }
            if (m->ifa_index == eth)
                printf("  L %s/%d flags %x scope %d proto %d metric %d valid %d preferred %d\n", x, m->ifa_prefixlen, fl, m->ifa_scope, proto, metric, v == -1u ? -1 : (int)(v + 59) / 60, p == -1u ? -1 : (int)(p + 59) / 60);
        }
    close(s);
}

static void all(const char *w) {
    show(w);
    routes("routes");
    lives("lifetimes");
}

// eth0 down and up again with one setting changed.
static void with(const char *k, const char *v, const char *back) {
    printf(" == %s %s\n", k, v);
    up(0);
    conf(k, v);
    usleep(100000);
    up(1);
    events(4500);
    all("then");
    up(0);
    conf(k, back);
    events(100);
}

// Add or delete fec0::/64 on eth0, with a metric.
static void prefix(int type, int flags, int metric) {
    struct { struct nlmsghdr h; struct rtmsg r; char b[100]; } q = {{NLMSG_LENGTH(sizeof(struct rtmsg)), type, NLM_F_REQUEST | NLM_F_ACK | flags, 1}, {.rtm_family = AF_INET6, .rtm_dst_len = 64, .rtm_table = RT_TABLE_MAIN, .rtm_protocol = RTPROT_BOOT, .rtm_type = RTN_UNICAST}};
    if (type == RTM_DELROUTE)
        q.r.rtm_protocol = q.r.rtm_type = 0;
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    struct { int type; const void *v; int n; } at[] = {{RTA_DST, 0, 16}, {RTA_OIF, &eth, 4}, {RTA_PRIORITY, &metric, 4}};
    char ip[16], b[1000];
    inet_pton(AF_INET6, "fec0::", ip);
    at[0].v = ip;
    for (int i = 0; i < 3; i++) {
        struct rtattr *r = (void *)((char *)&q + NLMSG_ALIGN(q.h.nlmsg_len));
        r->rta_type = at[i].type;
        r->rta_len = RTA_LENGTH(at[i].n);
        memcpy(RTA_DATA(r), at[i].v, at[i].n);
        q.h.nlmsg_len = NLMSG_ALIGN(q.h.nlmsg_len) + r->rta_len;
    }
    send(s, &q, q.h.nlmsg_len, 0);
    recv(s, b, sizeof b, 0);
    printf(" %s route %x: %s\n", type == RTM_NEWROUTE ? "add" : "del", flags, name(-((struct nlmsgerr *)NLMSG_DATA((struct nlmsghdr *)b))->error));
    close(s);
}

// What an advertised route becomes when told of by hand, too, and which
// ones a router keeps.
static void both(void) {
    up(1);
    events(4500);
    puts(" == static address");
    addr(RTM_NEWADDR, "fec0::5", IFA_F_NODAD);
    routes("added");
    addr(RTM_DELADDR, "fec0::5", 0);
    routes("deleted");
    show("deleted");
    up(0);
    up(1);
    events(4500);
    puts(" == made permanent");
    how = NLM_F_REPLACE;
    addr(RTM_NEWADDR, "fec0::5054:ff:fe12:3456", 0);
    how = NLM_F_CREATE;
    routes("permanent");
    show("permanent");
    events(100);
    addr(RTM_DELADDR, "fec0::5054:ff:fe12:3456", 0);
    routes("deleted");
    up(0);
    up(1);
    events(4500);
    puts(" == static route");
    prefix(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, 256);
    routes("exclusive");
    prefix(RTM_NEWROUTE, NLM_F_CREATE, 256);
    routes("again");
    show("again");
    prefix(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, 256);
    routes("replaced");
    prefix(RTM_DELROUTE, 0, 256);
    routes("gone");
    for (int v = 1; v < 3; v++) {
        printf(" == a router, accept_ra %d\n", v);
        up(0);
        up(1);
        events(4500);
        conf("eth0/accept_ra", v == 1 ? "1" : "2");
        conf("eth0/forwarding", "1");
        usleep(100000);
        routes("forwarding");
        conf("eth0/forwarding", "0");
        usleep(100000);
        routes("not");
    }
    conf("eth0/accept_ra", "1");
    up(0);
    events(100);
}

int main(void) {
    setbuf(stdout, NULL);
    mkdir("/proc", 0755);
    mount("proc", "/proc", "proc", 0, 0);
    eth = if_nametoindex("eth0");
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    struct sockaddr_nl me = {AF_NETLINK, .nl_groups = RTMGRP_IPV6_IFADDR};
    bind(nl, (void *)&me, sizeof me);
    up(0);
    usleep(100000);
    char b[4000];
    while (recv(nl, b, sizeof b, MSG_DONTWAIT) > 0)
        ; // eth0 may have been up
    up(1);
    events(4500);
    all("up");
    bnd("fec0::5054:ff:fe12:3456");
    int s = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons(9)};
    socklen_t l = sizeof a;
    inet_pton(AF_INET6, "2001:db8::1", &a.sin6_addr);
    printf(" connect 2001:db8::1: %s", name(connect(s, (void *)&a, sizeof a) ? errno : 0));
    getsockname(s, (void *)&a, &l);
    char x[64];
    printf(" from %s\n", inet_ntop(AF_INET6, &a.sin6_addr, x, sizeof x));
    puts(" down");
    up(0);
    events(100);
    all("down");
    with("eth0/accept_ra", "0", "1");
    with("eth0/autoconf", "0", "1");
    with("eth0/accept_ra_defrtr", "0", "1");
    with("eth0/accept_ra_pinfo", "0", "1");
    with("eth0/ra_defrtr_metric", "77", "1024");
    with("eth0/accept_ra_min_lft", "3000", "0");
    with("eth0/forwarding", "1", "0");
    both();
    puts("TEST PASS radv");
}
