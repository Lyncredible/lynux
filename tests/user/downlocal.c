// An address's routes and traffic to it while its interface is down.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int nl, mon, eth;
static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }

static void one(const char *pre, struct nlmsghdr *h) {
    char x[64];
    if (h->nlmsg_type == RTM_NEWADDR || h->nlmsg_type == RTM_DELADDR) {
        struct ifaddrmsg *a = NLMSG_DATA(h);
        int l = h->nlmsg_len - NLMSG_LENGTH(sizeof *a);
        for (struct rtattr *t = IFA_RTA(a); RTA_OK(t, l); t = RTA_NEXT(t, l))
            if (t->rta_type == IFA_ADDRESS) {
                inet_ntop(a->ifa_family, RTA_DATA(t), x, sizeof x);
                if (!strncmp(x, "fe80", 4))
                    return;
                printf("%s %saddr %s\n", pre, h->nlmsg_type == RTM_NEWADDR ? "" : "del ", x);
            }
        return;
    }
    struct rtmsg *a = NLMSG_DATA(h);
    char d[64] = "default", src[64] = "";
    int oif = 0, table = a->rtm_table, l = h->nlmsg_len - NLMSG_LENGTH(sizeof *a);
    for (struct rtattr *t = RTM_RTA(a); RTA_OK(t, l); t = RTA_NEXT(t, l))
        if (t->rta_type == RTA_DST)
            inet_ntop(a->rtm_family, RTA_DATA(t), d, sizeof d);
        else if (t->rta_type == RTA_PREFSRC)
            strcpy(src, " src "), inet_ntop(a->rtm_family, RTA_DATA(t), src + 5, sizeof src - 5);
        else if (t->rta_type == RTA_OIF)
            oif = *(int *)RTA_DATA(t);
    // Only the test's own.
    if (strncmp(d, "10.4.", 5) && strncmp(d, "fd04", 4) && !strstr(src, "10.4."))
        return;
    printf("%s %sroute %s/%d table %d type %d proto %d scope %d dev %s flags %x%s\n", pre,
           h->nlmsg_type == RTM_NEWROUTE ? "" : "del ", d, a->rtm_dst_len, table, a->rtm_type, a->rtm_protocol,
           a->rtm_scope, oif == eth ? "eth0" : oif == 1 ? "lo" : "?",
           // The carrier may come later.
           a->rtm_flags & ~RTNH_F_LINKDOWN, src);
}
static void told(void) {
    char r[32768];
    usleep(60000);
    int n;
    while ((n = recv(mon, r, sizeof r, MSG_DONTWAIT)) > 0)
        for (struct nlmsghdr *h = (void *)r; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n))
            if (h->nlmsg_type >= RTM_NEWADDR && h->nlmsg_type <= RTM_DELROUTE)
                one("  told", h);
}
static void dump(void) {
    for (int f = 0; f < 2; f++) {
        struct {
            struct nlmsghdr h;
            struct rtmsg m;
        } q = {{sizeof q, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, 5, 0}, {.rtm_family = f ? AF_INET6 : AF_INET}};
        send(nl, &q, sizeof q, 0);
        for (int done = 0; !done;) {
            char r[32768];
            int n = recv(nl, r, sizeof r, 0);
            for (struct nlmsghdr *h = (void *)r; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n))
                if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR)
                    done = 1;
                else
                    one("  has", h);
        }
    }
}
static int addr(int del, const char *a, int plen, int dev) {
    struct {
        struct nlmsghdr h;
        struct ifaddrmsg m;
        char b[64];
    } q = {{0, del ? RTM_DELADDR : RTM_NEWADDR, NLM_F_REQUEST | NLM_F_ACK | (del ? 0 : NLM_F_CREATE | NLM_F_EXCL), 7, 0},
           {strchr(a, ':') ? AF_INET6 : AF_INET, plen, IFA_F_NODAD, 0, dev}};
    int al = q.m.ifa_family == AF_INET ? 4 : 16;
    if (al == 4)
        q.m.ifa_flags = 0;
    struct rtattr *r = (void *)q.b;
    r->rta_type = IFA_LOCAL, r->rta_len = RTA_LENGTH(al);
    inet_pton(q.m.ifa_family, a, RTA_DATA(r));
    q.h.nlmsg_len = NLMSG_LENGTH(sizeof q.m) + r->rta_len;
    send(nl, &q, q.h.nlmsg_len, 0);
    char b[4096];
    recv(nl, b, sizeof b, 0);
    int e = ((struct nlmsgerr *)NLMSG_DATA((struct nlmsghdr *)b))->error;
    printf("%s %s: %s\n", del ? "del" : "add", a, e ? strerrorname_np(-e) : "ok");
    told();
    return e;
}
static void link_(const char *n, int up) {
    struct ifreq r;
    memset(&r, 0, sizeof r);
    strcpy(r.ifr_name, n);
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    ioctl(s, SIOCGIFFLAGS, &r);
    r.ifr_flags = up ? r.ifr_flags | IFF_UP : r.ifr_flags & ~IFF_UP;
    printf("%s %s: %s\n", n, up ? "up" : "down", err(ioctl(s, SIOCSIFFLAGS, &r)));
    close(s);
    told();
}
static struct sockaddr_storage at(const char *a, int port, socklen_t *l) {
    struct sockaddr_storage s = {0};
    if (strchr(a, ':')) {
        struct sockaddr_in6 *x = (void *)&s;
        x->sin6_family = AF_INET6, x->sin6_port = htons(port), inet_pton(AF_INET6, a, &x->sin6_addr), *l = sizeof *x;
    } else {
        struct sockaddr_in *x = (void *)&s;
        x->sin_family = AF_INET, x->sin_port = htons(port), inet_pton(AF_INET, a, &x->sin_addr), *l = sizeof *x;
    }
    return s;
}
// Bind to it, and send to that; a lookup.
static void use(const char *a) {
    static int port = 7100;
    socklen_t l;
    struct sockaddr_storage d = at(a, ++port, &l), me;
    char b[8], x[64] = "-";
    int fam = d.ss_family;
    for (int tcp = 0; tcp < 2; tcp++) {
        int t = socket(fam, tcp ? SOCK_STREAM : SOCK_DGRAM, 0), c = socket(fam, tcp ? SOCK_STREAM | SOCK_NONBLOCK : SOCK_DGRAM, 0);
        printf("  %s %s: bind %s", a, tcp ? "tcp" : "udp", err(bind(t, (void *)&d, l)));
        if (tcp)
            listen(t, 1);
        int r = connect(c, (void *)&d, l);
        printf(", connect %s", tcp && r < 0 && errno == EINPROGRESS ? "ok" : err(r));
        if (!tcp && !r) {
            socklen_t n = sizeof me;
            getsockname(c, (void *)&me, &n);
            inet_ntop(fam, fam == AF_INET ? (void *)&((struct sockaddr_in *)&me)->sin_addr : (void *)&((struct sockaddr_in6 *)&me)->sin6_addr, x, sizeof x);
            printf(" from %s, send %s", x, err(send(c, "x", 1, 0)));
        }
        struct pollfd p = {t, POLLIN, 0};
        r = poll(&p, 1, 200);
        printf(", arrives %d", r);
        if (r > 0 && !tcp)
            recv(t, b, sizeof b, MSG_DONTWAIT);
        printf("\n");
        close(t), close(c);
    }
    struct {
        struct nlmsghdr h;
        struct rtmsg m;
        char b[32];
    } q = {{0, RTM_GETROUTE, NLM_F_REQUEST, 9, 0}, {.rtm_family = fam}};
    int al = fam == AF_INET ? 4 : 16;
    q.m.rtm_dst_len = al * 8;
    struct rtattr *r = (void *)q.b;
    r->rta_type = RTA_DST, r->rta_len = RTA_LENGTH(al);
    inet_pton(fam, a, RTA_DATA(r));
    q.h.nlmsg_len = NLMSG_LENGTH(sizeof q.m) + r->rta_len;
    send(nl, &q, q.h.nlmsg_len, 0);
    char o[4096];
    recv(nl, o, sizeof o, 0);
    struct nlmsghdr *h = (void *)o;
    if (h->nlmsg_type == NLMSG_ERROR)
        printf("  get: %s\n", strerrorname_np(-((struct nlmsgerr *)NLMSG_DATA(h))->error));
    else
        one("  get", h);
}

int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0);
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    eth = if_nametoindex("eth0");
    // Nothing of the network's own.
    FILE *f = fopen("/proc/sys/net/ipv6/conf/eth0/accept_ra", "w");
    if (f)
        fputs("0", f), fclose(f);
    link_("lo", 1), link_("eth0", 0);
    mon = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    struct sockaddr_nl g = {.nl_family = AF_NETLINK,
                            .nl_groups = RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_IFADDR | RTMGRP_IPV6_ROUTE};
    bind(mon, (void *)&g, sizeof g);
    // Given while it is down.
    addr(0, "10.4.0.1", 24, eth), addr(0, "10.4.0.2", 24, eth), addr(0, "fd04::1", 64, eth);
    dump();
    use("10.4.0.1"), use("10.4.0.2"), use("10.4.0.9"), use("10.4.0.255"), use("fd04::1");
    link_("eth0", 1);
    dump();
    addr(0, "10.4.1.1", 24, eth), addr(0, "fd04:1::1", 64, eth);
    use("10.4.0.1"), use("10.4.1.1"), use("fd04:1::1");
    link_("eth0", 0);
    dump();
    use("10.4.0.1"), use("10.4.1.1"), use("fd04::1"), use("fd04:1::1");
    addr(1, "10.4.0.1", 24, eth), addr(1, "10.4.1.1", 24, eth), addr(1, "fd04::1", 64, eth);
    dump();
    link_("eth0", 1);
    dump();
    // On lo. eth0's link-local address would be a source once checked.
    link_("eth0", 0);
    addr(0, "10.4.9.1", 24, 1), addr(0, "fd04:9::1", 64, 1);
    link_("lo", 0);
    dump();
    use("10.4.9.1"), use("10.4.9.7"), use("fd04:9::1");
    addr(0, "10.4.8.1", 24, 1), addr(0, "fd04:8::1", 64, 1);
    use("10.4.8.1");
    link_("lo", 1);
    dump();
    use("10.4.9.1"), use("10.4.9.7"), use("fd04:9::1"), use("10.4.8.1"), use("fd04:8::1");
    addr(1, "10.4.9.1", 24, 1), addr(1, "10.4.8.1", 24, 1), addr(1, "fd04:9::1", 64, 1), addr(1, "fd04:8::1", 64, 1);
    dump();
    // Added to an interface, or removed, while a socket has it.
    addr(0, "10.4.9.1", 24, 1);
    link_("eth0", 1);
    static const struct {
        const char *what;
        int plen, dev;
    } way[] = {{"lo /32", 32, 1}, {"lo /24", 24, 1}, {"eth0 /32", 32, 2}, {"eth0 down /24", 24, 2}};
    for (unsigned i = 0; i < 4; i++) {
        printf("on %s\n", way[i].what);
        if (i == 3)
            link_("eth0", 0);
        for (int first = 0; first < 2; first++) {
            socklen_t l;
            struct sockaddr_storage d = at("10.4.9.7", 7300 + i * 2 + first, &l);
            if (first)
                addr(0, "10.4.9.7", way[i].plen, way[i].dev);
            int a = socket(AF_INET, SOCK_DGRAM, 0), c = socket(AF_INET, SOCK_DGRAM, 0);
            printf("  bind %s\n", err(bind(a, (void *)&d, l)));
            addr(first, "10.4.9.7", way[i].plen, way[i].dev);
            struct pollfd p = {a, POLLIN, 0};
            int r = sendto(c, "x", 1, 0, (void *)&d, l);
            printf("  it: send %s", err(r));
            printf(", arrives %d\n", poll(&p, 1, 200));
            close(a), close(c);
            use("10.4.9.7");
            if (!first)
                addr(1, "10.4.9.7", way[i].plen, way[i].dev);
        }
    }
    use("10.4.9.7");
    addr(1, "10.4.9.1", 24, 1);
    use("10.4.9.7");
    // Groups and broadcast addresses in lo's subnets are neither.
    static const char *const wide[][2] = {{"224.0.0.1", "24"}, {"10.4.3.1", "0"}, {"0.1.2.3", "24"}};
    for (int i = 0; i < 3; i++) {
        addr(0, wide[i][0], atoi(wide[i][1]), 1);
        for (int down = 0; down < 2; down++) {
            if (down)
                link_("lo", 0);
            static const char *const to[] = {"224.0.0.1", "224.0.0.5", "255.255.255.255", "10.4.3.9"};
            for (int k = 0; k < 4; k++) {
                socklen_t l;
                struct sockaddr_storage d = at(to[k], 7400, &l);
                printf("  %s:", to[k]);
                for (int tcp = 0; tcp < 2; tcp++) {
                    int s = socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
                    printf(" %s bind %s", tcp ? "tcp" : "udp", err(bind(s, (void *)&d, l)));
                    close(s);
                }
                int s = socket(AF_INET, SOCK_DGRAM, 0), on = 1;
                printf(", send %s", err(sendto(s, "x", 1, 0, (void *)&d, l)));
                setsockopt(s, SOL_SOCKET, SO_BROADCAST, &on, sizeof on);
                printf(", %s\n", err(sendto(s, "x", 1, 0, (void *)&d, l)));
                if (down)
                    link_("lo", 1), link_("lo", 0);
                close(s);
            }
        }
        link_("lo", 1);
        addr(1, wide[i][0], atoi(wide[i][1]), 1);
    }
    printf("done\n");
    return 0;
}
