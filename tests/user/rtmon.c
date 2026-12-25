// rtnetlink's notifications: who hears of links, addresses and routes that
// change, in which order, and what they say.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_addr.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <net/route.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int nl, mon, s;
static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }
static void show(const char *what) {
    printf("%s\n", what);
    usleep(50000);
    char r[16384], x[64];
    for (;;) {
        struct sockaddr_nl from;
        socklen_t fl = sizeof from;
        int n = recvfrom(mon, r, sizeof r, MSG_DONTWAIT, (void *)&from, &fl);
        if (n < 0)
            return;
        for (struct nlmsghdr *h = (void *)r; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
            printf("  from %d group %x seq %d pid %s flags %x ", from.nl_pid, from.nl_groups, h->nlmsg_seq,
                   h->nlmsg_pid ? "set" : "0", h->nlmsg_flags);
            if (h->nlmsg_type == RTM_NEWADDR || h->nlmsg_type == RTM_DELADDR) {
                struct ifaddrmsg *a = NLMSG_DATA(h);
                printf("%s dev %d /%d", h->nlmsg_type == RTM_NEWADDR ? "newaddr" : "deladdr", a->ifa_index, a->ifa_prefixlen);
                int l = h->nlmsg_len - NLMSG_LENGTH(sizeof *a);
                for (struct rtattr *t = IFA_RTA(a); RTA_OK(t, l); t = RTA_NEXT(t, l))
                    if (t->rta_type == IFA_ADDRESS)
                        printf(" %s", inet_ntop(a->ifa_family, RTA_DATA(t), x, sizeof x));
                    else if (t->rta_type == IFA_FLAGS)
                        printf(" flags %x", *(unsigned *)RTA_DATA(t) & ~IFA_F_TENTATIVE);
            } else if (h->nlmsg_type == RTM_NEWROUTE || h->nlmsg_type == RTM_DELROUTE) {
                struct rtmsg *a = NLMSG_DATA(h);
                printf("%s table %d type %d proto %d scope %d", h->nlmsg_type == RTM_NEWROUTE ? "newroute" : "delroute",
                       a->rtm_table, a->rtm_type, a->rtm_protocol, a->rtm_scope);
                int l = h->nlmsg_len - NLMSG_LENGTH(sizeof *a);
                for (struct rtattr *t = RTM_RTA(a); RTA_OK(t, l); t = RTA_NEXT(t, l))
                    if (t->rta_type == RTA_DST)
                        printf(" %s/%d", inet_ntop(a->rtm_family, RTA_DATA(t), x, sizeof x), a->rtm_dst_len);
                    else if (t->rta_type == RTA_GATEWAY)
                        printf(" via %s", inet_ntop(a->rtm_family, RTA_DATA(t), x, sizeof x));
            } else if (h->nlmsg_type == RTM_NEWLINK || h->nlmsg_type == RTM_DELLINK) {
                struct ifinfomsg *a = NLMSG_DATA(h);
                printf("%s dev %d flags %x change %x", h->nlmsg_type == RTM_NEWLINK ? "newlink" : "dellink", a->ifi_index,
                       a->ifi_flags, a->ifi_change);
                int l = h->nlmsg_len - NLMSG_LENGTH(sizeof *a);
                for (struct rtattr *t = IFLA_RTA(a); RTA_OK(t, l); t = RTA_NEXT(t, l))
                    if (t->rta_type == IFLA_IFNAME)
                        printf(" %s", (char *)RTA_DATA(t));
                    else if (t->rta_type == IFLA_MTU)
                        printf(" mtu %d", *(int *)RTA_DATA(t));
            } else
                printf("type %d", h->nlmsg_type);
            puts("");
        }
    }
}
static int req(int type, int flags, const void *b, int n, const void *at, int an, int atype) {
    struct {
        struct nlmsghdr h;
        char b[128];
    } q;
    memset(&q, 0, sizeof q);
    q.h.nlmsg_type = type;
    q.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | flags;
    q.h.nlmsg_seq = 77;
    memcpy(q.b, b, n);
    struct rtattr *r = (void *)(q.b + NLMSG_ALIGN(n));
    r->rta_type = atype;
    r->rta_len = RTA_LENGTH(an);
    memcpy(RTA_DATA(r), at, an);
    q.h.nlmsg_len = NLMSG_LENGTH(NLMSG_ALIGN(n)) + (an ? RTA_ALIGN(r->rta_len) : 0);
    send(nl, &q, q.h.nlmsg_len, 0);
    char a[4096];
    recv(nl, a, sizeof a, 0);
    return -((struct nlmsgerr *)NLMSG_DATA((struct nlmsghdr *)a))->error;
}
static void addr(int del, int flags, const char *a, int plen) {
    struct ifaddrmsg m = {.ifa_family = strchr(a, ':') ? AF_INET6 : AF_INET, .ifa_prefixlen = plen, .ifa_index = 1};
    if (m.ifa_family == AF_INET6)
        m.ifa_flags = IFA_F_NODAD;
    char ip[16], w[128];
    inet_pton(m.ifa_family, a, ip);
    int e = req(del ? RTM_DELADDR : RTM_NEWADDR, flags, &m, sizeof m, ip, m.ifa_family == AF_INET ? 4 : 16, IFA_LOCAL);
    sprintf(w, "%s address %s: %s", del ? "del" : "add", a, e ? strerrorname_np(e) : "ok");
    show(w);
}
static void route(int del, int flags, const char *a, int plen) {
    struct {
        struct rtmsg m;
        struct rtattr r;
        int oif;
    } m = {{.rtm_family = AF_INET, .rtm_dst_len = plen, .rtm_table = 254, .rtm_protocol = 4, .rtm_scope = 253, .rtm_type = 1},
           {8, RTA_OIF}, 1};
    char ip[4], w[128];
    inet_pton(AF_INET, a, ip);
    int e = req(del ? RTM_DELROUTE : RTM_NEWROUTE, flags, &m, sizeof m, ip, 4, RTA_DST);
    sprintf(w, "%s route %s: %s", del ? "del" : "add", a, e ? strerrorname_np(e) : "ok");
    show(w);
}
static void ifr(const char *w, int cmd, int v, const char *ip) {
    struct ifreq r = {.ifr_name = "lo"};
    if (cmd == SIOCSIFFLAGS)
        r.ifr_flags = v;
    else if (cmd == SIOCSIFMTU)
        r.ifr_mtu = v;
    else {
        struct sockaddr_in a = {AF_INET};
        a.sin_addr.s_addr = inet_addr(ip);
        memcpy(&r.ifr_addr, &a, sizeof a);
    }
    char b[64];
    sprintf(b, "%s: %s", w, err(ioctl(s, cmd, &r)));
    show(b);
}

int main(void) {
    setbuf(stdout, NULL);
    unshare(CLONE_NEWNET);
    s = socket(AF_INET, SOCK_DGRAM, 0);
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    mon = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    struct sockaddr_nl a = {.nl_family = AF_NETLINK,
                            .nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_IFADDR | RTMGRP_IPV6_ROUTE};
    printf("bind: %s\n", err(bind(mon, (void *)&a, sizeof a)));
    ifr("up", SIOCSIFFLAGS, IFF_UP, 0);
    ifr("up again", SIOCSIFFLAGS, IFF_UP, 0);
    ifr("mtu", SIOCSIFMTU, 9000, 0);
    ifr("same mtu", SIOCSIFMTU, 9000, 0);
    addr(0, NLM_F_CREATE | NLM_F_EXCL, "10.1.0.1", 24);
    addr(0, NLM_F_CREATE | NLM_F_EXCL, "10.1.0.1", 24);
    addr(0, NLM_F_REPLACE, "10.1.0.1", 24);
    addr(0, NLM_F_CREATE, "10.1.0.2", 24);
    addr(0, NLM_F_CREATE, "fd00::1", 64);
    route(0, NLM_F_CREATE | NLM_F_EXCL, "10.2.0.0", 16);
    route(0, NLM_F_CREATE | NLM_F_EXCL, "10.2.0.0", 16);
    route(0, NLM_F_REPLACE, "10.2.0.0", 16);
    route(0, NLM_F_CREATE | NLM_F_APPEND, "10.3.0.0", 16);
    route(1, 0, "10.2.0.0", 16);
    route(1, 0, "10.2.0.0", 16);
    ifr("set address", SIOCSIFADDR, 0, "10.4.0.1");
    ifr("set mask", SIOCSIFNETMASK, 0, "255.255.0.0");
    addr(1, 0, "fd00::1", 64);
    addr(1, 0, "10.1.0.1", 24);
    ifr("down", SIOCSIFFLAGS, 0, 0);
    // One's own changes come back, too, and NETLINK_ADD_MEMBERSHIP.
    int g = RTNLGRP_LINK;
    int m2 = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    printf("join %s\n", err(setsockopt(m2, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &g, sizeof g)));
    close(mon);
    mon = m2;
    ifr("up, links only", SIOCSIFFLAGS, IFF_UP, 0);
    printf("leave %s\n", err(setsockopt(m2, SOL_NETLINK, NETLINK_DROP_MEMBERSHIP, &g, sizeof g)));
    ifr("down, nobody", SIOCSIFFLAGS, 0, 0);
    puts("TEST PASS rtmon");
}
