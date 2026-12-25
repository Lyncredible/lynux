// rtnetlink's notifications: who hears of links, addresses and routes that
// change, in which order, and what they say.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <net/route.h>
#include <poll.h>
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

static void eth(const char *w, int cmd, int v, const char *ip) {
    struct ifreq r = {.ifr_name = "eth0"};
    struct sockaddr_in a = {AF_INET};
    if (ip) {
        a.sin_addr.s_addr = inet_addr(ip);
        memcpy(&r.ifr_addr, &a, sizeof a);
    } else
        r.ifr_flags = v;
    long e = ioctl(s, cmd, &r);
    if (w)
        printf("eth0 %s: %s\n", w, err(e));
}
static void ether(void) {
    s = socket(AF_INET, SOCK_DGRAM, 0);
    mon = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    eth(0, SIOCSIFFLAGS, 0, 0);
    eth(0, SIOCSIFADDR, 0, "0.0.0.0");
    eth(0, SIOCSIFFLAGS, IFF_UP | IFF_BROADCAST | IFF_MULTICAST, 0);
    struct sockaddr_nl a = {.nl_family = AF_NETLINK, .nl_groups = RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE};
    bind(mon, (void *)&a, sizeof a);
    eth("address", SIOCSIFADDR, 0, "10.4.0.1");
    show("eth0 has it");
    eth("mask", SIOCSIFNETMASK, 0, "255.255.0.0");
    show("eth0 has it");
    eth("no address", SIOCSIFADDR, 0, "0.0.0.0");
    show("eth0 lost it");
    eth("address", SIOCSIFADDR, 0, "10.4.0.1");
    show("eth0 has it");
    eth("down", SIOCSIFFLAGS, IFF_BROADCAST | IFF_MULTICAST, 0);
    show("eth0 is down");
    eth("up", SIOCSIFFLAGS, IFF_UP | IFF_BROADCAST | IFF_MULTICAST, 0);
    show("eth0 is up");
    close(mon);
    close(s);
}

int main(void) {
    setbuf(stdout, NULL);
    // A broadcast address that is set comes before the subnet (eth0).
    ether();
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
    addr(0, NLM_F_REPLACE, "fd00::1", 64);
    addr(0, NLM_F_CREATE, "fd00::2", 64);
    addr(1, 0, "fd00::2", 64);
    route(0, NLM_F_CREATE | NLM_F_EXCL, "10.2.0.0", 16);
    route(0, NLM_F_CREATE | NLM_F_EXCL, "10.2.0.0", 16);
    route(0, NLM_F_REPLACE, "10.2.0.0", 16);
    route(0, NLM_F_CREATE | NLM_F_APPEND, "10.3.0.0", 16);
    route(0, NLM_F_CREATE | NLM_F_APPEND, "10.3.0.0", 16);
    route(1, 0, "10.2.0.0", 16);
    route(1, 0, "10.2.0.0", 16);
    ifr("set address", SIOCSIFADDR, 0, "10.4.0.1");
    ifr("set mask", SIOCSIFNETMASK, 0, "255.255.0.0");
    addr(1, 0, "fd00::1", 64);
    addr(1, 0, "10.1.0.1", 24);
    ifr("down", SIOCSIFFLAGS, 0, 0);
    // A socket that isn't bound hears nothing, even in a group.
    int g = RTNLGRP_LINK;
    int m2 = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    printf("join %s\n", err(setsockopt(m2, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &g, sizeof g)));
    close(mon);
    mon = m2;
    ifr("up, not bound", SIOCSIFFLAGS, IFF_UP, 0);
    a.nl_groups = 1;
    printf("bind: %s\n", err(bind(mon, (void *)&a, sizeof a)));
    ifr("down, links only", SIOCSIFFLAGS, 0, 0);
    printf("leave %s\n", err(setsockopt(m2, SOL_NETLINK, NETLINK_DROP_MEMBERSHIP, &g, sizeof g)));
    ifr("down, nobody", SIOCSIFFLAGS, 0, 0);
    ifr("up, nobody", SIOCSIFFLAGS, IFF_UP, 0);
    // Options, and what they read back as.
    for (int o = 0; o < 15; o++) {
        int v = 1, w = -1;
        socklen_t l = sizeof w;
        printf("option %d: set %s", o, err(setsockopt(mon, SOL_NETLINK, o, &v, sizeof v)));
        int e = getsockopt(mon, SOL_NETLINK, o, &w, &l);
        printf(", get %s", err(e));
        printf(" %x len %d\n", o == 9 ? 0 : w, o == 9 ? 0 : l);
        if (o != 1 && o != 2)
            v = 0, setsockopt(mon, SOL_NETLINK, o, &v, sizeof v);
    }
    int bad[] = {0, -1, 1000, 40, 39, 37, 36, 33};
    for (int i = 0; i < 8; i++)
        printf("option group %d: %s\n", bad[i], err(setsockopt(mon, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &bad[i], 4)));
    printf("option short: %s\n", err(setsockopt(mon, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &g, 2)));
    // The group in a control message.
    int on = 1;
    setsockopt(mon, SOL_NETLINK, NETLINK_PKTINFO, &on, 4);
    setsockopt(mon, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &g, 4);
    struct sockaddr_nl me;
    socklen_t ml = sizeof me;
    getsockname(mon, (void *)&me, &ml);
    printf("option name: groups %x\n", me.nl_groups);
    ifr("mtu for all", SIOCSIFMTU, 1000, 0) ;
    struct ifreq q = {.ifr_name = "lo", .ifr_mtu = 1001};
    ioctl(s, SIOCSIFMTU, &q);
    char d[8192], cb[128];
    struct iovec io = {d, sizeof d};
    struct msghdr mh = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb};
    int n = recvmsg(mon, &mh, MSG_DONTWAIT);
    struct cmsghdr *c = CMSG_FIRSTHDR(&mh);
    printf("option pktinfo: %s", n > 0 ? "message" : "none");
    if (c)
        printf(" level %d type %d len %d group %d", c->cmsg_level, c->cmsg_type, (int)c->cmsg_len, *(int *)CMSG_DATA(c));
    // Too many to keep: ENOBUFS once, then what was kept.
    for (int i = 0; i < 2000; i++) {
        q.ifr_mtu = 2000 + i;
        ioctl(s, SIOCSIFMTU, &q);
    }
    struct pollfd pf = {mon, POLLIN};
    poll(&pf, 1, 0);
    printf("\noption overrun: poll %x, first %s", pf.revents, err(recv(mon, d, sizeof d, MSG_DONTWAIT)));
    printf(", then %s\n", err(recv(mon, d, sizeof d, MSG_DONTWAIT)));
    // Nothing more until all of it is read, though there is room again.
    for (int k = 0; k < 2; k++) {
        for (int i = 0; k == 0 && i < 20; i++)
            recv(mon, d, sizeof d, MSG_DONTWAIT);
        q.ifr_mtu = 5000 + k;
        ioctl(s, SIOCSIFMTU, &q);
        int last = 0, bad = 0, r;
        while ((r = recv(mon, d, sizeof d, MSG_DONTWAIT)) > 0 || errno == ENOBUFS) {
            if (r < 0) {
                bad++;
                continue;
            }
            struct nlmsghdr *h = (void *)d;
            struct ifinfomsg *m = NLMSG_DATA(h);
            int l = h->nlmsg_len - NLMSG_LENGTH(sizeof *m);
            for (struct rtattr *t = IFLA_RTA(m); RTA_OK(t, l); t = RTA_NEXT(t, l))
                if (t->rta_type == IFLA_MTU)
                    last = *(int *)RTA_DATA(t);
        }
        printf("option change %d: %s, errors %d\n", k, last == q.ifr_mtu ? "heard" : "missed", bad);
    }
    for (int i = 0; i < 2000; i++) {
        q.ifr_mtu = 2000 + i;
        ioctl(s, SIOCSIFMTU, &q);
    }
    // NETLINK_NO_ENOBUFS ends that at once.
    for (int i = 0; i < 20; i++)
        recv(mon, d, sizeof d, MSG_DONTWAIT);
    setsockopt(mon, SOL_NETLINK, NETLINK_NO_ENOBUFS, &on, 4);
    q.ifr_mtu = 6000;
    ioctl(s, SIOCSIFMTU, &q);
    int found = 0, r;
    while ((r = recv(mon, d, sizeof d, MSG_DONTWAIT)) > 0)
        found |= memmem(d, r, &q.ifr_mtu, 4) != 0;
    printf("option NO_ENOBUFS: %s\n", found ? "heard" : "missed");
    int off = 0;
    setsockopt(mon, SOL_NETLINK, NETLINK_NO_ENOBUFS, &off, 4);
    for (int i = 0; i < 2000; i++) {
        q.ifr_mtu = 2000 + i;
        ioctl(s, SIOCSIFMTU, &q);
    }
    int se;
    socklen_t sl = sizeof se;
    getsockopt(mon, SOL_SOCKET, SO_ERROR, &se, &sl);
    printf("option SO_ERROR: %s", se ? strerrorname_np(se) : "0");
    printf(", recv %s\n", err(recv(mon, d, sizeof d, MSG_DONTWAIT)));
    // Groups that need CAP_NET_ADMIN.
    seteuid(1000);
    for (g = 29; g <= 32; g++) {
        int u = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
        printf("option user joins %d: %s", g, err(setsockopt(u, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &g, 4)));
        struct sockaddr_nl b = {.nl_family = AF_NETLINK, .nl_groups = 1u << (g - 1)};
        close(u);
        u = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
        printf(", binds %s\n", err(bind(u, (void *)&b, sizeof b)));
        close(u);
    }
    puts("TEST PASS rtmon");
}
