// Interface flags: SIOCSIFFLAGS and RTM_NEWLINK, who is told, and where they
// show.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_packet.h>
#include <linux/rtnetlink.h>
#include <net/ethernet.h>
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
static int s, nl, ev;
static const char *name(int e) { return e ? strerrorname_np(e) : "ok"; }
static const char *err(int r) { return name(r < 0 ? errno : 0); }
static void events(void) {
    static char r[16384];
    int n;
    usleep(20000);
    while ((n = recv(ev, r, sizeof r, MSG_DONTWAIT)) > 0)
        for (struct nlmsghdr *h = (void *)r; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
            struct ifinfomsg *i = NLMSG_DATA(h);
            if (h->nlmsg_type == RTM_NEWLINK && i->ifi_family == 0 && i->ifi_change)
                printf("    told %d flags %x change %x\n", i->ifi_index, i->ifi_flags & ~0x10040, i->ifi_change);
        }
}
static void show(const char *dev) {
    usleep(50000); // IFF_RUNNING comes later on Linux.
    struct ifreq q = {0};
    strcpy(q.ifr_name, dev);
    ioctl(s, SIOCGIFFLAGS, &q);
    char p[64], b[32] = "";
    sprintf(p, "/sys/class/net/%s/flags", dev);
    int f = open(p, O_RDONLY), n = read(f, b, 31);
    close(f);
    b[n > 0 ? n - 1 : 0] = 0;
    struct {
        struct nlmsghdr h;
        struct ifinfomsg i;
    } m = {{sizeof m, RTM_GETLINK, NLM_F_REQUEST, 1, 0}, {.ifi_index = if_nametoindex(dev)}};
    static char r[8192];
    send(nl, &m, sizeof m, 0);
    n = recv(nl, r, sizeof r, 0);
    struct nlmsghdr *h = (void *)r;
    struct ifinfomsg *i = NLMSG_DATA(h);
    int len = IFLA_PAYLOAD(h), pr = -1, am = -1;
    for (struct rtattr *a = IFLA_RTA(i); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
        if (a->rta_type == IFLA_PROMISCUITY)
            pr = *(int *)RTA_DATA(a);
        if (a->rta_type == 61) // IFLA_ALLMULTI
            am = *(int *)RTA_DATA(a);
    }
    printf("    now %hx, sys %s, link %x promisc %d allmulti %d\n", q.ifr_flags & ~IFF_RUNNING, b, i->ifi_flags, pr, am);
    events();
}
static void set(const char *dev, unsigned f) {
    struct ifreq q = {0};
    strcpy(q.ifr_name, dev);
    q.ifr_flags = f;
    printf("  %s = %x: %s\n", dev, f, err(ioctl(s, SIOCSIFFLAGS, &q)));
    show(dev);
}
static void link_(const char *dev, int ty, unsigned f, unsigned ch) {
    struct {
        struct nlmsghdr h;
        struct ifinfomsg i;
    } m = {{sizeof m, ty, NLM_F_REQUEST | NLM_F_ACK, 1, 0}, {.ifi_index = if_nametoindex(dev), .ifi_flags = f, .ifi_change = ch}};
    static char r[8192];
    send(nl, &m, sizeof m, 0);
    recv(nl, r, sizeof r, 0);
    printf("  %s %s %x/%x: %s\n", ty == RTM_SETLINK ? "set" : "new", dev, f, ch, name(-((struct nlmsgerr *)NLMSG_DATA(r))->error));
    show(dev);
}
static void member(int ty, const char *what) {
    int p = socket(AF_PACKET, SOCK_RAW, 0), v = 1;
    struct packet_mreq q = {.mr_ifindex = 2, .mr_type = ty};
    printf("  %s: %s\n", what, err(setsockopt(p, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &q, sizeof q)));
    (void)v;
    show("eth0");
    close(p);
    printf("  closed\n");
    show("eth0");
}
// What goes out for a datagram, and to whom.
static void frame(const char *to) {
    int p = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)), c = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(9)};
    inet_pton(AF_INET, to, &a.sin_addr);
    printf("  to %s: %s", to, err(sendto(c, "x", 1, 0, (void *)&a, sizeof a)));
    struct ifreq q = {0};
    strcpy(q.ifr_name, "eth0");
    ioctl(s, SIOCGIFHWADDR, &q);
    unsigned char f[2048];
    struct sockaddr_ll l;
    struct timeval tv = {0, 300000};
    setsockopt(p, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    int n, arp = 0, ip = 0, own = 0;
    socklen_t k = sizeof l;
    for (int i = 0; i < 50 && (n = recvfrom(p, f, sizeof f, 0, (void *)&l, &k)) > 0; i++, k = sizeof l) {
        if (l.sll_pkttype != PACKET_OUTGOING || l.sll_ifindex != 2)
            continue;
        arp |= f[12] == 8 && f[13] == 6 && !memcmp(f + 38, &a.sin_addr, 4);
        if (n >= 34 && f[12] == 8 && !f[13] && !memcmp(f + 30, &a.sin_addr, 4))
            ip = 1, own = !memcmp(f, q.ifr_hwaddr.sa_data, 6);
    }
    printf(", arp %d, sent %d%s\n", arp, ip, own ? " to its own address" : "");
    close(p), close(c);
}
int main(void) {
    setbuf(stdout, NULL);
    mkdir("/sys", 0755);
    mount("sysfs", "/sys", "sysfs", 0, 0);
    s = socket(AF_INET, SOCK_DGRAM, 0);
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    int fd = open("/proc/sys/net/ipv6/conf/eth0/accept_ra", O_WRONLY);
    (void)!write(fd, "0", 1);
    struct ifreq q = {0};
    strcpy(q.ifr_name, "eth0");
    ioctl(s, SIOCSIFFLAGS, &q);
    strcpy(q.ifr_name, "lo");
    q.ifr_flags = IFF_UP;
    ioctl(s, SIOCSIFFLAGS, &q);
    ev = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    struct sockaddr_nl g = {.nl_family = AF_NETLINK, .nl_groups = RTMGRP_LINK};
    bind(ev, (void *)&g, sizeof g);
    static const char *const devs[] = {"lo", "eth0"};
    for (int d = 0; d < 2; d++) {
        printf("%s by ioctl\n", devs[d]);
        show(devs[d]);
        for (int up = 0; up < 2; up++) {
            for (int b = 1; b < 16; b++)
                set(devs[d], 1 << b | up);
            set(devs[d], 0x1000 | up);
            set(devs[d], 0xffff ^ !up);
        }
        set(devs[d], 0x1001);
        printf("%s by netlink\n", devs[d]);
        for (int b = 0; b < 20; b++) {
            link_(devs[d], RTM_NEWLINK, 1 << b, 1 << b);
            link_(devs[d], b & 1 ? RTM_NEWLINK : RTM_SETLINK, 0, 1 << b);
        }
        link_(devs[d], RTM_NEWLINK, 0, 0);
        link_(devs[d], RTM_NEWLINK, 0x101, 0);
        link_(devs[d], RTM_NEWLINK, 0x1001, 0);
        link_(devs[d], RTM_NEWLINK, 0, 0x100);
        link_(devs[d], RTM_NEWLINK, 0x1001, 0xffffffff);
    }
    puts("members");
    member(PACKET_MR_PROMISC, "promisc");
    member(PACKET_MR_ALLMULTI, "allmulti");
    set("eth0", 0x1101);
    member(PACKET_MR_PROMISC, "promisc again");
    set("eth0", 0x1001);
    int p = socket(AF_PACKET, SOCK_RAW, 0), o = socket(AF_PACKET, SOCK_RAW, 0);
    static const struct {
        int on, idx, ty, alen, len;
    } t[] = {{1, 9, 1, 0, 16}, {1, 0, 1, 0, 16}, {1, 2, 1, 7, 16}, {1, 2, 1, 7, 18}, {1, 2, 1, 0, 15}, {1, 2, 1, 6, 16}, {1, 2, 0, 5, 16}, {1, 2, 0, 6, 16}, {1, 2, 3, 0, 16}, {1, 2, 3, 6, 16}, {1, 2, 9, 0, 16}, {1, 2, 1, 0, 16}, {1, 2, 1, 0, 16}, {1, 1, 1, 0, 16}, {0, 2, 2, 0, 16}, {0, 9, 1, 0, 16}, {0, 2, 1, 0, 16}, {0, 2, 1, 0, 16}, {0, 2, 1, 0, 16}, {0, 2, 1, 6, 16}, {0, 2, 1, 0, 12}, {1, 2, 2, 0, 16}, {1, 2, 2, 3, 16}, {0, 2, 2, 0, 16}};
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        struct {
            struct packet_mreq q;
            char more[8];
        } x = {{.mr_ifindex = t[i].idx, .mr_type = t[i].ty, .mr_alen = t[i].alen, .mr_address = {1, 0, 0x5e, 1, 1, 1}}, {0}};
        printf("  %s if %d type %d alen %d len %d: %s\n", t[i].on ? "add" : "drop", t[i].idx, t[i].ty, t[i].alen, t[i].len,
               err(setsockopt(p, SOL_PACKET, t[i].on ? PACKET_ADD_MEMBERSHIP : PACKET_DROP_MEMBERSHIP, &x, t[i].len)));
        show(t[i].idx == 1 ? "lo" : "eth0");
    }
    struct packet_mreq pq = {.mr_ifindex = 2, .mr_type = PACKET_MR_PROMISC};
    setsockopt(o, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &pq, sizeof pq);
    show("eth0");
    set("eth0", 0x1000);
    set("eth0", 0x1001);
    close(p);
    show("eth0");
    show("lo");
    close(o);
    show("eth0");
    puts("no arp");
    strcpy(q.ifr_name, "eth0");
    struct sockaddr_in *a = (void *)&q.ifr_addr;
    a->sin_family = AF_INET;
    inet_pton(AF_INET, "10.0.2.15", &a->sin_addr);
    ioctl(s, SIOCSIFADDR, &q);
    inet_pton(AF_INET, "255.255.255.0", &a->sin_addr);
    ioctl(s, SIOCSIFNETMASK, &q);
    events();
    frame("10.0.2.77");
    set("eth0", 0x1081);
    frame("10.0.2.78");
    frame("10.0.2.2");
    set("eth0", 0x1001);
    frame("10.0.2.79");
    puts("IPv6");
    for (int i = 0; i < 4; i++) {
        set("eth0", i & 1 ? 0x1080 : 0x1000);
        if (i & 2)
            set("eth0", i & 1 ? 0x1081 : 0x1001);
        struct {
            struct nlmsghdr h;
            struct ifaddrmsg i;
            struct rtattr a;
            struct in6_addr ip;
        } m = {{sizeof m, RTM_NEWADDR, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE, 1, 0}, {AF_INET6, 64, 0, 0, 2}, {20, IFA_LOCAL}, {{{0xfd, 0, [15] = i + 1}}}};
        static char r[8192];
        send(nl, &m, sizeof m, 0);
        recv(nl, r, sizeof r, 0);
        printf("  add: %s\n", name(-((struct nlmsgerr *)NLMSG_DATA(r))->error));
        for (int k = 0; k < 2; k++) {
            char l[200], a[40], n[20];
            unsigned x, pl, sc, fl;
            FILE *f = fopen("/proc/net/if_inet6", "r");
            while (fgets(l, sizeof l, f))
                if (sscanf(l, "%39s %x %x %x %x %19s", a, &x, &pl, &sc, &fl, n) == 6 && !strncmp(a, "fd00", 4))
                    printf("    %s flags %x\n", a, fl);
            fclose(f);
            if (!k)
                set("eth0", i & 1 ? 0x1081 : 0x1001), usleep(2500000);
        }
    }
    puts("no multicast");
    frame("224.1.1.1");
    set("eth0", 1);
    frame("224.1.1.1");
    int m = socket(AF_INET, SOCK_DGRAM, 0);
    struct ip_mreqn j = {.imr_ifindex = 2};
    inet_pton(AF_INET, "224.1.1.1", &j.imr_multiaddr);
    printf("  join: %s\n", err(setsockopt(m, IPPROTO_IP, IP_ADD_MEMBERSHIP, &j, sizeof j)));
    set("eth0", 0x1001);
    if (!fork()) {
        (void)!setuid(1000);
        strcpy(q.ifr_name, "eth0");
        q.ifr_flags = 0x1101;
        printf("not root: %s\n", err(ioctl(s, SIOCSIFFLAGS, &q)));
        _exit(0);
    }
    usleep(200000);
    puts("TEST PASS ifflags");
}
