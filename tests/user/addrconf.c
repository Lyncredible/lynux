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
static void addr(int cmd, const char *a, int flags) {
    struct {
        struct nlmsghdr h;
        struct ifaddrmsg a;
        struct rtattr r;
        struct in6_addr ip;
        struct rtattr f;
        int flags;
    } q = {{sizeof q, cmd, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE, 1}, {AF_INET6, 64, 0, 0, eth}, {20, IFA_LOCAL}, {}, {8, IFA_FLAGS}, flags};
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
int main(void) {
    setbuf(stdout, NULL);
    mkdir("/proc", 0755);
    mount("proc", "/proc", "proc", 0, 0);
    eth = if_nametoindex("eth0");
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    struct sockaddr_nl me = {AF_NETLINK, .nl_groups = RTMGRP_IPV6_IFADDR};
    bind(nl, (void *)&me, sizeof me);
    static const char *ks[] = {"accept_dad", "accept_ra", "addr_gen_mode", "autoconf", "dad_transmits", "disable_ipv6", "router_solicitations", "use_tempaddr", "optimistic_dad", "enhanced_dad", "keep_addr_on_down"};
    for (int i = 0; i < 11; i++)
        for (int j = 0; j < 3; j++) {
            char b[60];
            snprintf(b, sizeof b, "%s/%s", (const char *[]){"all", "default", "eth0"}[j], ks[i]);
            conf(b, 0);
        }
    conf("eth0/router_solicitations", "0");
    conf("eth0/accept_ra", "0");
    up(0);
    usleep(100000);
    char b[4000];
    while (recv(nl, b, sizeof b, MSG_DONTWAIT) > 0)
        ; // eth0 may have been up
    show("start");
    up(1);
    events(3000);
    show("later");
    bnd("fe80::5054:ff:fe12:3456");
    addr(RTM_NEWADDR, "fd00:1::1", 0);
    show("at once");
    bnd("fd00:1::1");
    events(3000);
    show("later");
    addr(RTM_NEWADDR, "fd00:2::1", IFA_F_NODAD);
    events(100);
    addr(RTM_NEWADDR, "fd00:3::1", IFA_F_OPTIMISTIC);
    events(3000);
    up(0);
    events(100);
    show("down");
    up(1);
    events(3000);
    show("up again");
    conf("eth0/disable_ipv6", "1");
    events(100);
    show("disabled");
    addr(RTM_NEWADDR, "fd00:4::1", 0);
    conf("eth0/disable_ipv6", "0");
    events(3000);
    show("enabled");
    up(0);
    conf("eth0/accept_dad", "0");
    events(100);
    up(1);
    events(1500);
    show("no DAD");
    addr(RTM_NEWADDR, "fd00:5::1", 0);
    events(100);
    up(0);
    conf("eth0/addr_gen_mode", "1");
    events(100);
    up(1);
    events(1500);
    show("no address");
    conf("eth0/addr_gen_mode", "9");
    conf("eth0/addr_gen_mode", "0");
    events(1500);
    show("again");
    // The other end has fe80::2 and answers for it.
    conf("eth0/accept_dad", "1");
    addr(RTM_NEWADDR, "fe80::2", 0);
    events(3000);
    show("duplicate");
    bnd("fe80::2");
    addr(RTM_NEWADDR, "fe80::2", 0);
    addr(RTM_DELADDR, "fe80::2", 0);
    events(100);
    conf("eth0/dad_transmits", "0");
    addr(RTM_NEWADDR, "fe80::2", 0);
    events(3000);
    addr(RTM_DELADDR, "fe80::2", 0);
    conf("eth0/dad_transmits", "1");
    // While down.
    up(0);
    events(100);
    addr(RTM_NEWADDR, "fd00:6::1", 0);
    events(100);
    show("added while down");
    up(1);
    events(3000);
    show("up");
    puts(" for all");
    conf("all/disable_ipv6", "1");
    events(100);
    conf("default/disable_ipv6", 0);
    conf("eth0/disable_ipv6", 0);
    conf("lo/disable_ipv6", 0);
    bnd("::1");
    conf("all/disable_ipv6", "0");
    events(3000);
    conf("lo/disable_ipv6", 0);
    bnd("::1");
    show("enabled");
    conf("all/addr_gen_mode", "1");
    conf("eth0/addr_gen_mode", 0);
    puts("TEST PASS addrconf");
}
