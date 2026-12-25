// Lynux's limits on IPv6 routes: 256 tables in use besides main and local,
// 1024 routes; replacing needs no room, and the kernel's own always have it.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
static int nl;
static const char *name(int e) { return e ? strerrorname_np(e) : "ok"; }
static int talk(void *q, int n) {
    char b[1000];
    send(nl, q, n, 0);
    recv(nl, b, sizeof b, 0);
    return -((struct nlmsgerr *)NLMSG_DATA(b))->error;
}
static int rt(int cmd, int fl, int table, int i, int proto) {
    struct {
        struct nlmsghdr h;
        struct rtmsg r;
        struct rtattr a;
        unsigned char ip[16];
        struct rtattr t;
        int table;
    } q = {{sizeof q, cmd, NLM_F_REQUEST | NLM_F_ACK | fl}, {AF_INET6, 64, .rtm_protocol = proto, .rtm_type = 7}, {20, RTA_DST}, {0xfd, 1, 0, 0, i >> 8, i}, {8, RTA_TABLE}, table};
    return talk(&q, sizeof q);
}
static int addr(int cmd, int i) {
    struct {
        struct nlmsghdr h;
        struct ifaddrmsg a;
        struct rtattr r;
        unsigned char ip[16];
    } q = {{sizeof q, cmd, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE}, {AF_INET6, 64, 0, 0, 1}, {20, IFA_LOCAL}, {0xfd, 2, 0, 0, 0, i, [15] = 1}};
    return talk(&q, sizeof q);
}
// Routes, and those to fd02::/16.
static void count(void) {
    char b[300];
    int n = 0, own = 0;
    FILE *f = fopen("/proc/net/ipv6_route", "r");
    while (fgets(b, sizeof b, f)) {
        n += strstr(b, " ffffffff ") == 0;
        own += !strncmp(b, "fd02", 4);
    }
    fclose(f);
    printf("routes %d, of the address %d\n", n, own);
}
int main(void) {
    int e = 0, i;
    setbuf(stdout, NULL);
    mkdir("/proc", 0755);
    mount("proc", "/proc", "proc", 0, 0);
    unshare(CLONE_NEWNET);
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    for (i = 0; !e && i < 2000; i++)
        e = rt(RTM_NEWROUTE, NLM_F_CREATE, 1000 + i, 0, 3);
    printf("table %d: %s\n", i, name(e));
    // Main had no route yet.
    struct ifreq r = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    ioctl(socket(AF_INET, SOCK_DGRAM, 0), SIOCSIFFLAGS, &r);
    printf("address: %s\n", name(addr(RTM_NEWADDR, 1)));
    count();
    printf("in main: %s\n", name(rt(RTM_NEWROUTE, NLM_F_CREATE, 254, 0, 3)));
    printf("delete one: %s\n", name(rt(RTM_DELROUTE, 0, 1000, 0, 0)));
    printf("a new table: %s\n", name(rt(RTM_NEWROUTE, NLM_F_CREATE, 9999, 0, 3)));
    printf("another: %s\n", name(rt(RTM_NEWROUTE, NLM_F_CREATE, 9998, 0, 3)));
    for (i = 1, e = 0; !e && i < 5000; i++)
        e = rt(RTM_NEWROUTE, NLM_F_CREATE, 254, i, 3);
    printf("full: %s\n", name(e));
    count();
    printf("again: %s\n", name(rt(RTM_NEWROUTE, NLM_F_CREATE, 254, 1, 3)));
    printf("exclusively: %s\n", name(rt(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, 254, 1, 3)));
    printf("replace: %s\n", name(rt(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, 254, 1, 4)));
    printf("replace none: %s\n", name(rt(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, 254, 4999, 4)));
    printf("address: %s\n", name(addr(RTM_NEWADDR, 2)));
    count();
    puts("TEST PASS fib6max");
}
