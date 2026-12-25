// IPv6 addresses of link scope: which interface a socket takes them on, and
// sending when no source address will do.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_addr.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
static int eth, u;
static const char *name(int e) { return e ? strerrorname_np(e) : "ok"; }
static struct sockaddr_in6 at(const char *a, int scope, int port) {
    struct sockaddr_in6 x = {AF_INET6, htons(port)};
    inet_pton(AF_INET6, a, &x.sin6_addr);
    x.sin6_scope_id = scope;
    return x;
}
static void sysctl(const char *n, const char *v) {
    char p[100];
    sprintf(p, "/proc/sys/net/ipv6/conf/eth0/%s", n);
    FILE *f = fopen(p, "w");
    if (f)
        fputs(v, f), fclose(f);
}
static void flags(const char *n, int up) {
    struct ifreq q = {0};
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    strcpy(q.ifr_name, n);
    ioctl(s, SIOCGIFFLAGS, &q);
    q.ifr_flags = up ? q.ifr_flags | IFF_UP : q.ifr_flags & ~IFF_UP;
    ioctl(s, SIOCSIFFLAGS, &q);
    close(s);
}
static void addr(int cmd, const char *a) {
    struct {
        struct nlmsghdr h;
        struct ifaddrmsg a;
        struct rtattr r;
        struct in6_addr ip;
    } q = {{sizeof q, cmd, NLM_F_REQUEST | NLM_F_ACK | (cmd == RTM_NEWADDR ? NLM_F_CREATE : 0)}, {AF_INET6, 64, IFA_F_NODAD, 0, eth}, {20, IFA_LOCAL}};
    char b[1000];
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    inet_pton(AF_INET6, a, &q.ip);
    send(s, &q, sizeof q, 0);
    recv(s, b, sizeof b, 0);
    close(s);
    printf("%s %s: %s\n", cmd == RTM_NEWADDR ? "add" : "del", a, name(-((struct nlmsgerr *)NLMSG_DATA(b))->error));
    usleep(200000);
}
static void new(int type) {
    if (u > 0)
        close(u);
    u = socket(AF_INET6, type, 0);
}
// The device the socket is bound to, and its addresses.
static void state(void) {
    int d = -1;
    socklen_t l = 4;
    struct sockaddr_in6 a = {0}, b = {0};
    char x[64];
    getsockopt(u, SOL_SOCKET, SO_BINDTOIFINDEX, &d, &l);
    l = sizeof a;
    getsockname(u, (void *)&a, &l);
    printf(", dev %d, from %s%%%d", d, inet_ntop(AF_INET6, &a.sin6_addr, x, sizeof x), a.sin6_scope_id);
    l = sizeof b;
    if (!getpeername(u, (void *)&b, &l))
        printf(", to %s%%%d", inet_ntop(AF_INET6, &b.sin6_addr, x, sizeof x), b.sin6_scope_id);
    puts("");
}
static void con(const char *a, int scope) {
    struct sockaddr_in6 x = at(a, scope, 9);
    int r = connect(u, (void *)&x, sizeof x);
    printf("  connect %s%%%d: %s", a, scope, name(r ? errno : 0));
    state();
}
static void bnd(const char *a, int scope) {
    struct sockaddr_in6 x = at(a, scope, 0);
    int r = bind(u, (void *)&x, sizeof x);
    printf("  bind %s%%%d: %s", a, scope, name(r ? errno : 0));
    state();
}
static void snd(const char *a, int scope) {
    struct sockaddr_in6 x = at(a, scope, 9);
    int r = sendto(u, "x", 1, 0, (void *)&x, sizeof x);
    printf("  send %s%%%d: %s", a, scope, name(r < 0 ? errno : 0));
    state();
}
static void undo(void) {
    struct sockaddr x = {AF_UNSPEC};
    printf("  disconnect: %s", name(connect(u, &x, sizeof x) ? errno : 0));
    state();
}
static void set(int level, int opt, int v, const char *what) {
    printf("  %s %d: %s\n", what, v, name(setsockopt(u, level, opt, &v, 4) ? errno : 0));
}
static void all(int type) {
    printf("type %d\n", type);
    static const char *const to[] = {"fe80::5", "ff01::fb", "ff02::fb", "ff00::fb", "ff03::fb", "ff05::fb", "fd00:1::5"};
    for (int i = 0; i < 7; i++)
        for (int s = 0; s <= eth; s++) {
            new(type | SOCK_NONBLOCK);
            con(to[i], s);
        }
    new(type | SOCK_NONBLOCK);
    con("fe80::5", 77);
    new(type | SOCK_NONBLOCK);
    set(SOL_SOCKET, SO_BINDTOIFINDEX, eth, "device");
    con("fe80::5", 0);
    new(type | SOCK_NONBLOCK);
    set(SOL_SOCKET, SO_BINDTOIFINDEX, 1, "device");
    con("fe80::5", eth);
    con("fd00:1::5", eth);
    puts(" bound");
    static const char *const by[] = {"fe80::1", "fd00:1::1", "::", "fe80::7", "ff02::7"};
    for (int i = 0; i < 5; i++)
        for (int s = 0; s <= eth; s++) {
            new(type | SOCK_NONBLOCK);
            bnd(by[i], s);
            con("fe80::5", 0);
        }
    new(type | SOCK_NONBLOCK);
    bnd("fe80::1", 77);
    new(type | SOCK_NONBLOCK);
    bnd("fe80::1", eth);
    con("fd00:1::5", 0);
}
int main(void) {
    setbuf(stdout, NULL);
    mkdir("/proc", 0755);
    mount("proc", "/proc", "proc", 0, 0);
    sysctl("accept_ra", "0");
    sysctl("addr_gen_mode", "1");
    eth = if_nametoindex("eth0");
    flags("lo", 1);
    flags("eth0", 0);
    flags("eth0", 1);
    usleep(1500000);
    puts("no address");
    new(SOCK_DGRAM);
    snd("ff02::1", 0);
    snd("ff02::1", eth);
    snd("ff05::1", 0);
    snd("fe80::5", eth);
    snd("fd00:1::5", 0);
    new(SOCK_DGRAM);
    con("ff05::1", 0);
    con("ff02::1", eth);
    new(SOCK_DGRAM);
    bnd("::1", 0);
    snd("ff05::1", 0);
    addr(RTM_NEWADDR, "fe80::1");
    addr(RTM_NEWADDR, "fd00:1::1");
    all(SOCK_DGRAM);
    all(SOCK_STREAM);
    puts("again");
    new(SOCK_DGRAM);
    con("fe80::5", eth);
    con("fe80::6", 0);
    con("fd00:1::5", 0);
    con("fe80::6", 0);
    con("fe80::6", 1);
    undo();
    con("fe80::6", 0);
    puts("multicast interface");
    new(SOCK_DGRAM);
    set(IPPROTO_IPV6, IPV6_MULTICAST_IF, eth, "multicast interface");
    con("ff02::fb", 0);
    new(SOCK_DGRAM);
    set(IPPROTO_IPV6, IPV6_MULTICAST_IF, eth, "multicast interface");
    con("fe80::5", 0);
    new(SOCK_DGRAM);
    set(IPPROTO_IPV6, IPV6_MULTICAST_IF, eth, "multicast interface");
    con("ff05::fb", 0);
    puts("sends");
    new(SOCK_DGRAM);
    snd("fe80::5", 0);
    snd("fe80::5", eth);
    snd("fe80::5", 1);
    snd("fe80::5", 77);
    snd("ff02::fb", 0);
    snd("ff02::fb", eth);
    snd("fd00:1::5", eth);
    puts("device, then disconnect");
    new(SOCK_DGRAM);
    set(SOL_SOCKET, SO_BINDTOIFINDEX, eth, "device");
    con("fd00:1::5", 0);
    undo();
    new(SOCK_DGRAM);
    bnd("fe80::1", eth);
    con("fe80::5", 0);
    undo();
    addr(RTM_DELADDR, "fd00:1::1");
    puts("link-local address only");
    new(SOCK_DGRAM);
    snd("ff05::1", 0);
    con("ff05::1", 0);
    puts("TEST PASS scope6");
}
