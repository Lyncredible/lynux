// SO_BINDTODEVICE: what a socket receives, and which sockets share a port.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/ipv6.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static const char *name(int e) { return e ? strerrorname_np(e) : "0"; }
static const char *err(long r) { return r < 0 ? name(errno) : "ok"; }
static int v6;
static const char *devs[] = {"", "lo", "eth0"};
static int opt(int s, int l, int n, int v) { return setsockopt(s, l, n, &v, sizeof v); }
static int soerr(int s) {
    int e = -1;
    socklen_t n = sizeof e;
    getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &n);
    return e;
}
static unsigned short sum(void *p, int n) {
    unsigned s = 0;
    for (unsigned short *w = p; n > 1; n -= 2)
        s += *w++;
    s = (s >> 16) + (s & 0xffff);
    return ~(s + (s >> 16));
}
// "" is any address.
static socklen_t addr(struct sockaddr_storage *a, int six, const char *ip, int port) {
    memset(a, 0, sizeof *a);
    if (six) {
        struct sockaddr_in6 *b = (void *)a;
        b->sin6_family = AF_INET6, b->sin6_port = htons(port), inet_pton(AF_INET6, *ip ? ip : "::", &b->sin6_addr);
        return sizeof *b;
    }
    struct sockaddr_in *b = (void *)a;
    b->sin_family = AF_INET, b->sin_port = htons(port), b->sin_addr.s_addr = *ip ? inet_addr(ip) : 0;
    return sizeof *b;
}
enum { UDP, RAW, PING, TCP };
static const char *kinds[] = {"udp", "raw", "ping", "tcp"};
static int make(int six, int kind) {
    int f = six ? AF_INET6 : AF_INET;
    int s = kind == UDP ? socket(f, SOCK_DGRAM, 0) : kind == RAW ? socket(f, SOCK_RAW, 253) : kind == TCP ? socket(f, SOCK_STREAM, 0) : socket(f, SOCK_DGRAM, six ? IPPROTO_ICMPV6 : IPPROTO_ICMP);
    fcntl(s, F_SETFL, O_NONBLOCK);
    return s;
}
static int on(int s, const char *dev) { return setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, dev, strlen(dev)); }
static int bound(int s, int six, const char *ip, int port) {
    struct sockaddr_storage a;
    socklen_t n = addr(&a, six, ip, port);
    return bind(s, (void *)&a, n);
}
static int got(int s) {
    char b[300];
    int n = 0;
    while (recv(s, b, sizeof b, 0) > 0)
        n++;
    return n;
}
// Send one packet of the kind to `ip` from a socket of no device.
static void hit(int kind, const char *ip, int port) {
    int c = make(v6, kind == PING ? PING : kind);
    struct sockaddr_storage a;
    socklen_t n = addr(&a, v6, ip, port);
    connect(c, (void *)&a, n);
    char b[12] = {v6 ? 128 : 8};
    if (kind != TCP)
        send(c, b, 12, 0);
    usleep(30000);
    printf(" sender %s", name(soerr(c)));
    close(c);
}
static void ports(void) {
    // Two on one port.
    for (int kind = UDP; kind <= TCP; kind += TCP)
        for (int how = 0; how < 3; how++)
            for (int a = 0; a < 3; a++) {
                printf("  %s%s, '%s' then", kinds[kind], how == 0 ? "" : how == 1 ? " reuseaddr" : " reuseport", devs[a]);
                for (int b = 0; b < 3; b++) {
                    int x = make(v6, kind), y = make(v6, kind);
                    if (how)
                        opt(x, SOL_SOCKET, how == 1 ? SO_REUSEADDR : SO_REUSEPORT, 1), opt(y, SOL_SOCKET, how == 1 ? SO_REUSEADDR : SO_REUSEPORT, 1);
                    on(x, devs[a]), on(y, devs[b]);
                    int r = bound(x, v6, "", 800);
                    if (!r && kind == TCP)
                        r = listen(x, 5);
                    printf(" '%s' %s", devs[b], r ? err(r) : err(bound(y, v6, "", 800)));
                    if (kind == TCP)
                        printf("/%s", err(listen(y, 5)));
                    close(x), close(y);
                }
                puts("");
            }
    // A device given or taken after the bind.
    int x = make(v6, UDP), y = make(v6, UDP), z = make(v6, UDP);
    on(x, "lo"), on(y, "eth0");
    printf("  lo %s", err(bound(x, v6, "", 800)));
    printf(", eth0 %s", err(bound(y, v6, "", 800)));
    printf(", none %s", err(bound(z, v6, "", 800)));
    printf(", both on lo %s", err(on(y, "lo")));
    printf(", both on none %s", err(on(y, ""))), on(x, "");
    printf(", none %s\n", err(bound(z, v6, "", 800)));
    close(x), close(y), close(z);
}
static void alone(const char *lo, const char *eth) {
    const char *to[] = {lo, eth};
    for (int kind = UDP; kind <= TCP; kind++)
        for (int d = 0; d < 3; d++) {
            printf("  %s on '%s':", kinds[kind], devs[d]);
            for (int i = 0; i < 2; i++) {
                int s = make(v6, kind == PING ? RAW : kind);
                if (kind == PING) // replies, on a raw socket
                    close(s), s = socket(v6 ? AF_INET6 : AF_INET, SOCK_RAW | SOCK_NONBLOCK, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP);
                on(s, devs[d]);
                bound(s, v6, "", kind == RAW || kind == PING ? 0 : 800);
                if (kind == TCP)
                    listen(s, 5);
                printf(" to %s", to[i]);
                hit(kind, to[i], 800);
                int a = kind == TCP ? accept(s, 0, 0) : -1;
                printf(" got %d;", kind == TCP ? a >= 0 : got(s));
                close(a), close(s);
            }
            puts("");
        }
    // A ping socket's own replies.
    for (int d = 0; d < 3; d++)
        for (int i = 0; i < 2; i++) {
            int s = make(v6, PING);
            struct sockaddr_storage a;
            socklen_t n = addr(&a, v6, to[i], 0);
            char b[12] = {v6 ? 128 : 8};
            int r = sendto(s, b, 12, 0, (void *)&a, n);
            printf("  ping %s, then on '%s': %s", to[i], devs[d], err(r));
            usleep(30000);
            printf(" got %d", got(s));
            on(s, devs[d]);
            r = sendto(s, b, 12, 0, (void *)&a, n);
            printf(", then %s", err(r)), usleep(30000);
            printf(" got %d\n", got(s));
            close(s);
        }
}
// From a socket on a device, to one of none.
static void senders(const char *lo, const char *eth) {
    const char *to[] = {lo, eth};
    for (int kind = UDP; kind <= RAW; kind++)
        for (int d = 0; d < 3; d++) {
            printf("  %s sent on '%s':", kinds[kind], devs[d]);
            for (int i = 0; i < 2; i++) {
                int s = make(v6, kind), c = make(v6, kind);
                bound(s, v6, "", kind == RAW ? 0 : 800);
                on(c, devs[d]);
                struct sockaddr_storage a;
                socklen_t n = addr(&a, v6, to[i], kind == RAW ? 0 : 800);
                printf(" to %s %s", to[i], err(sendto(c, "hello, there", 12, 0, (void *)&a, n)));
                usleep(30000);
                printf(" got %d;", got(s));
                close(s), close(c);
            }
            puts("");
        }
}
// Two on one port, one of them on lo: the order of the binds, 5 packets.
static void order(const char *lo) {
    for (int kind = UDP; kind <= TCP; kind += TCP)
        for (int how = kind == TCP ? 2 : 1; how < 3; how++)
            for (int first = 0; first < 2; first++) {
                int n[2] = {0}, s[2];
                for (int k = 0; k < 2; k++) {
                    int q = k ^ first;
                    s[q] = make(v6, kind);
                    opt(s[q], SOL_SOCKET, how == 1 ? SO_REUSEADDR : SO_REUSEPORT, 1);
                    on(s[q], devs[q]);
                    bound(s[q], v6, "", 800);
                    if (kind == TCP)
                        listen(s[q], 50);
                }
                printf("  %s %s, '%s' first:", kinds[kind], how == 1 ? "reuseaddr" : "reuseport", devs[first]);
                for (int t = 0; t < 5; t++) {
                    hit(kind, lo, 800);
                    for (int k = 0; k < 2; k++) {
                        int a = kind == TCP ? accept(s[k], 0, 0) : got(s[k]);
                        n[k] += kind == TCP ? a >= 0 : a;
                        if (kind == TCP)
                            close(a);
                    }
                }
                printf(" got %d and %d\n", n[0], n[1]);
                close(s[0]), close(s[1]);
            }
}
// Of several on one port, which gets it. The last is IPv6's, if this is not.
static void several(const char *lo, const char *eth) {
    const char *to[] = {lo, eth};
    for (int kind = UDP; kind <= TCP; kind += TCP)
        for (int set = 1; set < 128; set++) {
            // 1, 2, 4: by device; 8, 16, 32: also on the address; 64: IPv6.
            if (__builtin_popcount(set) != 2 && set != 7 && set != 63 && set != 127 && set != 56)
                continue;
            if (v6 && set & 64)
                continue;
            for (int i = 0; i < 2; i++) {
                int s[9];
                for (int k = 0; k < 9; k++) {
                    s[k] = -1;
                    // The IPv6 ones: one of each device.
                    if (k < 6 ? !(set & 1 << k) : !(set & 64))
                        continue;
                    s[k] = make(v6 || k > 5, kind);
                    opt(s[k], SOL_SOCKET, SO_REUSEPORT, 1);
                    on(s[k], devs[k % 3]);
                    if (bound(s[k], v6 || k > 5, k > 2 && k < 6 ? to[i] : "", 800))
                        printf("  %d: bind %s\n", k, err(-1));
                    if (kind == TCP)
                        listen(s[k], 5);
                }
                printf("  %s of", kinds[kind]);
                for (int k = 0; k < 9; k++)
                    if (s[k] >= 0)
                        printf(" %s'%s'", k > 5 ? "6" : k > 2 ? "=" : "", devs[k % 3]);
                printf(", to %s:", to[i]);
                hit(kind, to[i], 800);
                for (int k = 0; k < 9; k++) {
                    int a = s[k] < 0 ? 0 : kind == TCP ? accept(s[k], 0, 0) >= 0 : got(s[k]);
                    if (a)
                        printf(" %s'%s'", k > 5 ? "6" : k > 2 ? "=" : "", devs[k % 3]);
                }
                for (int k = 3; k < 40; k++)
                    close(k);
                puts("");
            }
        }
}
// Every matching socket gets a copy.
static void all(void) {
    const char *to[] = {"127.255.255.255", "10.0.2.255", "255.255.255.255", "224.0.0.99", "224.0.0.99", "224.0.0.99"};
    const char *to6[] = {"ff02::99", "ff02::99"};
    for (int i = 0; i < (v6 ? 1 : 6); i++) { // no IPv6 loop on eth0 yet
        int s[3], c = make(v6, UDP);
        const char *out = v6 ? devs[i + 1] : i > 2 ? devs[i - 3] : "";
        for (int d = 0; d < 3; d++) {
            s[d] = make(v6, UDP);
            opt(s[d], SOL_SOCKET, SO_REUSEADDR, 1);
            on(s[d], devs[d]);
            bound(s[d], v6, "", 800);
            for (int k = 1; k < 3; k++) {
                if (v6) {
                    struct ipv6_mreq m = {.ipv6mr_interface = if_nametoindex(devs[k])};
                    inet_pton(AF_INET6, to6[i], &m.ipv6mr_multiaddr);
                    setsockopt(s[d], IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP, &m, sizeof m);
                } else if (i > 2) {
                    struct ip_mreqn m = {{inet_addr(to[i])}, {0}, if_nametoindex(devs[k])};
                    setsockopt(s[d], 0, IP_ADD_MEMBERSHIP, &m, sizeof m);
                }
            }
        }
        struct sockaddr_storage a;
        socklen_t n = addr(&a, v6, v6 ? to6[i] : to[i], 800);
        opt(c, SOL_SOCKET, SO_BROADCAST, 1);
        if (v6)
            opt(c, IPPROTO_IPV6, IPV6_MULTICAST_IF, if_nametoindex(out)), ((struct sockaddr_in6 *)&a)->sin6_scope_id = if_nametoindex(out);
        else if (*out) {
            struct ip_mreqn m = {{0}, {0}, if_nametoindex(out)};
            setsockopt(c, 0, IP_MULTICAST_IF, &m, sizeof m);
        }
        printf("  %s by '%s': %s, got", v6 ? to6[i] : to[i], out, err(sendto(c, "x", 1, 0, (void *)&a, n)));
        usleep(30000);
        for (int d = 0; d < 3; d++)
            printf(" '%s' %d", devs[d], got(s[d])), close(s[d]);
        puts("");
        close(c);
    }
}
static void later(const char *lo) {
    // What waits already is kept.
    int s = make(v6, UDP);
    bound(s, v6, "", 800);
    printf("  queued:"), hit(UDP, lo, 800);
    on(s, "eth0");
    printf(", on eth0:"), hit(UDP, lo, 800);
    printf(", got %d", got(s));
    on(s, "lo");
    printf(", on lo:"), hit(UDP, lo, 800);
    printf(", got %d\n", got(s));
    close(s);
    // A connection whose end moves to another device.
    int l = make(v6, TCP), c = make(v6, TCP);
    opt(l, SOL_SOCKET, SO_REUSEADDR, 1);
    struct sockaddr_storage a;
    socklen_t n = addr(&a, v6, lo, 801);
    bind(l, (void *)&a, n), listen(l, 5);
    connect(c, (void *)&a, n), usleep(30000);
    int x = accept4(l, 0, 0, SOCK_NONBLOCK);
    printf("  connection %s", err(x));
    printf(", moved %s", err(on(x, "eth0")));
    printf(", send %s", err(send(c, "one", 3, 0))), usleep(100000);
    printf(", got %d, sender %s\n", got(x), name(soerr(c)));
    close(l), close(c), close(x);
}
// What comes from the network: a router's echo reply.
static void network(void) {
    int s[3], c = socket(AF_INET, SOCK_RAW | SOCK_NONBLOCK, IPPROTO_ICMP);
    for (int d = 0; d < 3; d++) {
        s[d] = socket(AF_INET, SOCK_RAW | SOCK_NONBLOCK, IPPROTO_ICMP);
        printf("  %s", err(on(s[d], devs[d])));
    }
    struct sockaddr_storage a;
    socklen_t n = addr(&a, 0, "10.0.2.2", 0);
    unsigned char b[12] = {8, 0, 0, 0, 1, 2, 3, 4};
    *(unsigned short *)(b + 2) = sum(b, 12);
    printf(", ping %s, got", err(sendto(c, b, 12, 0, (void *)&a, n)));
    struct pollfd p = {s[0], POLLIN, 0};
    poll(&p, 1, 2000), usleep(50000);
    for (int d = 0; d < 3; d++)
        printf(" '%s' %d", devs[d], got(s[d])), close(s[d]);
    puts("");
    close(c);
}
static void put(const char *path, const char *v) {
    int f = open(path, O_WRONLY);
    if (write(f, v, strlen(v)) < 0)
        printf("%s: %s\n", path, err(-1));
    close(f);
}
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 4096);
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq e = {.ifr_name = "lo"};
    ioctl(c, SIOCGIFFLAGS, &e), e.ifr_flags |= IFF_UP, ioctl(c, SIOCSIFFLAGS, &e);
    put("/proc/sys/net/ipv6/conf/eth0/accept_ra", "0");
    put("/proc/sys/net/ipv6/conf/eth0/accept_dad", "0");
    put("/proc/sys/net/ipv4/ping_group_range", "0 1000");
    strcpy(e.ifr_name, "eth0");
    ioctl(c, SIOCGIFFLAGS, &e), e.ifr_flags |= IFF_UP;
    printf("eth0 up %s\n", err(ioctl(c, SIOCSIFFLAGS, &e)));
    struct sockaddr_in in = {.sin_family = AF_INET, .sin_addr = {inet_addr("10.0.2.15")}};
    memcpy(&e.ifr_addr, &in, sizeof in), ioctl(c, SIOCSIFADDR, &e);
    in.sin_addr.s_addr = inet_addr("255.255.255.0");
    memcpy(&e.ifr_netmask, &in, sizeof in);
    printf("address %s\n", err(ioctl(c, SIOCSIFNETMASK, &e)));
    struct rtentry r = {.rt_flags = RTF_UP | RTF_GATEWAY};
    struct sockaddr_in *g = (void *)&r.rt_gateway;
    r.rt_dst.sa_family = r.rt_genmask.sa_family = g->sin_family = AF_INET, g->sin_addr.s_addr = inet_addr("10.0.2.2");
    ioctl(c, SIOCADDRT, &r);
    int c6 = socket(AF_INET6, SOCK_DGRAM, 0);
    struct in6_ifreq a6 = {.ifr6_prefixlen = 64, .ifr6_ifindex = if_nametoindex("eth0")};
    inet_pton(AF_INET6, "fd09::1", &a6.ifr6_addr);
    printf("address %s\n", err(ioctl(c6, SIOCSIFADDR, &a6)));
    close(c), close(c6);
    sleep(2);
    puts("network");
    network();
    for (v6 = 0; v6 < 2; v6++) {
        const char *lo = v6 ? "::1" : "127.0.0.1", *eth = v6 ? "fd09::1" : "10.0.2.15";
        printf("ipv%d ports\n", v6 ? 6 : 4), ports();
        printf("ipv%d alone\n", v6 ? 6 : 4), alone(lo, eth), senders(lo, eth), order(lo);
        printf("ipv%d several\n", v6 ? 6 : 4), several(lo, eth);
        printf("ipv%d all\n", v6 ? 6 : 4), all();
        printf("ipv%d later\n", v6 ? 6 : 4), later(lo);
    }
    puts("TEST PASS devrx");
}
