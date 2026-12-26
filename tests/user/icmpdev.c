// Which sockets hear an ICMP error: by the device it came by, and past the
// extension headers of the IPv6 packet it quotes.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/errqueue.h>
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
static int v6, icmp;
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
static socklen_t addr(struct sockaddr_storage *a, const char *ip, int port) {
    memset(a, 0, sizeof *a);
    if (v6) {
        struct sockaddr_in6 *b = (void *)a;
        b->sin6_family = AF_INET6, b->sin6_port = htons(port), inet_pton(AF_INET6, ip, &b->sin6_addr);
        return sizeof *b;
    }
    struct sockaddr_in *b = (void *)a;
    b->sin_family = AF_INET, b->sin_port = htons(port), b->sin_addr.s_addr = inet_addr(ip);
    return sizeof *b;
}
// "Port unreachable", sent to `from` about its packet to `to`: `len` bytes,
// for IPv6 headers of the first's kind `proto` included.
static void inject(int proto, const char *from, const char *to, const void *data, int len) {
    unsigned char b[512] = {v6 ? 1 : 3, v6 ? 4 : 3};
    int h = v6 ? 40 : 20;
    if (v6) {
        b[8] = 0x60, b[8 + 5] = len, b[8 + 6] = proto, b[8 + 7] = 64;
        inet_pton(AF_INET6, from, b + 16), inet_pton(AF_INET6, to, b + 32);
    } else {
        unsigned char ip[20] = {0x45, 0, 0, 20 + len, 0, 0, 0x40, 0, 64, proto};
        inet_pton(AF_INET, from, ip + 12), inet_pton(AF_INET, to, ip + 16);
        *(unsigned short *)(ip + 10) = sum(ip, 20);
        memcpy(b + 8, ip, 20);
    }
    memcpy(b + 8 + h, data, len);
    int n = 8 + h + len;
    if (!v6)
        *(unsigned short *)(b + 2) = sum(b, n);
    struct sockaddr_storage a;
    socklen_t l = addr(&a, from, 0);
    if (sendto(icmp, b, n, 0, (void *)&a, l) < 0)
        printf("  inject %s\n", err(-1));
    usleep(20000);
}
static void queue(int s) {
    unsigned char data[300], ctl[512];
    struct iovec v = {data, sizeof data};
    struct msghdr m = {0, 0, &v, 1, ctl, sizeof ctl, 0};
    int n = recvmsg(s, &m, MSG_ERRQUEUE | MSG_DONTWAIT);
    printf(", queue %d", n);
    for (int i = 0; i < n && i < 12; i++)
        printf(" %02x", data[i]);
    for (struct cmsghdr *c = n < 0 ? 0 : CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        struct sock_extended_err *e = (void *)CMSG_DATA(c);
        printf(" %s origin %d %d/%d", name(e->ee_errno), e->ee_origin, e->ee_type, e->ee_code);
    }
}
enum { UDP, RAW, PING, TCP };
static const char *kinds[] = {"udp", "raw", "ping", "tcp"};
static int make(int kind, const char *dev, const char *own, const char *peer) {
    int f = v6 ? AF_INET6 : AF_INET;
    int s = kind == UDP ? socket(f, SOCK_DGRAM, 0) : kind == RAW ? socket(f, SOCK_RAW, 253) : kind == TCP ? socket(f, SOCK_STREAM, 0) : socket(f, SOCK_DGRAM, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP);
    struct sockaddr_storage a;
    if (*dev && setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, dev, strlen(dev)))
        printf("  device %s\n", err(-1));
    opt(s, SOL_SOCKET, SO_REUSEADDR, 1);
    socklen_t n = addr(&a, own, kind == RAW ? 0 : 777);
    if (bind(s, (void *)&a, n))
        printf("  bind %s\n", err(-1));
    fcntl(s, F_SETFL, O_NONBLOCK);
    if (kind != TCP)
        opt(s, v6 ? 41 : 0, v6 ? 25 : 11, 1);
    n = addr(&a, peer, 7777);
    if (kind != TCP && connect(s, (void *)&a, n))
        printf("  connect %s\n", err(-1));
    return s;
}
static void about(int kind, const char *from, const char *to) {
    unsigned char b[20] = {777 >> 8, 777 & 255, 7777 >> 8, 7777 & 255, 0, 20};
    if (kind == PING)
        b[0] = v6 ? 128 : 8, b[1] = 0, b[4] = 777 >> 8, b[5] = 777 & 255;
    inject(kind == UDP ? 17 : kind == RAW ? 253 : v6 ? 58 : 1, from, to, b, 20);
}
static void tell(int s) {
    printf("error %s", name(soerr(s)));
    queue(s);
    puts("");
}
static void devices(const char *lo, const char *eth) {
    const char *devs[] = {"", "lo", "eth0"}, *own[] = {lo, eth};
    for (int kind = UDP; kind <= PING; kind++)
        for (int d = 0; d < 3; d++)
            for (int o = 0; o < 2; o++) {
                // A lo address isn't to be connected to by eth0.
                int s = make(kind, devs[d], own[o], own[o]);
                about(kind, own[o], own[o]);
                printf("  %s on '%s', own %s: ", kinds[kind], devs[d], own[o]);
                tell(s);
                close(s);
            }
    // The one bound to the device is preferred, if the error came by it.
    for (int o = 0; o < 2; o++)
        for (int d = 1; d < 3; d++) {
            int a = make(UDP, "", own[o], own[o]);
            int b = make(UDP, devs[d], own[o], own[o]);
            about(UDP, own[o], own[o]);
            printf("  two, own %s: any ", own[o]), tell(a);
            printf("    %s ", devs[d]), tell(b);
            close(a), close(b);
        }
}
static unsigned short port(int s, int far) {
    struct sockaddr_in6 a;
    socklen_t n = sizeof a;
    far ? getpeername(s, (void *)&a, &n) : getsockname(s, (void *)&a, &n);
    return a.sin6_port;
}
// An accepted connection is on its listener's device.
static void accepted(const char *own, const char *dev) {
    const char *devs[] = {"", dev};
    for (int d = 0; d < 2; d++) {
        int raw = socket(v6 ? AF_INET6 : AF_INET, SOCK_RAW, IPPROTO_TCP);
        int l = make(TCP, devs[d], own, own), c = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
        opt(l, v6 ? 41 : 0, v6 ? 25 : 11, 1);
        struct sockaddr_storage a;
        socklen_t n = addr(&a, own, 777);
        listen(l, 5);
        struct timeval t = {1};
        setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &t, sizeof t);
        printf("  accepted on '%s', own %s: connect %s", devs[d], own, err(connect(c, (void *)&a, n)));
        int s = accept(l, 0, 0);
        printf(", accept %s", err(s));
        if (s >= 0) {
            int on = -1;
            n = sizeof on;
            getsockopt(s, SOL_SOCKET, 62, &on, &n);
            write(s, "one", 3), usleep(50000);
            unsigned char b[2048], q[20] = {0};
            unsigned at = 0;
            int r;
            while ((r = recv(raw, b, sizeof b, MSG_DONTWAIT)) > 0) {
                int h = v6 ? 0 : (b[0] & 15) * 4;
                struct tcphdr *t = (void *)(b + h);
                if (t->source == port(s, 0) && t->dest == port(s, 1))
                    at = ntohl(t->seq) + (r - h - t->doff * 4) + t->syn + t->fin;
            }
            struct tcphdr *t = (void *)q;
            t->source = port(s, 0), t->dest = port(s, 1), t->seq = htonl(at), t->doff = 5, t->ack = 1;
            inject(6, own, own, q, 20);
            printf(", device %d, ", on), tell(s);
        } else
            puts("");
        close(s), close(c), close(l), close(raw);
        // The port is free again once both ends are gone.
        usleep(50000);
    }
}
// Errors of this host: nobody answers for the address.
static void nobody(const char *own, const char *peer) {
    const char *devs[] = {"", "eth0"};
    int s[6];
    for (int i = 0; i < 6; i++) {
        int kind = i / 2;
        s[i] = make(kind, devs[i % 2], own, peer);
        char b[20] = {v6 ? 128 : 8};
        if (kind == PING ? i % 2 : 0)
            continue; // both have the same id
        printf("  %s send %s\n", kinds[kind], err(send(s[i], b, 20, 0)));
    }
    sleep(4);
    for (int i = 0; i < 6; i++) {
        printf("  %s on '%s': ", kinds[i / 2], devs[i % 2]);
        tell(s[i]), close(s[i]);
    }
    for (int d = 0; d < 2; d++) {
        int t = make(TCP, devs[d], own, peer);
        struct sockaddr_storage a;
        socklen_t n = addr(&a, peer, 7777);
        printf("  tcp on '%s': %s", devs[d], err(connect(t, (void *)&a, n)));
        struct pollfd p = {t, POLLOUT, 0};
        printf(", poll %d", poll(&p, 1, 6000));
        printf(" %x, %s\n", p.revents, name(soerr(t)));
        close(t);
    }
    if (v6) { // The scope id is a device, too.
        int t = socket(AF_INET6, SOCK_STREAM, 0);
        fcntl(t, F_SETFL, O_NONBLOCK);
        struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons(7777), .sin6_scope_id = if_nametoindex("eth0")};
        inet_pton(AF_INET6, "fe80::99", &a.sin6_addr);
        printf("  tcp to a link-local address: %s", err(connect(t, (void *)&a, sizeof a)));
        struct pollfd p = {t, POLLOUT, 0};
        printf(", poll %d", poll(&p, 1, 6000));
        printf(" %x, %s\n", p.revents, name(soerr(t)));
        close(t);
    }
    // One of no protocol but its own.
    int r = socket(v6 ? AF_INET6 : AF_INET, SOCK_RAW, 255);
    opt(r, v6 ? 41 : 0, v6 ? 25 : 11, 1);
    inject(255, own, own, "twenty bytes of data", 20);
    printf("  protocol 255: "), tell(r), close(r);
}
// A chain of headers, each named by the one before.
static void chain(const char *what, const unsigned char *kind, const unsigned char *bytes, int n, int last) {
    unsigned char b[300];
    int at = 0;
    for (int i = 0; i < n; i++) {
        int len = kind[i] == 44 ? 8 : kind[i] == 51 ? 16 : (bytes[i] + 1) * 8;
        memset(b + at, 0, len);
        b[at] = i + 1 < n ? kind[i + 1] : last;
        if (kind[i] == 44)
            b[at + 2] = bytes[i] >> 5, b[at + 3] = bytes[i] << 3;
        else
            b[at + 1] = kind[i] == 51 ? 2 : bytes[i];
        at += len;
    }
    unsigned char u[20] = {777 >> 8, 777 & 255, 7777 >> 8, 7777 & 255, 0, 20, 0, 0, 'd', 'a', 't', 'a'};
    memcpy(b + at, u, 20);
    int lens[] = {at + 20, at + 8, at + 7, at > 4 ? at - 4 : 0};
    for (int hdr = 0; hdr < 2; hdr++) {
        int s = make(UDP, "", "::1", "::1"), r = make(RAW, "", "::1", "::1");
        opt(r, 41, 36, hdr);
        for (int k = 0; k < 4 && (!hdr || !k); k++) {
            inject(n ? kind[0] : last, "::1", "::1", b, lens[k]);
            printf("  %s, %d bytes%s: ", what, lens[k], hdr ? " with header" : "");
            tell(last == 17 ? s : r);
        }
        close(s), close(r);
    }
}
#define CHAIN(what, last, n, k, b) chain(what, (unsigned char[])k, (unsigned char[])b, n, last)
#define L(...) {__VA_ARGS__}
int main(void) {
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq e = {.ifr_name = "lo"};
    ioctl(c, SIOCGIFFLAGS, &e), e.ifr_flags |= IFF_UP, ioctl(c, SIOCSIFFLAGS, &e);
    strcpy(e.ifr_name, "eth0");
    int f = open("/proc/sys/net/ipv6/conf/eth0/accept_ra", O_WRONLY);
    write(f, "0", 1), close(f);
    f = open("/proc/sys/net/ipv6/conf/eth0/accept_dad", O_WRONLY);
    write(f, "0", 1), close(f);
    f = open("/proc/sys/net/ipv4/ping_group_range", O_WRONLY);
    write(f, "0 1000", 6), close(f);
    ioctl(c, SIOCGIFFLAGS, &e), e.ifr_flags |= IFF_UP;
    printf("eth0 up %s\n", err(ioctl(c, SIOCSIFFLAGS, &e)));
    struct sockaddr_in in = {.sin_family = AF_INET, .sin_addr = {inet_addr("10.9.9.1")}};
    memcpy(&e.ifr_addr, &in, sizeof in), ioctl(c, SIOCSIFADDR, &e);
    in.sin_addr.s_addr = inet_addr("255.255.255.0");
    memcpy(&e.ifr_netmask, &in, sizeof in);
    printf("address %s\n", err(ioctl(c, SIOCSIFNETMASK, &e)));
    int c6 = socket(AF_INET6, SOCK_DGRAM, 0);
    struct in6_ifreq a6 = {.ifr6_prefixlen = 64, .ifr6_ifindex = if_nametoindex("eth0")};
    inet_pton(AF_INET6, "fd09::1", &a6.ifr6_addr);
    printf("address %s\n", err(ioctl(c6, SIOCSIFADDR, &a6)));
    sleep(2);
    for (v6 = 0; v6 < 2; v6++) {
        const char *lo = v6 ? "::1" : "127.0.0.1", *eth = v6 ? "fd09::1" : "10.9.9.1";
        icmp = socket(v6 ? AF_INET6 : AF_INET, SOCK_RAW, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP);
        printf("ipv%d devices\n", v6 ? 6 : 4);
        devices(lo, eth);
        accepted(lo, "lo"), accepted(eth, "eth0");
        printf("ipv%d nobody\n", v6 ? 6 : 4);
        nobody(eth, v6 ? "fd09::2" : "10.9.9.2");
        close(icmp);
    }
    v6 = 1;
    icmp = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    puts("ipv6 headers");
    for (int last = 17; last; last = last == 17 ? 253 : 0) {
        printf("  before %d\n", last);
        CHAIN("none", last, 0, L(0), L(0));
        CHAIN("hop by hop", last, 1, L(0), L(0));
        CHAIN("long options", last, 1, L(60), L(2));
        CHAIN("routing", last, 1, L(43), L(2));
        CHAIN("first fragment", last, 1, L(44), L(0));
        CHAIN("later fragment", last, 1, L(44), L(1));
        CHAIN("authentication", last, 1, L(51), L(0));
        CHAIN("several", last, 5, L(0, 60, 43, 44, 60), L(0, 1, 2, 0, 0));
        CHAIN("no next", last, 1, L(59), L(0));
        CHAIN("mobility", last, 1, L(135), L(0));
        CHAIN("twice", last, 2, L(0, 0), L(0, 0));
    }
    puts("TEST PASS icmpdev");
}
