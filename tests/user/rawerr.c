// ICMP errors on raw and ping sockets: the pending error and the error queue.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/errqueue.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static const char *name(int e) { return e ? strerrorname_np(e) : "0"; }
static const char *err(long r) { return r < 0 ? name(errno) : "ok"; }
static int v6, icmp;

static int soerr(int s) {
    int e = -1;
    socklen_t n = sizeof e;
    getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &n);
    return e;
}
static int ev(int s) {
    struct pollfd p = {s, POLLIN | POLLOUT | POLLPRI, 0};
    poll(&p, 1, 0);
    return p.revents;
}
static int opt(int s, int l, int n, int v) { return setsockopt(s, l, n, &v, sizeof v); }
static unsigned short sum(void *p, int n) {
    unsigned s = 0;
    for (unsigned short *w = p; n > 1; n -= 2)
        s += *w++;
    s = (s >> 16) + (s & 0xffff);
    return ~(s + (s >> 16));
}
static socklen_t addr(struct sockaddr_storage *a, int last, int port) {
    memset(a, 0, sizeof *a);
    if (v6) {
        struct sockaddr_in6 *b = (void *)a;
        b->sin6_family = AF_INET6, b->sin6_port = htons(port), b->sin6_addr.s6_addr[15] = last;
        return sizeof *b;
    }
    struct sockaddr_in *b = (void *)a;
    b->sin_family = AF_INET, b->sin_port = htons(port), b->sin_addr.s_addr = htonl(0x7f000000 + last);
    return sizeof *b;
}
// An ICMP error about a packet of protocol `proto` from ..`from` to ..1.
static void inject(int type, int code, unsigned info, int proto, int from, int to, const void *data, int len) {
    unsigned char b[256] = {type, code};
    *(unsigned *)(b + 4) = htonl(info);
    int h = v6 ? 40 : 20;
    if (v6) {
        b[8] = 0x60, b[8 + 5] = len, b[8 + 6] = proto, b[8 + 7] = 64, b[8 + 23] = from, b[8 + 39] = to;
    } else {
        unsigned char ip[20] = {0x45, 0, 0, 20 + len, 0, 0, 0x40, 0, 64, proto, 0, 0, 127, 0, 0, from, 127, 0, 0, to};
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
        perror("inject");
    usleep(20000);
}
static void queue(int s, int size) {
    char data[300], ctl[512];
    struct sockaddr_storage from;
    memset(&from, 0, sizeof from);
    struct iovec v = {data, size};
    struct msghdr m = {&from, sizeof from, &v, 1, ctl, sizeof ctl, 0};
    int n = recvmsg(s, &m, MSG_ERRQUEUE | MSG_DONTWAIT);
    printf("    queue %d %s", n, err(n));
    if (n < 0) {
        puts("");
        return;
    }
    printf(" flags %x name %d", m.msg_flags, m.msg_namelen);
    if (from.ss_family == AF_INET) {
        struct sockaddr_in *f = (void *)&from;
        printf(" port %d addr %x", ntohs(f->sin_port), ntohl(f->sin_addr.s_addr));
    } else if (from.ss_family == AF_INET6) {
        struct sockaddr_in6 *f = (void *)&from;
        printf(" port %d last %d", ntohs(f->sin6_port), f->sin6_addr.s6_addr[15]);
    }
    printf(" data");
    for (int i = 0; i < n && i < 12; i++)
        printf(" %02x", (unsigned char)data[i]);
    puts("");
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        struct sock_extended_err *e = (void *)CMSG_DATA(c);
        printf("    cmsg %d/%d len %zu: %s origin %d %d/%d info %u from", c->cmsg_level, c->cmsg_type, c->cmsg_len, name(e->ee_errno), e->ee_origin, e->ee_type, e->ee_code, e->ee_info);
        struct sockaddr *o = SO_EE_OFFENDER(e);
        if (o->sa_family == AF_INET)
            printf(" %x\n", ntohl(((struct sockaddr_in *)o)->sin_addr.s_addr));
        else if (o->sa_family == AF_INET6)
            printf(" ..%d\n", ((struct sockaddr_in6 *)o)->sin6_addr.s6_addr[15]);
        else
            puts(" none");
    }
}
enum { RAW, PING };
static int make(int kind, int recverr, int conn) {
    int s = kind == RAW ? socket(v6 ? AF_INET6 : AF_INET, SOCK_RAW, 253) : socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP);
    struct sockaddr_storage a;
    socklen_t n = addr(&a, v6 ? 1 : 2, kind == PING ? 777 : 0);
    if (bind(s, (void *)&a, n))
        printf("  bind %s\n", err(-1));
    n = addr(&a, 1, 0);
    if (conn && connect(s, (void *)&a, n))
        printf("  connect %s\n", err(-1));
    if (recverr)
        opt(s, v6 ? 41 : 0, v6 ? 25 : 11, 1);
    fcntl(s, F_SETFL, O_NONBLOCK);
    return s;
}
static unsigned char echo[12] = {8, 0, 0, 0, 777 >> 8, 777 & 255, 0, 1, 'd', 'a', 't', 'a'};
static void about(int kind, int type, int code, unsigned info) {
    echo[0] = v6 ? 128 : 8;
    inject(type, code, info, kind == RAW ? 253 : v6 ? 58 : 1, v6 ? 1 : 2, 1, kind == RAW ? (void *)"hello, raw!!" : echo, 12);
}
static void kinds(int kind, int recverr, int conn) {
    int all4[][3] = {{3, 0}, {3, 1}, {3, 2}, {3, 3}, {3, 4, 1400}, {3, 5}, {3, 6}, {3, 9}, {3, 12}, {3, 13}, {3, 15}, {3, 16}, {4, 0}, {5, 0}, {11, 0}, {11, 1}, {12, 0, 0x14000000}};
    int all6[][3] = {{1, 0}, {1, 1}, {1, 3}, {1, 4}, {1, 6}, {1, 7}, {2, 0, 1400}, {3, 0}, {3, 1}, {4, 0, 6}, {4, 1, 40}, {100, 0}};
    int n = v6 ? sizeof all6 / sizeof *all6 : sizeof all4 / sizeof *all4;
    int s = make(kind, recverr, conn);
    for (int i = 0; i < n; i++) {
        int *k = v6 ? all6[i] : all4[i];
        about(kind, k[0], k[1], k[2]);
        int e = ev(s);
        printf("  %d/%d: poll %x, error %s\n", k[0], k[1], e, name(soerr(s)));
        if (recverr)
            queue(s, 300);
    }
    close(s);
}
static void calls(int kind, int recverr) {
    int s = make(kind, recverr, 1);
    char b[300];
    int ty = v6 ? 1 : 3, code = v6 ? 4 : 3; // one that is fatal
    unsigned char out[12];
    memcpy(out, echo, 12);
    while (recv(s, b, sizeof b, 0) > 0)
        ;
    about(kind, ty, code, 0);
    printf("  recv %s", err(recv(s, b, sizeof b, 0)));
    printf(", again %s\n", err(recv(s, b, sizeof b, 0)));
    about(kind, ty, code, 0);
    printf("  send %s", err(send(s, out, 12, 0)));
    printf(", again %s\n", err(send(s, out, 12, 0)));
    usleep(20000);
    for (int i = 0; i < 6; i++)
        queue(s, 4);
    printf("  poll %x, error %s\n", ev(s), name(soerr(s)));
    close(s);
    // Which are its own.
    s = make(kind, 1, 1);
    inject(ty, code, 0, 253, v6 ? 1 : 3, 1, "hello, raw!!", 12);
    printf("  from another: %x\n", ev(s));
    inject(ty, code, 0, kind == RAW ? 253 : v6 ? 58 : 1, v6 ? 1 : 2, 5, kind == RAW ? (void *)"hello, raw!!" : echo, 12);
    printf("  to another: %x\n", ev(s));
    soerr(s), queue(s, 300);
    inject(ty, code, 0, 254, v6 ? 1 : 2, 1, "hello, raw!!", 12);
    printf("  of another protocol: %x\n", ev(s));
    unsigned char o[12];
    memcpy(o, echo, 12), o[5] ^= 1;
    inject(ty, code, 0, v6 ? 58 : 1, v6 ? 1 : 2, 1, o, 12);
    printf("  with another id: %x\n", ev(s));
    memcpy(o, echo, 12), o[0] = v6 ? 129 : 0;
    inject(ty, code, 0, v6 ? 58 : 1, v6 ? 1 : 2, 1, o, 12);
    printf("  about a reply: %x\n", ev(s));
    close(s);
}
// The options, and errors with the IP header (IP_HDRINCL).
static void options(int kind) {
    int s = make(kind, 0, 1), l = v6 ? 41 : 0, names[] = {v6 ? 25 : 11, v6 ? 23 : 10};
    for (int i = 0; i < 2; i++) {
        int v = -1;
        socklen_t n = sizeof v;
        printf("  option %d: %s", names[i], err(getsockopt(s, l, names[i], &v, &n)));
        printf(" %d, set %s", v, err(opt(s, l, names[i], i ? 2 : 1)));
        printf(", %s", err(getsockopt(s, l, names[i], &v, &n)));
        printf(" %d\n", v);
    }
    opt(s, l, names[0], 0);
    for (int d = 0; d < 6; d++) {
        opt(s, l, names[1], d);
        about(kind, v6 ? 2 : 3, v6 ? 0 : 4, 1400);
        int e = ev(s);
        printf("  too long, discover %d: poll %x, error %s\n", d, e, name(soerr(s)));
    }
    opt(s, l, names[0], 1);
    if (kind == RAW) {
        opt(s, l, v6 ? 36 : 3, 1);
        about(kind, v6 ? 1 : 3, v6 ? 4 : 3, 0);
        printf("  with header: poll %x\n", ev(s));
        queue(s, 300);
    }
    // Also recv reads the queue, not a packet that waits.
    if (send(s, echo, 12, 0) != 12)
        printf("  send %s\n", err(-1));
    if (kind == RAW) {
        int o = socket(v6 ? AF_INET6 : AF_INET, SOCK_RAW, 253);
        struct sockaddr_storage a;
        socklen_t n = addr(&a, 1, 0);
        bind(o, (void *)&a, n);
        n = addr(&a, v6 ? 1 : 2, 0);
        if (sendto(o, "a packet of its own, with room for a header", 43, 0, (void *)&a, n) < 0)
            printf("  sendto %s\n", err(-1));
        close(o);
    }
    usleep(20000);
    char b[300];
    while (recv(s, b, sizeof b, MSG_ERRQUEUE) > 0)
        ;
    soerr(s);
    about(kind, v6 ? 1 : 3, v6 ? 4 : 3, 0);
    printf("  poll %x", ev(s));
    int r = recv(s, b, sizeof b, MSG_ERRQUEUE);
    printf(", recv %d %s", r, err(r));
    r = recv(s, b, sizeof b, MSG_ERRQUEUE);
    printf(", again %d %s, poll %x", r, err(r), ev(s));
    r = recv(s, b, sizeof b, 0);
    printf(", the packet %d %s\n", r, err(r));
    // Clearing the option empties the queue.
    about(kind, v6 ? 1 : 3, v6 ? 4 : 3, 0);
    opt(s, l, names[0], 0);
    queue(s, 300);
    printf("  cleared: poll %x, error %s\n", ev(s), name(soerr(s)));
    // No longer connected
    struct sockaddr none = {AF_UNSPEC};
    connect(s, &none, sizeof none);
    about(kind, v6 ? 1 : 3, v6 ? 4 : 3, 0);
    printf("  disconnected: poll %x\n", ev(s));
    close(s);
}
// What this host sends itself: nobody hears protocol 253 there.
static void own(int recverr) {
    int s = make(RAW, recverr, 1);
    printf("  send %s", err(send(s, "to nobody", 9, 0)));
    usleep(20000);
    int e = ev(s);
    printf(", poll %x, error %s\n", e, name(soerr(s)));
    queue(s, 300);
    close(s);
}
int main(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq q = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    ioctl(s, SIOCSIFFLAGS, &q);
    int f = open("/proc/sys/net/ipv4/ping_group_range", O_WRONLY);
    if (write(f, "0 100", 5) != 5)
        puts("no ping range");
    f = open("/proc/sys/net/ipv4/icmp_ratelimit", O_WRONLY);
    if (write(f, "0", 1) != 1)
        puts("no rate limit");
    usleep(100000);
    for (v6 = 0; v6 < 2; v6++) {
        icmp = socket(v6 ? AF_INET6 : AF_INET, SOCK_RAW, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP);
        for (int kind = RAW; kind <= PING; kind++) {
            for (int i = 0; i < 4; i++) {
                printf("%s %s, recverr %d, connected %d\n", v6 ? "ipv6" : "ipv4", kind ? "ping" : "raw", i & 1, i >> 1);
                kinds(kind, i & 1, i >> 1);
            }
            for (int i = 0; i < 2; i++) {
                printf("calls, recverr %d\n", i);
                calls(kind, i);
            }
            puts("options");
            options(kind);
        }
        for (int i = 0; i < 2; i++) {
            printf("own, recverr %d\n", i);
            if (!v6)
                own(i);
        }
        close(icmp);
    }
    puts("TEST PASS rawerr");
}
