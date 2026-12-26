// ICMP errors about a connected TCP socket: kept for SO_ERROR and for when
// the connection times out, or reported at once with IP_RECVERR.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <net/if.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *name(int e) { return e ? strerrorname_np(e) : "0"; }
static const char *err(long r) { return r < 0 ? name(errno) : "ok"; }
static int v6, tcpraw, icmp;
static struct sockaddr_storage peer;
static socklen_t plen;

static int soerr(int s) {
    int e = -1;
    socklen_t n = sizeof e;
    getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &n);
    return e;
}
static int ev(int s) {
    struct pollfd p = {s, POLLIN | POLLOUT | POLLPRI | POLLRDHUP, 0};
    poll(&p, 1, 0);
    return p.revents;
}
static int opt(int s, int l, int n, int v) { return setsockopt(s, l, n, &v, sizeof v); }
static int state(int s) {
    struct tcp_info i;
    socklen_t n = sizeof i;
    return getsockopt(s, IPPROTO_TCP, TCP_INFO, &i, &n) ? -1 : i.tcpi_state;
}
static unsigned short port(int s, int far) {
    struct sockaddr_in6 a;
    socklen_t n = sizeof a;
    far ? getpeername(s, (void *)&a, &n) : getsockname(s, (void *)&a, &n);
    return a.sin6_port;
}
static unsigned short sum(void *p, int n) {
    unsigned s = 0;
    for (unsigned short *w = p; n > 1; n -= 2)
        s += *w++;
    s = (s >> 16) + (s & 0xffff);
    return ~(s + (s >> 16));
}
// The sequence number `s` sends next, from what it sent last.
static unsigned next(int s) {
    unsigned char b[2048];
    unsigned at = 0;
    int n;
    while ((n = recv(tcpraw, b, sizeof b, MSG_DONTWAIT)) > 0) {
        int h = v6 ? 0 : (b[0] & 15) * 4;
        struct tcphdr *t = (void *)(b + h);
        if (t->source == port(s, 0) && t->dest == port(s, 1))
            at = ntohl(t->seq) + (n - h - t->doff * 4) + t->syn + t->fin;
    }
    return at;
}
// An ICMP error about what `s` sent with `seq`.
static void icmperr(int s, int type, int code, unsigned info, unsigned seq) {
    unsigned char b[128] = {type, code};
    *(unsigned *)(b + 4) = htonl(info);
    int h = v6 ? 40 : 20;
    if (v6) {
        b[8] = 0x60, b[8 + 5] = 20, b[8 + 6] = 6, b[8 + 7] = 64, b[8 + 23] = b[8 + 39] = 1;
    } else {
        unsigned char ip[20] = {0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0, 127, 0, 0, 1, 127, 0, 0, 1};
        *(unsigned short *)(ip + 10) = sum(ip, 20);
        memcpy(b + 8, ip, 20);
    }
    struct tcphdr *t = (void *)(b + 8 + h);
    t->source = port(s, 0), t->dest = port(s, 1), t->seq = htonl(seq), t->doff = 5, t->ack = 1;
    int n = 8 + h + 20;
    if (!v6)
        *(unsigned short *)(b + 2) = sum(b, n);
    struct sockaddr_storage to = peer;
    ((struct sockaddr_in *)&to)->sin_port = 0;
    if (sendto(icmp, b, n, 0, (void *)&to, plen) < 0)
        perror("icmp");
    usleep(20000);
}
static int queued(int s) {
    char d[100], c[256];
    struct iovec v = {d, sizeof d};
    struct msghdr m = {0, 0, &v, 1, c, sizeof c, 0};
    return recvmsg(s, &m, MSG_ERRQUEUE | MSG_DONTWAIT);
}
static int pair(int *c, int *a) {
    int l = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    memset(&peer, 0, sizeof peer);
    if (v6)
        *(struct sockaddr_in6 *)&peer = (struct sockaddr_in6){.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    else
        *(struct sockaddr_in *)&peer = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr = {htonl(0x7f000001)}};
    plen = v6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
    bind(l, (void *)&peer, plen), listen(l, 5);
    socklen_t n = sizeof peer;
    getsockname(l, (void *)&peer, &n);
    *c = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    int r = connect(*c, (void *)&peer, plen);
    *a = accept(l, 0, 0);
    if (write(*c, "one", 3) != 3 || recv(*a, &(char[9]){0}, 9, 0) != 3)
        return -1;
    usleep(50000);
    close(l);
    return r;
}
static void kinds(int recverr) {
    int all4[][3] = {{3, 0}, {3, 1}, {3, 2}, {3, 3}, {3, 4, 1400}, {3, 5}, {3, 6}, {3, 7}, {3, 8}, {3, 9}, {3, 10}, {3, 11}, {3, 12}, {3, 13}, {3, 14}, {3, 15}, {3, 16}, {4, 0}, {5, 0}, {11, 0}, {11, 1}, {12, 0}};
    int all6[][3] = {{1, 0}, {1, 1}, {1, 2}, {1, 3}, {1, 4}, {1, 5}, {1, 6}, {1, 7}, {2, 0, 1400}, {3, 0}, {3, 1}, {4, 0}, {4, 1}, {4, 2}, {100, 0}};
    int n = v6 ? sizeof all6 / sizeof *all6 : sizeof all4 / sizeof *all4;
    int c, a;
    if (pair(&c, &a))
        return;
    if (recverr)
        printf("recverr: %s\n", err(opt(c, v6 ? 41 : 0, v6 ? 25 : 11, 1)));
    unsigned seq = next(c);
    for (int i = 0; i < n; i++) {
        int *k = v6 ? all6[i] : all4[i];
        icmperr(c, k[0], k[1], k[2], seq);
        int e = ev(c), x = soerr(c);
        printf("  %d/%d: poll %x, error %s, then %s, poll %x, queue %s, state %d\n", k[0], k[1], e, name(x), name(soerr(c)), ev(c), err(queued(c)), state(c));
    }
    close(c), close(a);
}
static void calls(int recverr) {
    char b[9];
    int c, a;
    if (pair(&c, &a))
        return;
    if (recverr)
        opt(c, v6 ? 41 : 0, v6 ? 25 : 11, 1);
    int ty = v6 ? 1 : 3, code = v6 ? 3 : 1;
    unsigned seq = next(c);
    fcntl(c, F_SETFL, O_NONBLOCK);
    icmperr(c, ty, code, 0, seq);
    printf("  recv %s", err(recv(c, b, 9, 0)));
    printf(", again %s, error %s\n", err(recv(c, b, 9, 0)), name(soerr(c)));
    icmperr(c, ty, code, 0, seq);
    printf("  send %s", err(send(c, "two", 3, MSG_NOSIGNAL)));
    printf(", again %s", err(send(c, "two", 3, MSG_NOSIGNAL)));
    usleep(300000); // until it is acknowledged
    printf(", error %s\n", name(soerr(c)));
    seq = next(c);
    if (write(a, "data", 4) != 4)
        return;
    usleep(20000);
    icmperr(c, ty, code, 0, seq);
    printf("  with data: poll %x, peek %s", ev(c), err(recv(c, b, 2, MSG_PEEK)));
    printf(", recv %s", err(recv(c, b, 9, 0)));
    printf(", again %s, error %s\n", err(recv(c, b, 9, 0)), name(soerr(c)));
    for (int d = -4; d <= 1; d += 1) {
        icmperr(c, ty, code, 0, seq + d);
        printf("  seq %+d: %s\n", d, name(soerr(c)));
    }
    icmperr(c, ty, code, 0, seq);
    printf("  shutdown %s", err(shutdown(c, SHUT_WR)));
    usleep(300000); // until it is acknowledged
    printf(", poll %x, error %s, state %d\n", ev(c), name(soerr(c)), state(c));
    icmperr(c, ty, code, 0, seq);
    printf("  after it: poll %x, error %s, state %d\n", ev(c), name(soerr(c)), state(c));
    icmperr(c, ty, code, 0, seq + 1);
    printf("  after the fin: poll %x, error %s\n", ev(c), name(soerr(c)));
    close(a);
    usleep(20000);
    icmperr(c, ty, code, 0, seq + 1);
    printf("  closed: poll %x, error %s, state %d\n", ev(c), name(soerr(c)), state(c));
    close(c);
}
// An error nobody asked for is gone with the connection.
static void again(int off) {
    int c, a, d, b;
    if (pair(&c, &a))
        return;
    int l = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    ((struct sockaddr_in *)&peer)->sin_port = 0;
    bind(l, (void *)&peer, plen), listen(l, 5);
    socklen_t n = sizeof peer;
    getsockname(l, (void *)&peer, &n);
    opt(c, v6 ? 41 : 0, v6 ? 25 : 11, 1);
    icmperr(c, v6 ? 1 : 3, 0, 0, next(c));
    struct sockaddr none = {AF_UNSPEC};
    printf("  poll %x, disconnect %s", ev(c), err(connect(c, &none, sizeof none)));
    if (off)
        printf(", error %s, then %s", name(soerr(c)), name(soerr(c)));
    printf(", connect %s", err(connect(c, (void *)&peer, plen)));
    b = accept(l, 0, 0);
    printf(", poll %x, error %s, send %s\n", ev(c), name(soerr(c)), err(send(c, "x", 1, MSG_NOSIGNAL)));
    close(l), close(a), close(b), close(c);
    // MSG_WAITALL ends with what there is.
    if (off || pair(&d, &a))
        return;
    opt(d, v6 ? 41 : 0, v6 ? 25 : 11, 1);
    unsigned seq = next(d);
    if (write(a, "abc", 3) != 3)
        return;
    if (!fork()) {
        usleep(300000);
        icmperr(d, v6 ? 1 : 3, 0, 0, seq);
        _exit(0);
    }
    struct timeval t = {2, 0};
    setsockopt(d, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof t);
    char buf[9];
    struct timespec x, y;
    clock_gettime(CLOCK_MONOTONIC, &x);
    int r = recv(d, buf, 9, MSG_WAITALL);
    clock_gettime(CLOCK_MONOTONIC, &y);
    printf("  waitall %d, %s, error %s\n", r, y.tv_sec * 10 + y.tv_nsec / 100000000 - x.tv_sec * 10 - x.tv_nsec / 100000000 < 15 ? "at once" : "late", name(soerr(d)));
    wait(0);
    close(d), close(a);
}
// One that waits is woken; what an accepted socket gets of its listener.
static void waits(int inherit) {
    int l = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0), c, a;
    if (pair(&c, &a))
        return;
    close(c), close(a);
    ((struct sockaddr_in *)&peer)->sin_port = 0;
    bind(l, (void *)&peer, plen), listen(l, 5);
    if (inherit)
        opt(l, v6 ? 41 : 0, v6 ? 25 : 11, 1);
    socklen_t n = sizeof peer;
    getsockname(l, (void *)&peer, &n);
    c = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)&peer, plen);
    a = accept(l, 0, 0);
    if (write(a, "one", 3) != 3)
        return;
    usleep(100000);
    unsigned seq = next(a);
    struct timeval t = {1, 0};
    setsockopt(a, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof t);
    if (!fork()) {
        usleep(200000);
        icmperr(a, v6 ? 1 : 3, 0, 0, seq);
        _exit(0);
    }
    char b[9];
    printf("  recv %s", err(recv(a, b, 9, 0)));
    printf(", error %s\n", name(soerr(a)));
    wait(0);
    close(l), close(c), close(a);
}
// The peer hears nothing any more; what ends the connection.
static void gone(int recverr, int with, int more) {
    int c, a;
    if (pair(&c, &a))
        return;
    if (recverr)
        opt(c, v6 ? 41 : 0, v6 ? 25 : 11, 1);
    unsigned seq = next(c);
    struct sock_filter drop = {BPF_RET | BPF_K, 0, 0, 0};
    struct sock_fprog f = {1, &drop};
    setsockopt(a, SOL_SOCKET, SO_ATTACH_FILTER, &f, sizeof f);
    opt(c, IPPROTO_TCP, TCP_USER_TIMEOUT, 1500);
    fcntl(c, F_SETFL, O_NONBLOCK);
    printf("  send %s\n", err(send(c, "lost", 4, MSG_NOSIGNAL)));
    usleep(20000);
    if (with)
        icmperr(c, v6 ? 1 : 3, v6 ? 3 : 1, 0, seq);
    if (more)
        printf("  asked: %s\n", name(soerr(c)));
    struct pollfd p = {c, POLLRDHUP, 0};
    int r = poll(&p, 1, 8000);
    printf("  poll %d %x", r, p.revents);
    printf(", send %s", err(send(c, "x", 1, MSG_NOSIGNAL)));
    printf(", again %s, error %s, state %d\n", err(send(c, "x", 1, MSG_NOSIGNAL)), name(soerr(c)), state(c));
    close(c), close(a);
}
int main(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq q = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    ioctl(s, SIOCSIFFLAGS, &q);
    usleep(100000);
    for (v6 = 0; v6 < 2; v6++) {
        printf("family %s\n", v6 ? "ipv6" : "ipv4");
        tcpraw = socket(v6 ? AF_INET6 : AF_INET, SOCK_RAW, IPPROTO_TCP);
        icmp = socket(v6 ? AF_INET6 : AF_INET, SOCK_RAW, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP);
        for (int r = 0; r < 2; r++) {
            printf("kinds, recverr %d\n", r);
            kinds(r);
            printf("calls, recverr %d\n", r);
            calls(r);
        }
        for (int i = 0; i < 2; i++) {
            printf("waits, recverr %d\n", i);
            waits(i);
        }
        for (int i = 0; i < 2; i++) {
            printf("again, asked %d\n", i);
            again(i);
        }
        for (int i = 0; i < 4; i++) {
            printf("gone, recverr %d, icmp %d, asked %d\n", i == 3, i > 0, i == 2);
            gone(i == 3, i > 0, i == 2);
        }
        close(tcpraw), close(icmp);
    }
    puts("TEST PASS tcpicmp");
}
