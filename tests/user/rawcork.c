// MSG_MORE on raw and ping sockets.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <sched.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <fcntl.h>
#include <unistd.h>
static int e(long r) { return r < 0 ? -errno : (int)r; }
static struct sockaddr_in lo(const char *a) {
    struct sockaddr_in s = {.sin_family = AF_INET};
    inet_pton(AF_INET, a, &s.sin_addr);
    return s;
}
static int snd(int s, const char *d, int n, int f, const char *to) {
    struct sockaddr_in a = lo(to ? to : "0.0.0.0");
    return e(sendto(s, d, n, f, to ? (void *)&a : 0, to ? sizeof a : 0));
}
static void show(int r, int skip) {
    char b[70000];
    for (;;) {
        struct pollfd p = {r, POLLIN};
        if (poll(&p, 1, 60) < 1) break;
        struct sockaddr_in f;
        socklen_t l = sizeof f;
        int n = recvfrom(r, b, sizeof b, 0, (void *)&f, &l);
        if (n < 0) { printf(" err %d", errno); continue; }
        printf(" [%d from %s", n, inet_ntoa(f.sin_addr));
        if (skip == 20) printf(" to %s", inet_ntoa(*(struct in_addr *)(b + 16)));
        printf(": %.*s]", n - skip > 12 ? 12 : n - skip, b + skip);
    }
    puts("");
}
int main() {
    // No interface but lo.
    unshare(CLONE_NEWNET);
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq q = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
    ioctl(c, SIOCSIFFLAGS, &q);
    setvbuf(stdout, 0, _IONBF, 0);
    int r = socket(AF_INET, SOCK_RAW, 253), s = socket(AF_INET, SOCK_RAW, 253), a, b, one = 1, zero = 0;
    // The sender gets copies as well: keep it quiet.
    shutdown(s, SHUT_RD);
    puts("case: raw");
    a = snd(s, "one", 3, MSG_MORE, "127.0.0.1"), b = snd(s, "two", 3, 0, "127.0.0.1");
    printf("  two: %d %d", a, b), show(r, 20);
    a = snd(s, "one", 3, MSG_MORE, "127.0.0.1"), b = snd(s, "two", 3, 0, "127.0.0.2");
    printf("  another address: %d %d", a, b), show(r, 20);
    a = snd(s, "one", 3, MSG_MORE, "127.0.0.1"), b = snd(s, "two", 3, 0, 0);
    printf("  no address: %d %d", a, b), show(r, 20);
    b = snd(s, "x", 1, 0, "127.0.0.1");
    printf("  then: %d", b), show(r, 20);
    a = snd(s, "", 0, MSG_MORE, "127.0.0.1"), b = snd(s, "two", 3, 0, "127.0.0.1");
    printf("  empty first: %d %d", a, b), show(r, 20);
    a = snd(s, "one", 3, MSG_MORE, "127.0.0.1"), b = snd(s, "", 0, 0, "127.0.0.1");
    printf("  empty last: %d %d", a, b), show(r, 20);
    static char big[70000];
    memset(big, 'b', sizeof big);
    a = snd(s, big, 65000, MSG_MORE, "127.0.0.1"), b = snd(s, big, 1000, 0, "127.0.0.1");
    printf("  too much: %d %d", a, b), show(r, 20);
    a = snd(s, "one", 3, MSG_MORE, "127.0.0.1"), b = snd(s, (char *)8, 5, 0, "127.0.0.1");
    printf("  bad buffer: %d %d", a, b), show(r, 20);
    b = snd(s, "x", 1, 0, "127.0.0.1");
    printf("  then: %d", b), show(r, 20);
    char cb[CMSG_SPACE(4)] = {0};
    struct sockaddr_in one1 = lo("127.0.0.1"), two2 = lo("127.0.0.2");
    struct iovec v = {"one", 3};
    struct msghdr m = {&one1, sizeof one1, &v, 1, cb, sizeof cb};
    struct cmsghdr *cm = CMSG_FIRSTHDR(&m);
    cm->cmsg_level = 0, cm->cmsg_type = IP_TOS, cm->cmsg_len = CMSG_LEN(4), *(int *)CMSG_DATA(cm) = 16;
    for (int k = 0; k < 2; k++) {
        cm->cmsg_type = k ? IP_TTL : IP_TOS;
        for (int i = 0; i < 2; i++) {
            char h[200];
            int e1, e2;
            m.msg_name = i ? &two2 : &one1;
            if (!i) e1 = e(sendmsg(s, &m, MSG_MORE)), e2 = snd(s, "two", 3, 0, "127.0.0.2");
            else e1 = snd(s, "two", 3, MSG_MORE, "127.0.0.1"), e2 = e(sendmsg(s, &m, 0));
            printf("  %s with the %s: %d %d", k ? "TTL" : "TOS", i ? "last" : "first", e1, e2);
            if (recv(r, h, 200, MSG_PEEK) > 0) printf(" ttl %d tos %d", h[8], h[1]);
            show(r, 20);
        }
    }
    int ttl = 9;
    a = snd(s, "one", 3, MSG_MORE, "127.0.0.1"), setsockopt(s, 0, IP_TTL, &ttl, 4), b = snd(s, "two", 3, 0, "127.0.0.1");
    printf("  TTL changed: %d %d", a, b);
    char h[200];
    if (recv(r, h, 200, MSG_PEEK | MSG_DONTWAIT) > 0) printf(" ttl %d", h[8]);
    show(r, 20);
    printf("  UDP_CORK: %d\n", e(setsockopt(s, 17, 1, &one, 4)));
    a = snd(s, "one", 3, MSG_MORE, "127.0.0.1"), b = snd(s, "two", 3, MSG_OOB, "127.0.0.1");
    printf("  urgent: %d %d", a, b);
    b = snd(s, "two", 3, 0, "255.255.255.255");
    printf(" broadcast %d", b), show(r, 20);
    b = snd(s, "end", 3, 0, "127.0.0.1");
    printf("  then: %d", b), show(r, 20);
    a = snd(s, "one", 3, MSG_MORE, "127.0.0.1"), setsockopt(s, 0, IP_HDRINCL, &one, 4);
    struct { struct iphdr i; char d[4]; } o = {{.version = 4, .ihl = 5, .ttl = 5, .protocol = 253}, "own"};
    o.i.daddr = o.i.saddr = htonl(0x7f000001);
    b = snd(s, (char *)&o, 23, 0, "127.0.0.1");
    printf("  own header between: %d %d", a, b), show(r, 20);
    setsockopt(s, 0, IP_HDRINCL, &zero, 4), b = snd(s, "two", 3, 0, "127.0.0.1");
    printf("  then: %d", b), show(r, 20);
    struct sockaddr_in to = lo("127.0.0.3"), me = lo("127.0.0.2");
    a = snd(s, "one", 3, MSG_MORE, "127.0.0.1"), bind(s, (void *)&me, sizeof me), b = snd(s, "two", 3, 0, "127.0.0.1");
    printf("  bound between: %d %d", a, b), show(r, 20);
    connect(s, (void *)&to, sizeof to);
    a = snd(s, "one", 3, MSG_MORE, 0), b = snd(s, "two", 3, 0, 0);
    printf("  connected: %d %d", a, b), show(r, 20);
    a = snd(s, "one", 3, MSG_MORE, "127.0.0.1"), close(s);
    printf("  closed: %d", a), show(r, 20);
    puts("case: raw, own header");
    s = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    struct { struct iphdr i; char d[4]; } p = {{.version = 4, .ihl = 5, .ttl = 5, .protocol = 253}, "own"};
    p.i.daddr = p.i.saddr = htonl(0x7f000001);
    a = snd(s, (char *)&p, 23, MSG_MORE, "127.0.0.1");
    printf("  more: %d", a), show(r, 20);
    b = snd(s, (char *)&p, 23, 0, "127.0.0.1");
    printf("  last: %d", b), show(r, 20);
    puts("case: ping");
    int fd = open("/proc/sys/net/ipv4/ping_group_range", O_WRONLY);
    write(fd, "0 1000", 6), close(fd);
    s = socket(AF_INET, SOCK_DGRAM, 1);
    char k[12] = {8, 0, 0, 0, 0, 0, 0, 1, 'p', 'i', 'n', 'g'};
    a = snd(s, k, 12, MSG_MORE, "127.0.0.1");
    printf("  more: %d", a), show(s, 8);
    b = snd(s, k, 12, 0, "127.0.0.1");
    printf("  last: %d", b), show(s, 8);
    a = snd(s, k, 12, MSG_MORE, "127.0.0.1"), b = snd(s, "more", 4, 0, "127.0.0.1");
    printf("  short last: %d %d", a, b), show(s, 8);
    puts("case: IPv6 raw");
    int r6 = socket(AF_INET6, SOCK_RAW, 253), s6 = socket(AF_INET6, SOCK_RAW, 253);
    struct sockaddr_in6 l6 = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    shutdown(s6, SHUT_RD);
    for (int k = 0; k < 4; k++) {
        a = e(sendto(s6, "one", 3, MSG_MORE, (void *)&l6, sizeof l6));
        b = e(sendto(s6, k == 3 ? (char *)8 : "two", 3, 0, k == 1 ? 0 : (void *)&l6, k == 1 ? 0 : sizeof l6));
        printf("  %d: %d %d", k, a, b);
        for (;;) {
            char d[100];
            struct pollfd pf = {r6, POLLIN};
            if (poll(&pf, 1, 60) < 1) break;
            int n = recv(r6, d, 100, 0);
            printf(" [%d: %.*s]", n, n, d);
        }
        puts("");
    }
    int off = 4, hops = 9, on = 1;
    printf("  checksum: %d", e(setsockopt(s6, 41, 7, &off, 4)));
    setsockopt(r6, 41, 51, &on, 4);
    for (int k = 0; k < 3; k++) {
        a = e(sendto(s6, "one", 3, MSG_MORE, (void *)&l6, sizeof l6));
        if (k == 1) setsockopt(s6, 41, 16, &hops, 4);
        if (k == 2) l6.sin6_port = htons(254);
        b = e(sendto(s6, "fourmore", k == 2 ? 2 : 8, 0, (void *)&l6, sizeof l6));
        printf("\n  %d: %d %d", k, a, b);
        for (;;) {
            unsigned char d[100], cb[100];
            struct iovec v = {d, 100};
            struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = 100};
            struct pollfd pf = {r6, POLLIN};
            if (poll(&pf, 1, 60) < 1) break;
            int n = recvmsg(r6, &m, 0);
            printf(" [");
            for (int i = 0; i < n; i++) printf("%02x", d[i]);
            struct cmsghdr *c = CMSG_FIRSTHDR(&m);
            printf(" hops %d]", c ? *(int *)CMSG_DATA(c) : -1);
        }
        l6.sin6_port = 0;
    }
    puts("");
    puts("TEST PASS rawcork");
}
