// A neighbour that doesn't answer: what sockets are told and when, and that
// what else they send isn't held up.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/errqueue.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
static int nl, tap;
static char m[1024];
static struct nlmsghdr *h = (void *)m;
static const char *name(int e) { return e ? strerrorname_np(e) : "ok"; }
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
static void put(int ty, const void *d, int n) {
    struct rtattr *a = (void *)(m + NLMSG_ALIGN(h->nlmsg_len));
    a->rta_type = ty, a->rta_len = RTA_LENGTH(n);
    memcpy(RTA_DATA(a), d, n);
    h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + RTA_ALIGN(a->rta_len);
}
static void ip(int ty, int fam, const char *s) {
    unsigned char b[16];
    inet_pton(fam, s, b);
    put(ty, b, fam == AF_INET ? 4 : 16);
}
static void *start(int ty, int len) {
    memset(m, 0, sizeof m);
    h->nlmsg_len = NLMSG_LENGTH(len), h->nlmsg_type = ty, h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE;
    return NLMSG_DATA(h);
}
static void talk(void) {
    char r[4096];
    send(nl, m, h->nlmsg_len, 0);
    recv(nl, r, sizeof r, 0);
}
static void addr(int fam, const char *a, int len) {
    *(struct ifaddrmsg *)start(RTM_NEWADDR, sizeof(struct ifaddrmsg)) = (struct ifaddrmsg){fam, len, fam == AF_INET6 ? IFA_F_NODAD : 0, 0, 2};
    ip(IFA_LOCAL, fam, a), ip(IFA_ADDRESS, fam, a);
    talk();
}
static int fam;
static socklen_t fill(struct sockaddr_storage *a, int host) {
    char s[64];
    memset(a, 0, sizeof *a);
    a->ss_family = fam;
    ((struct sockaddr_in *)a)->sin_port = htons(80);
    snprintf(s, sizeof s, fam == AF_INET ? "10.0.2.%d" : "fec0::%d", host);
    inet_pton(fam, s, fam == AF_INET ? (void *)&((struct sockaddr_in *)a)->sin_addr : (void *)&((struct sockaddr_in6 *)a)->sin6_addr);
    return fam == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
}
static int host; // a new one each time
static int soerr(int s) {
    int e = 0;
    socklen_t l = 4;
    getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &l);
    return e;
}
static int recverr(int s) {
    int one = 1;
    return setsockopt(s, fam == AF_INET ? SOL_IP : SOL_IPV6, fam == AF_INET ? IP_RECVERR : IPV6_RECVERR, &one, 4);
}
static void queue(int s) {
    char b[256], c[512], t[64];
    struct sockaddr_storage from;
    struct iovec v = {b, sizeof b};
    for (;;) {
        struct msghdr mh = {&from, sizeof from, &v, 1, c, sizeof c};
        int n = recvmsg(s, &mh, MSG_ERRQUEUE | MSG_DONTWAIT);
        if (n < 0)
            break;
        // Of a SYN its header comes back, whose options differ.
        printf("    queued: %d bytes flags %#x", n > 8 ? -1 : n, mh.msg_flags);
        for (struct cmsghdr *x = CMSG_FIRSTHDR(&mh); x; x = CMSG_NXTHDR(&mh, x)) {
            struct sock_extended_err *e = (void *)CMSG_DATA(x);
            struct sockaddr_storage *o = (void *)SO_EE_OFFENDER(e);
            printf(" %s origin %d type %d code %d info %u by %s", name(e->ee_errno), e->ee_origin, e->ee_type, e->ee_code, e->ee_info,
                   o->ss_family == AF_INET ? inet_ntop(AF_INET, &((struct sockaddr_in *)o)->sin_addr, t, 64) : o->ss_family == AF_INET6 ? inet_ntop(AF_INET6, &((struct sockaddr_in6 *)o)->sin6_addr, t, 64) : "-");
        }
        puts("");
    }
}
// Wait until something is to be told of `s`.
static void told(int s, double from) {
    struct pollfd p = {s, POLLIN};
    int n = poll(&p, 1, 6000);
    printf(" poll %d %#x after %.0f s", n, p.revents, now() - from);
}
static void tcp(int flags, int opt) {
    struct sockaddr_storage a;
    socklen_t l = fill(&a, ++host);
    int s = socket(fam, SOCK_STREAM | flags, 0);
    if (opt)
        recverr(s);
    double t = now();
    int e = connect(s, (void *)&a, l) ? errno : 0;
    printf("  tcp%s%s: %s after %.0f s", flags ? " nonblocking" : "", opt ? " RECVERR" : "", name(e), now() - t);
    if (flags) {
        told(s, t);
        printf(" SO_ERROR %s again %s", name(soerr(s)), name(soerr(s)));
        e = connect(s, (void *)&a, l) ? errno : 0;
        printf(" connect %s", name(e));
    }
    puts("");
    queue(s);
    close(s);
}
static void udp(int con, int opt, int count) {
    struct sockaddr_storage a;
    socklen_t l = fill(&a, ++host);
    int s = socket(fam, SOCK_DGRAM, 0);
    if (opt)
        recverr(s);
    if (con)
        connect(s, (void *)&a, l);
    double t = now();
    printf("  udp%s%s, %d:", con ? " connected" : "", opt ? " RECVERR" : "", count);
    for (int i = 0; i < count; i++)
        printf(" %s", name(sendto(s, "abcdef", i + 1, 0, con ? 0 : (void *)&a, con ? 0 : l) < 0 ? errno : 0));
    told(s, t);
    char b[8];
    printf(" recv %s", name(recv(s, b, 8, MSG_DONTWAIT) < 0 ? errno : 0));
    printf(" SO_ERROR %s", name(soerr(s)));
    printf(" send %s\n", name(sendto(s, "x", 1, 0, con ? 0 : (void *)&a, con ? 0 : l) < 0 ? errno : 0));
    queue(s);
    close(s);
}
// What passes on the wire to `host` within `ms`: requests and packets.
static void wire(int ms, const int *hosts, int n) {
    unsigned char b[2048];
    int asked[8] = {0}, sent[8] = {0};
    double end = now() + ms / 1e3;
    while (now() < end) {
        struct pollfd p = {tap, POLLIN};
        if (poll(&p, 1, 10) <= 0)
            continue;
        struct sockaddr_ll a;
        socklen_t l = sizeof a;
        int k = recvfrom(tap, b, sizeof b, MSG_DONTWAIT, (void *)&a, &l);
        if (k < 42 || a.sll_pkttype != PACKET_OUTGOING || a.sll_ifindex != 2)
            continue;
        for (int i = 0; i < n; i++) {
            struct sockaddr_storage to;
            fill(&to, hosts[i]);
            void *v4 = &((struct sockaddr_in *)&to)->sin_addr, *v6 = &((struct sockaddr_in6 *)&to)->sin6_addr;
            if (fam == AF_INET && b[12] == 8 && b[13] == 6 && !memcmp(b + 38, v4, 4))
                asked[i]++;
            else if (fam == AF_INET && b[12] == 8 && !b[13] && !memcmp(b + 30, v4, 4))
                sent[i]++;
            else if (fam == AF_INET6 && b[12] == 0x86 && b[20] == 58 && b[54] == 135 && !memcmp(b + 62, v6, 16))
                asked[i]++;
            else if (fam == AF_INET6 && b[12] == 0x86 && !memcmp(b + 38, v6, 16) && !(b[20] == 58 && b[54] == 135))
                sent[i]++;
        }
    }
    for (int i = 0; i < n; i++)
        printf(" host %s: asked %d sent %d", i ? "there" : "missing", asked[i], sent[i]);
    puts("");
}
static void flush(void) {
    char b[2048];
    while (recv(tap, b, sizeof b, MSG_DONTWAIT) > 0)
        ;
}
static void mixed(int type) {
    int hosts[2] = {++host, 2};
    struct sockaddr_storage a, b;
    socklen_t l = fill(&a, hosts[0]);
    fill(&b, 2);
    if (type == SOCK_RAW)
        ((struct sockaddr_in *)&a)->sin_port = ((struct sockaddr_in *)&b)->sin_port = 0;
    int s = socket(fam, type, type == SOCK_RAW ? 253 : 0);
    flush();
    printf("  %s to both:", type == SOCK_RAW ? "raw" : "udp");
    for (int i = 0; i < 3; i++) {
        printf(" %s", name(sendto(s, "abcdefgh", 8, 0, (void *)&a, l) < 0 ? errno : 0));
        printf(" %s", name(sendto(s, "abcdefgh", 8, 0, (void *)&b, l) < 0 ? errno : 0));
    }
    wire(500, hosts, 2);
    printf("    then:");
    wire(5000, hosts, 2);
    close(s);
}
// Datagrams outlive their socket.
static void closed(void) {
    int hosts[2] = {++host, 3};
    struct sockaddr_storage a;
    socklen_t l = fill(&a, 3);
    int s = socket(fam, SOCK_DGRAM, 0);
    flush();
    sendto(s, "a", 1, 0, (void *)&a, l), sendto(s, "b", 1, 0, (void *)&a, l);
    close(s);
    printf("  closed at once:");
    wire(500, hosts, 2);
}
static void many(void) {
    struct sockaddr_storage a;
    socklen_t l = fill(&a, ++host);
    int s = socket(fam, SOCK_DGRAM | SOCK_NONBLOCK, 0), ok = 0;
    char b[1000] = {0};
    double t = now();
    for (int i = 0; i < 2000; i++)
        ok += sendto(s, b, sizeof b, 0, (void *)&a, l) == sizeof b;
    printf("  %d of 2000 sends taken", ok);
    printf(", %s\n", now() - t < 1 ? "at once" : "slowly");
    close(s);
}
static void set(const char *p, const char *v) {
    FILE *f = fopen(p, "w");
    if (f)
        fputs(v, f), fclose(f);
}
int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 1024);
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    set("/proc/sys/net/ipv6/conf/eth0/accept_ra", "0");
    static const char *const dev[] = {"lo", "eth0"};
    for (int i = 0; i < 2; i++) {
        struct ifreq q = {.ifr_flags = 0};
        strcpy(q.ifr_name, dev[i]);
        ioctl(s, SIOCSIFFLAGS, &q);
        q.ifr_flags = IFF_UP | (i ? IFF_MULTICAST : 0);
        ioctl(s, SIOCSIFFLAGS, &q);
    }
    sleep(2);
    addr(AF_INET, "10.0.2.15", 24), addr(AF_INET6, "fec0::15", 64);
    static const int fams[] = {AF_INET, AF_INET6};
    // Both at once, IPv6's lines after.
    int out[2];
    pipe(out);
    fcntl(out[1], F_SETPIPE_SZ, 1 << 16);
    int other = fork();
    if (!other)
        dup2(out[1], 1);
    close(out[1]);
    tap = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    for (int i = !other; i < 1 + !other; i++) {
        fam = fams[i], host = 100;
        printf("family %d\n", fam);
        tcp(0, 0), tcp(SOCK_NONBLOCK, 0), tcp(0, 1);
        udp(0, 0, 1), udp(1, 0, 1), udp(0, 1, 1), udp(1, 1, 1), udp(1, 1, 3);
        mixed(SOCK_DGRAM), mixed(SOCK_RAW);
        closed();
        many();
    }
    if (!other)
        return 0;
    FILE *f = fdopen(out[0], "r");
    while (fgets(m, sizeof m, f))
        fputs(m, stdout);
    puts("TEST PASS nohost");
}
