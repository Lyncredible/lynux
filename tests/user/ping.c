// ICMP datagram (ping) sockets: echo to 127.0.0.1 and ::1, the identifier
// set by the kernel, replies only, IP_RECVTTL, invalid requests, a fixed
// identifier from bind, poll, and no route in a new network namespace.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/icmp6.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                     \
    do {                                                                             \
        if (!(c)) {                                                                  \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno);    \
            fails++;                                                                 \
        }                                                                            \
    } while (0)

// Linux refuses ping sockets unless the group is in this per-namespace
// range (distributions open it to everyone; Lynux always does).
static void allow_ping(void) {
    int g = open("/proc/sys/net/ipv4/ping_group_range", O_WRONLY);
    if (g >= 0) {
        write(g, "0 2147483647\n", 13);
        close(g);
    }
}

static void lo_up(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r = {0};
    strcpy(r.ifr_name, "lo");
    ioctl(s, SIOCGIFFLAGS, &r);
    r.ifr_flags |= IFF_UP;
    ioctl(s, SIOCSIFFLAGS, &r);
    close(s);
}

// Add address `ip`/`plen` to lo through netlink (no DAD for IPv6).
static int add_addr(int fam, const char *ip, int plen) {
    struct {
        struct nlmsghdr h;
        struct ifaddrmsg a;
        char attrs[64];
    } r = {0};
    unsigned char in[16];
    int alen = fam == AF_INET ? 4 : 16;
    inet_pton(fam, ip, in);
    r.h.nlmsg_type = RTM_NEWADDR;
    r.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE;
    r.a = (struct ifaddrmsg){.ifa_family = fam, .ifa_prefixlen = plen, .ifa_index = 1,
                             .ifa_flags = IFA_F_NODAD};
    int off = NLMSG_LENGTH(sizeof r.a);
    for (int t = IFA_ADDRESS; t <= IFA_LOCAL; t++) {
        struct rtattr *at = (void *)((char *)&r + off);
        at->rta_type = t;
        at->rta_len = RTA_LENGTH(alen);
        memcpy(RTA_DATA(at), in, alen);
        off += RTA_ALIGN(at->rta_len);
    }
    r.h.nlmsg_len = off;
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    char buf[512];
    int ok = send(s, &r, off, 0) == off && recv(s, buf, sizeof buf, 0) > 0 &&
             ((struct nlmsgerr *)NLMSG_DATA((struct nlmsghdr *)buf))->error == 0;
    close(s);
    return ok;
}

// An echo request: type, code 0, id, seq, payload.
static int echo(unsigned char *b, int type, int id, int seq, const char *data) {
    memset(b, 0, 8);
    b[0] = type;
    b[4] = id >> 8;
    b[5] = id;
    b[6] = seq >> 8;
    b[7] = seq;
    strcpy((char *)b + 8, data);
    return 8 + strlen(data);
}

// A ping socket of family `fam` bound to `ip` with identifier `id`.
static int bound_sock(int fam, const char *ip, int id) {
    int s = socket(fam, SOCK_DGRAM, fam == AF_INET ? IPPROTO_ICMP : IPPROTO_ICMPV6);
    struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_port = htons(id)};
    struct sockaddr_in a4 = {.sin_family = AF_INET, .sin_port = htons(id)};
    int r;
    if (fam == AF_INET) {
        inet_pton(AF_INET, ip, &a4.sin_addr);
        r = bind(s, (void *)&a4, sizeof a4);
    } else {
        inet_pton(AF_INET6, ip, &a6.sin6_addr);
        r = bind(s, (void *)&a6, sizeof a6);
    }
    return r == 0 ? s : -1;
}

// Send an echo from `s` to `ip`; whether `s` gets the reply and `other`
// (sharing the identifier, bound elsewhere) gets nothing.
static int only_mine(int fam, int s, int other, const char *ip) {
    unsigned char b[64], rb[64];
    int n = echo(b, fam == AF_INET ? ICMP_ECHO : ICMP6_ECHO_REQUEST, 0, 5, "mine");
    struct sockaddr_in6 a6 = {.sin6_family = AF_INET6};
    struct sockaddr_in a4 = {.sin_family = AF_INET};
    int r;
    if (fam == AF_INET) {
        inet_pton(AF_INET, ip, &a4.sin_addr);
        r = sendto(s, b, n, 0, (void *)&a4, sizeof a4);
    } else {
        inet_pton(AF_INET6, ip, &a6.sin6_addr);
        r = sendto(s, b, n, 0, (void *)&a6, sizeof a6);
    }
    struct pollfd p = {s, POLLIN, 0};
    return r == n && poll(&p, 1, 2000) == 1 && recv(s, rb, sizeof rb, 0) == n &&
           recv(other, rb, sizeof rb, MSG_DONTWAIT) == -1 && errno == EAGAIN;
}

static int ident(int s) {
    struct sockaddr_in6 a;
    socklen_t l = sizeof a;
    if (getsockname(s, (void *)&a, &l) != 0) return -1;
    return ntohs(a.sin6_port); // the port sits at the same offset for v4
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);
    lo_up();
    allow_ping();
    int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    CHECK(s >= 0);
    int one = 1;
    CHECK(setsockopt(s, IPPROTO_IP, IP_RECVTTL, &one, sizeof one) == 0);
    struct sockaddr_in lo = {.sin_family = AF_INET};
    inet_pton(AF_INET, "127.0.0.1", &lo.sin_addr);
    unsigned char b[256], rb[256];
    int n = echo(b, ICMP_ECHO, 0xbeef, 1, "lynux");
    CHECK(sendto(s, b, n, 0, (void *)&lo, sizeof lo) == n);
    int id = ident(s);
    CHECK(id > 0);
    struct sockaddr_in from;
    char ctl[64];
    struct iovec iov = {rb, sizeof rb};
    struct msghdr m = {.msg_name = &from, .msg_namelen = sizeof from, .msg_iov = &iov,
                       .msg_iovlen = 1, .msg_control = ctl, .msg_controllen = sizeof ctl};
    int k = recvmsg(s, &m, 0);
    CHECK(k == n && rb[0] == ICMP_ECHOREPLY && ((rb[4] << 8) | rb[5]) == id && rb[7] == 1 &&
          memcmp(rb + 8, "lynux", 5) == 0);
    CHECK(from.sin_addr.s_addr == lo.sin_addr.s_addr);
    int ttl = -1;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c))
        if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TTL) memcpy(&ttl, CMSG_DATA(c), 4);
    CHECK(ttl > 0);
    // Only the reply arrives, not our own request.
    CHECK(recv(s, rb, sizeof rb, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    // Only echo requests may be sent.
    n = echo(b, ICMP_TIMESTAMP, 1, 1, "x");
    CHECK(sendto(s, b, n, 0, (void *)&lo, sizeof lo) == -1 && errno == EINVAL);
    CHECK(sendto(s, b, 4, 0, (void *)&lo, sizeof lo) == -1 && errno == EINVAL);
    // connect + send; poll sees the reply.
    CHECK(connect(s, (void *)&lo, sizeof lo) == 0);
    n = echo(b, ICMP_ECHO, 0, 2, "again");
    CHECK(send(s, b, n, 0) == n);
    struct pollfd p = {s, POLLIN, 0};
    CHECK(poll(&p, 1, 2000) == 1 && (p.revents & POLLIN));
    CHECK(recv(s, rb, sizeof rb, 0) == n && rb[0] == ICMP_ECHOREPLY && rb[7] == 2);
    close(s);

    // A fixed identifier from bind.
    s = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    struct sockaddr_in ba = {.sin_family = AF_INET, .sin_port = htons(4242)};
    CHECK(bind(s, (void *)&ba, sizeof ba) == 0 && ident(s) == 4242);
    // An explicit bind may share it; autobind picks unused identifiers.
    int s2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    CHECK(bind(s2, (void *)&ba, sizeof ba) == 0);
    close(s2);
    int a1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP), a2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    struct sockaddr_in any = {.sin_family = AF_INET};
    CHECK(bind(a1, (void *)&any, sizeof any) == 0 && bind(a2, (void *)&any, sizeof any) == 0);
    CHECK(ident(a1) > 0 && ident(a2) > 0 && ident(a1) != ident(a2) && ident(a1) != 4242);
    close(a1);
    close(a2);
    n = echo(b, ICMP_ECHO, 7, 3, "bound");
    CHECK(sendto(s, b, n, 0, (void *)&lo, sizeof lo) == n);
    CHECK(recv(s, rb, sizeof rb, 0) == n && ((rb[4] << 8) | rb[5]) == 4242);
    close(s);

    // IPv6.
    int s6 = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6);
    CHECK(s6 >= 0);
    struct sockaddr_in6 lo6 = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    n = echo(b, ICMP6_ECHO_REQUEST, 0, 9, "six");
    CHECK(sendto(s6, b, n, 0, (void *)&lo6, sizeof lo6) == n);
    CHECK(recv(s6, rb, sizeof rb, 0) == n && rb[0] == ICMP6_ECHO_REPLY && rb[7] == 9 &&
          memcmp(rb + 8, "six", 3) == 0);
    close(s6);

    // No route in a new namespace (lo down).
    CHECK(unshare(CLONE_NEWNET) == 0);
    allow_ping();
    s = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    n = echo(b, ICMP_ECHO, 0, 4, "ns");
    CHECK(s >= 0 && sendto(s, b, n, 0, (void *)&lo, sizeof lo) == -1 && errno == ENETUNREACH);

    // Two local addresses per family; sockets sharing an identifier but
    // bound to different ones: the source is the bound address, and each
    // gets only the replies to it.
    CHECK(unshare(CLONE_NEWNET) == 0);
    allow_ping();
    lo_up();
    CHECK(add_addr(AF_INET, "10.9.0.1", 24) && add_addr(AF_INET, "10.9.0.2", 24));
    CHECK(add_addr(AF_INET6, "fd00::1", 64) && add_addr(AF_INET6, "fd00::2", 64));
    int a = bound_sock(AF_INET, "10.9.0.2", 5000), b2 = bound_sock(AF_INET, "10.9.0.1", 5000);
    CHECK(a >= 0 && b2 >= 0);
    CHECK(only_mine(AF_INET, a, b2, "10.9.0.1"));
    CHECK(only_mine(AF_INET, b2, a, "10.9.0.2"));
    int a6 = bound_sock(AF_INET6, "fd00::2", 5001), b6 = bound_sock(AF_INET6, "fd00::1", 5001);
    CHECK(a6 >= 0 && b6 >= 0);
    CHECK(only_mine(AF_INET6, a6, b6, "fd00::1"));
    CHECK(only_mine(AF_INET6, b6, a6, "fd00::2"));
    if (fails == 0) printf("TEST PASS ping\n");
    return fails != 0;
}
