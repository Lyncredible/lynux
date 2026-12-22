// Control messages on UDP sends besides IP_TOS/IPV6_TCLASS: IP_TTL,
// IP_PKTINFO, IPV6_HOPLIMIT and IPV6_PKTINFO, as a receiver sees them.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <unistd.h>

// The next datagram on `s`: its TTL / hop limit and source address.
static void got(int s, const char *label, int sent) {
    if (sent < 0) {
        printf("%s: send errno %d\n", label, -sent);
        return;
    }
    char data[16], cbuf[256], addr[64] = "?";
    struct sockaddr_storage from;
    struct iovec iv = {data, sizeof data};
    struct msghdr m = {.msg_name = &from, .msg_namelen = sizeof from, .msg_iov = &iv, .msg_iovlen = 1,
                       .msg_control = cbuf, .msg_controllen = sizeof cbuf};
    if (recvmsg(s, &m, 0) < 0) {
        printf("%s: recv errno %d\n", label, errno);
        return;
    }
    int ttl = -1;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TTL)
            ttl = *(int *)CMSG_DATA(c);
        if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_HOPLIMIT)
            ttl = *(int *)CMSG_DATA(c);
    }
    if (from.ss_family == AF_INET)
        inet_ntop(AF_INET, &((struct sockaddr_in *)&from)->sin_addr, addr, sizeof addr);
    else
        inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&from)->sin6_addr, addr, sizeof addr);
    printf("%s: ttl %d from %s\n", label, ttl, addr);
}

// sendmsg with one control message (`len` bytes of `data`), or none.
static int put(int s, void *to, socklen_t tl, int level, int type, const void *data, int len) {
    char cbuf[CMSG_SPACE(64)] = {0};
    struct iovec iv = {"x", 1};
    struct msghdr m = {.msg_name = to, .msg_namelen = tl, .msg_iov = &iv, .msg_iovlen = 1};
    if (len >= 0) {
        m.msg_control = cbuf;
        m.msg_controllen = CMSG_SPACE(len);
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = level;
        c->cmsg_type = type;
        c->cmsg_len = CMSG_LEN(len);
        memcpy(CMSG_DATA(c), data, len);
    }
    return sendmsg(s, &m, 0) < 0 ? -errno : 0;
}

static int iv(int v, int *p) {
    *p = v;
    return sizeof *p;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    ioctl(c, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    ioctl(c, SIOCSIFFLAGS, &ifr);
    int one = 1, x;
    struct timeval tv = {2, 0};
    int rx4 = socket(AF_INET, SOCK_DGRAM, 0);
    setsockopt(rx4, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(rx4, IPPROTO_IP, IP_RECVTTL, &one, sizeof one);
    struct sockaddr_in a4 = {.sin_family = AF_INET, .sin_port = htons(44000)};
    bind(rx4, (void *)&a4, sizeof a4); // any: 127.0.0.2 reaches it too
    a4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int rx6 = socket(AF_INET6, SOCK_DGRAM, 0);
    setsockopt(rx6, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(rx6, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
    setsockopt(rx6, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &one, sizeof one);
    struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_port = htons(44001), .sin6_addr = in6addr_loopback};
    bind(rx6, (void *)&a6, sizeof a6);

    int s4 = socket(AF_INET, SOCK_DGRAM, 0);
    got(rx4, "v4 default", put(s4, &a4, sizeof a4, 0, 0, 0, -1));
    got(rx4, "v4 cmsg IP_TTL 7", put(s4, &a4, sizeof a4, IPPROTO_IP, IP_TTL, &x, iv(7, &x)));
    got(rx4, "v4 after cmsg", put(s4, &a4, sizeof a4, 0, 0, 0, -1));
    got(rx4, "v4 cmsg IP_TTL 0", put(s4, &a4, sizeof a4, IPPROTO_IP, IP_TTL, &x, iv(0, &x)));
    got(rx4, "v4 cmsg IP_TTL 256", put(s4, &a4, sizeof a4, IPPROTO_IP, IP_TTL, &x, iv(256, &x)));
    got(rx4, "v4 cmsg IP_TTL -1", put(s4, &a4, sizeof a4, IPPROTO_IP, IP_TTL, &x, iv(-1, &x)));
    unsigned char b = 9;
    got(rx4, "v4 cmsg IP_TTL byte", put(s4, &a4, sizeof a4, IPPROTO_IP, IP_TTL, &b, 1));
    x = 33;
    setsockopt(s4, IPPROTO_IP, IP_TTL, &x, sizeof x);
    got(rx4, "v4 IP_TTL 33", put(s4, &a4, sizeof a4, 0, 0, 0, -1));
    got(rx4, "v4 IP_TTL 33, cmsg 5", put(s4, &a4, sizeof a4, IPPROTO_IP, IP_TTL, &x, iv(5, &x)));
    // Queued back to back: each keeps its own.
    int burst[] = {3, 200, 3, 17};
    for (int i = 0; i < 4; i++)
        put(s4, &a4, sizeof a4, IPPROTO_IP, IP_TTL, &burst[i], sizeof burst[i]);
    for (int i = 0; i < 4; i++)
        got(rx4, "v4 burst", 0);
    // IP_PKTINFO: spec_dst picks the source address.
    struct in_pktinfo pi = {0};
    inet_pton(AF_INET, "127.0.0.2", &pi.ipi_spec_dst);
    got(rx4, "v4 pktinfo spec_dst 127.0.0.2", put(s4, &a4, sizeof a4, IPPROTO_IP, IP_PKTINFO, &pi, sizeof pi));
    pi.ipi_ifindex = 1;
    got(rx4, "v4 pktinfo lo, 127.0.0.2", put(s4, &a4, sizeof a4, IPPROTO_IP, IP_PKTINFO, &pi, sizeof pi));
    pi.ipi_ifindex = 77;
    got(rx4, "v4 pktinfo ifindex 77", put(s4, &a4, sizeof a4, IPPROTO_IP, IP_PKTINFO, &pi, sizeof pi));
    pi.ipi_ifindex = 0;
    inet_pton(AF_INET, "192.0.2.1", &pi.ipi_spec_dst);
    got(rx4, "v4 pktinfo spec_dst 192.0.2.1", put(s4, &a4, sizeof a4, IPPROTO_IP, IP_PKTINFO, &pi, sizeof pi));
    got(rx4, "v4 pktinfo short", put(s4, &a4, sizeof a4, IPPROTO_IP, IP_PKTINFO, &pi, 8));
    got(rx4, "v4 unknown IP cmsg 99", put(s4, &a4, sizeof a4, IPPROTO_IP, 99, &x, iv(1, &x)));

    int s6 = socket(AF_INET6, SOCK_DGRAM, 0);
    got(rx6, "v6 default", put(s6, &a6, sizeof a6, 0, 0, 0, -1));
    got(rx6, "v6 cmsg HOPLIMIT 7", put(s6, &a6, sizeof a6, IPPROTO_IPV6, IPV6_HOPLIMIT, &x, iv(7, &x)));
    got(rx6, "v6 cmsg HOPLIMIT 0", put(s6, &a6, sizeof a6, IPPROTO_IPV6, IPV6_HOPLIMIT, &x, iv(0, &x)));
    got(rx6, "v6 cmsg HOPLIMIT -1", put(s6, &a6, sizeof a6, IPPROTO_IPV6, IPV6_HOPLIMIT, &x, iv(-1, &x)));
    got(rx6, "v6 cmsg HOPLIMIT 256", put(s6, &a6, sizeof a6, IPPROTO_IPV6, IPV6_HOPLIMIT, &x, iv(256, &x)));
    got(rx6, "v6 cmsg HOPLIMIT -2", put(s6, &a6, sizeof a6, IPPROTO_IPV6, IPV6_HOPLIMIT, &x, iv(-2, &x)));
    x = 40;
    setsockopt(s6, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &x, sizeof x);
    got(rx6, "v6 HOPS 40, cmsg -1", put(s6, &a6, sizeof a6, IPPROTO_IPV6, IPV6_HOPLIMIT, &x, iv(-1, &x)));
    got(rx6, "v6 HOPS 40, cmsg 6", put(s6, &a6, sizeof a6, IPPROTO_IPV6, IPV6_HOPLIMIT, &x, iv(6, &x)));
    struct in6_pktinfo p6 = {.ipi6_addr = in6addr_loopback};
    got(rx6, "v6 pktinfo ::1", put(s6, &a6, sizeof a6, IPPROTO_IPV6, IPV6_PKTINFO, &p6, sizeof p6));
    inet_pton(AF_INET6, "2001:db8::1", &p6.ipi6_addr);
    got(rx6, "v6 pktinfo 2001:db8::1", put(s6, &a6, sizeof a6, IPPROTO_IPV6, IPV6_PKTINFO, &p6, sizeof p6));
    p6.ipi6_addr = in6addr_any;
    p6.ipi6_ifindex = 77;
    got(rx6, "v6 pktinfo ifindex 77", put(s6, &a6, sizeof a6, IPPROTO_IPV6, IPV6_PKTINFO, &p6, sizeof p6));
    p6.ipi6_ifindex = 1;
    got(rx6, "v6 pktinfo lo", put(s6, &a6, sizeof a6, IPPROTO_IPV6, IPV6_PKTINFO, &p6, sizeof p6));
    got(rx6, "v6 pktinfo short", put(s6, &a6, sizeof a6, IPPROTO_IPV6, IPV6_PKTINFO, &p6, 16));
    got(rx6, "v6 unknown IPV6 cmsg 99", put(s6, &a6, sizeof a6, IPPROTO_IPV6, 99, &x, iv(1, &x)));
    printf("TEST PASS udpsendctl\n");
    return 0;
}
