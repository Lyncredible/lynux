// IP_PKTINFO / IPV6_PKTINFO's interface index on UDP sends, with lo and
// eth0 both up: it picks the source address and the outgoing interface.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <unistd.h>

static void set(const char *name, int up) {
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, name);
    ioctl(c, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags = up ? ifr.ifr_flags | IFF_UP : ifr.ifr_flags & ~IFF_UP;
    if (ioctl(c, SIOCSIFFLAGS, &ifr))
        printf("set %s: errno %d\n", name, errno);
    close(c);
}

// RTM_NEWADDR / RTM_DELADDR of `ip`/`plen` on link `idx`.
static int addr(int type, int fam, int idx, const char *ip, int plen) {
    struct {
        struct nlmsghdr h;
        struct ifaddrmsg a;
        char attrs[64];
    } r = {.h = {.nlmsg_type = type, .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | (type == RTM_NEWADDR ? NLM_F_CREATE : 0)},
           .a = {.ifa_family = fam, .ifa_prefixlen = plen, .ifa_flags = IFA_F_NODAD, .ifa_index = idx}};
    int len = fam == AF_INET ? 4 : 16, off = NLMSG_LENGTH(sizeof r.a);
    for (int t = IFA_ADDRESS; t <= IFA_LOCAL; t++) {
        struct rtattr *ra = (void *)((char *)&r + off);
        ra->rta_type = t;
        ra->rta_len = RTA_LENGTH(len);
        inet_pton(fam, ip, RTA_DATA(ra));
        off += RTA_ALIGN(ra->rta_len);
    }
    r.h.nlmsg_len = off;
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    send(s, &r, off, 0);
    char b[512];
    int n = recv(s, b, sizeof b, 0);
    close(s);
    struct nlmsghdr *h = (void *)b;
    return n > 0 && h->nlmsg_type == NLMSG_ERROR ? ((struct nlmsgerr *)NLMSG_DATA(h))->error : -999;
}

// The next datagram on `s`: its source and the interface it arrived on.
static void got(int s, const char *label, int sent) {
    if (sent < 0) {
        printf("%s: send errno %d\n", label, -sent);
        return;
    }
    char data[16], cbuf[256], a[64] = "?";
    struct sockaddr_storage from;
    struct iovec iv = {data, sizeof data};
    struct msghdr m = {.msg_name = &from, .msg_namelen = sizeof from, .msg_iov = &iv, .msg_iovlen = 1,
                       .msg_control = cbuf, .msg_controllen = sizeof cbuf};
    if (recvmsg(s, &m, 0) < 0) {
        printf("%s: recv errno %d\n", label, errno);
        return;
    }
    int ifi = -1;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO)
            ifi = ((struct in_pktinfo *)CMSG_DATA(c))->ipi_ifindex;
        if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO)
            ifi = ((struct in6_pktinfo *)CMSG_DATA(c))->ipi6_ifindex;
    }
    if (from.ss_family == AF_INET)
        inet_ntop(AF_INET, &((struct sockaddr_in *)&from)->sin_addr, a, sizeof a);
    else
        inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&from)->sin6_addr, a, sizeof a);
    printf("%s: from %s on %s\n", label, a, ifi == 1 ? "lo" : ifi == 2 ? "eth0" : "?");
}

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

static void pi4(struct in_pktinfo *p, int idx, const char *spec) {
    memset(p, 0, sizeof *p);
    p->ipi_ifindex = idx;
    if (spec)
        inet_pton(AF_INET, spec, &p->ipi_spec_dst);
}

static void pi6(struct in6_pktinfo *p, int idx, const char *a) {
    memset(p, 0, sizeof *p);
    p->ipi6_ifindex = idx;
    if (a)
        inet_pton(AF_INET6, a, &p->ipi6_addr);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    // No routes from a router, which may come at any time.
    FILE *ra = fopen("/proc/sys/net/ipv6/conf/eth0/accept_ra", "w");
    if (ra)
        fputs("0", ra), fclose(ra);
    set("lo", 1);
    set("eth0", 0);
    set("eth0", 1);
    // A known eth0: whatever it had goes, then 10.9.0.1/24, fd09::1/64.
    struct ifaddrs *l;
    getifaddrs(&l);
    for (struct ifaddrs *p = l; p; p = p->ifa_next) {
        if (strcmp(p->ifa_name, "eth0") || !p->ifa_addr)
            continue;
        char b[64];
        if (p->ifa_addr->sa_family == AF_INET) {
            inet_ntop(AF_INET, &((struct sockaddr_in *)p->ifa_addr)->sin_addr, b, sizeof b);
            addr(RTM_DELADDR, AF_INET, 2, b, 24);
        }
    }
    freeifaddrs(l);
    printf("eth0 10.9.0.1/24: %d\n", addr(RTM_NEWADDR, AF_INET, 2, "10.9.0.1", 24));
    printf("eth0 fd09::1/64: %d\n", addr(RTM_NEWADDR, AF_INET6, 2, "fd09::1", 64));
    usleep(100000);

    int one = 1;
    struct timeval tv = {1, 0};
    int rx4 = socket(AF_INET, SOCK_DGRAM, 0);
    setsockopt(rx4, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(rx4, IPPROTO_IP, IP_PKTINFO, &one, sizeof one);
    struct sockaddr_in any4 = {.sin_family = AF_INET, .sin_port = htons(45000)};
    bind(rx4, (void *)&any4, sizeof any4);
    int rx6 = socket(AF_INET6, SOCK_DGRAM, 0);
    setsockopt(rx6, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(rx6, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
    setsockopt(rx6, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof one);
    struct sockaddr_in6 any6 = {.sin6_family = AF_INET6, .sin6_port = htons(45001)};
    bind(rx6, (void *)&any6, sizeof any6);

    struct sockaddr_in lo4 = {.sin_family = AF_INET, .sin_port = htons(45000), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr_in eth4 = lo4;
    inet_pton(AF_INET, "10.9.0.1", &eth4.sin_addr);
    struct in_pktinfo p;
    int s4 = socket(AF_INET, SOCK_DGRAM, 0);
    got(rx4, "to 127.0.0.1", put(s4, &lo4, sizeof lo4, 0, 0, 0, -1));
    pi4(&p, 2, 0);
    got(rx4, "to 127.0.0.1 via eth0", put(s4, &lo4, sizeof lo4, IPPROTO_IP, IP_PKTINFO, &p, sizeof p));
    got(rx4, "to 10.9.0.1", put(s4, &eth4, sizeof eth4, 0, 0, 0, -1));
    pi4(&p, 1, 0);
    got(rx4, "to 10.9.0.1 via lo", put(s4, &eth4, sizeof eth4, IPPROTO_IP, IP_PKTINFO, &p, sizeof p));
    pi4(&p, 2, "127.0.0.1");
    got(rx4, "to 127.0.0.1 via eth0 from 127.0.0.1", put(s4, &lo4, sizeof lo4, IPPROTO_IP, IP_PKTINFO, &p, sizeof p));
    pi4(&p, 1, "10.9.0.1");
    got(rx4, "to 127.0.0.1 via lo from 10.9.0.1", put(s4, &lo4, sizeof lo4, IPPROTO_IP, IP_PKTINFO, &p, sizeof p));

    // Multicast: IP_MULTICAST_IF eth0, the control message picks lo.
    struct sockaddr_in grp = {.sin_family = AF_INET, .sin_port = htons(45000)};
    inet_pton(AF_INET, "239.1.2.3", &grp.sin_addr);
    struct ip_mreqn mr = {.imr_ifindex = 1};
    mr.imr_multiaddr = grp.sin_addr;
    setsockopt(rx4, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mr, sizeof mr);
    mr.imr_ifindex = 2;
    setsockopt(rx4, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mr, sizeof mr);
    int m4 = socket(AF_INET, SOCK_DGRAM, 0);
    struct ip_mreqn mif = {.imr_ifindex = 2};
    setsockopt(m4, IPPROTO_IP, IP_MULTICAST_IF, &mif, sizeof mif);
    got(rx4, "239.1.2.3, MULTICAST_IF eth0", put(m4, &grp, sizeof grp, 0, 0, 0, -1));
    pi4(&p, 1, 0);
    got(rx4, "239.1.2.3, MULTICAST_IF eth0, via lo", put(m4, &grp, sizeof grp, IPPROTO_IP, IP_PKTINFO, &p, sizeof p));
    mif.imr_ifindex = 1;
    setsockopt(m4, IPPROTO_IP, IP_MULTICAST_IF, &mif, sizeof mif);
    got(rx4, "239.1.2.3, MULTICAST_IF lo", put(m4, &grp, sizeof grp, 0, 0, 0, -1));
    pi4(&p, 2, 0);
    got(rx4, "239.1.2.3, MULTICAST_IF lo, via eth0", put(m4, &grp, sizeof grp, IPPROTO_IP, IP_PKTINFO, &p, sizeof p));

    struct sockaddr_in6 lo6 = {.sin6_family = AF_INET6, .sin6_port = htons(45001), .sin6_addr = in6addr_loopback};
    struct sockaddr_in6 eth6 = lo6;
    inet_pton(AF_INET6, "fd09::1", &eth6.sin6_addr);
    struct in6_pktinfo q;
    int s6 = socket(AF_INET6, SOCK_DGRAM, 0);
    got(rx6, "to ::1", put(s6, &lo6, sizeof lo6, 0, 0, 0, -1));
    pi6(&q, 2, 0);
    got(rx6, "to ::1 via eth0", put(s6, &lo6, sizeof lo6, IPPROTO_IPV6, IPV6_PKTINFO, &q, sizeof q));
    got(rx6, "to fd09::1", put(s6, &eth6, sizeof eth6, 0, 0, 0, -1));
    pi6(&q, 1, 0);
    got(rx6, "to fd09::1 via lo", put(s6, &eth6, sizeof eth6, IPPROTO_IPV6, IPV6_PKTINFO, &q, sizeof q));
    pi6(&q, 1, "fd09::1");
    got(rx6, "to ::1 via lo from fd09::1", put(s6, &lo6, sizeof lo6, IPPROTO_IPV6, IPV6_PKTINFO, &q, sizeof q));
    pi6(&q, 2, "::1");
    got(rx6, "to ::1 via eth0 from ::1", put(s6, &lo6, sizeof lo6, IPPROTO_IPV6, IPV6_PKTINFO, &q, sizeof q));
    pi6(&q, 2, "fd09::1");
    got(rx6, "to fd09::1 via eth0 from fd09::1", put(s6, &eth6, sizeof eth6, IPPROTO_IPV6, IPV6_PKTINFO, &q, sizeof q));
    // Another address of a subnet of lo's.
    struct sockaddr_in lo2 = {.sin_family = AF_INET, .sin_port = htons(45000)};
    inet_pton(AF_INET, "127.0.0.2", &lo2.sin_addr);
    got(rx4, "to 127.0.0.2", put(s4, &lo2, sizeof lo2, 0, 0, 0, -1));
    printf("lo 10.8.0.1/24: %d\n", addr(RTM_NEWADDR, AF_INET, 1, "10.8.0.1", 24));
    struct sockaddr_in sub = {.sin_family = AF_INET, .sin_port = htons(45000)};
    inet_pton(AF_INET, "10.8.0.7", &sub.sin_addr);
    struct in_pktinfo out = {.ipi_ifindex = 2};
    got(rx4, "to 10.8.0.7", put(s4, &sub, sizeof sub, 0, 0, 0, -1));
    got(rx4, "to 10.8.0.7 via eth0", put(s4, &sub, sizeof sub, IPPROTO_IP, IP_PKTINFO, &out, sizeof out));
    out.ipi_ifindex = 1;
    got(rx4, "to 10.8.0.7 via lo", put(s4, &sub, sizeof sub, IPPROTO_IP, IP_PKTINFO, &out, sizeof out));
    // With a default route it goes there, and is lost.
    struct in6_rtmsg rt = {.rtmsg_metric = 1024, .rtmsg_flags = RTF_UP | RTF_GATEWAY, .rtmsg_ifindex = 2};
    inet_pton(AF_INET6, "fd09::2", &rt.rtmsg_gateway);
    printf("default route: %d\n", ioctl(s6, SIOCADDRT, &rt));
    pi6(&q, 2, 0);
    got(rx6, "to ::1 via eth0 by it", put(s6, &lo6, sizeof lo6, IPPROTO_IPV6, IPV6_PKTINFO, &q, sizeof q));
    printf("removed: %d\n", ioctl(s6, SIOCDELRT, &rt));
    // Sent where it can't arrive: still a success, and it binds a port.
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    pi4(&p, 2, 0);
    printf("unbound to 127.0.0.1 via eth0: %d\n", put(u, &lo4, sizeof lo4, IPPROTO_IP, IP_PKTINFO, &p, sizeof p));
    struct sockaddr_in me;
    socklen_t ml = sizeof me;
    getsockname(u, (void *)&me, &ml);
    printf("  then bound: %s\n", me.sin_port ? "yes" : "no");

    // Only lo up, no route: multicast needs the interface given.
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "eth0");
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    ioctl(c, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags &= ~IFF_UP;
    ioctl(c, SIOCSIFFLAGS, &ifr);
    usleep(100000);
    int m2 = socket(AF_INET, SOCK_DGRAM, 0);
    printf("lo only, 239.1.2.3: send %d\n", put(m2, &grp, sizeof grp, 0, 0, 0, -1));
    pi4(&p, 1, 0);
    got(rx4, "lo only, 239.1.2.3 via lo", put(m2, &grp, sizeof grp, IPPROTO_IP, IP_PKTINFO, &p, sizeof p));
    printf("TEST PASS pktinfoif\n");
    return 0;
}
