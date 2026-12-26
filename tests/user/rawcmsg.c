// Control messages on raw and ping sockets: what they tell of a packet, and
// what they set for one.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }
static int lo, ping;
struct opt { int name; const char *what; };
static const struct opt o4[] = {{IP_PKTINFO, "pktinfo"}, {IP_RECVTTL, "ttl"}, {IP_RECVTOS, "tos"}, {IP_RECVOPTS, "opts"}, {IP_RETOPTS, "retopts"}, {IP_RECVORIGDSTADDR, "origdst"}, {IP_CHECKSUM, "checksum"}, {IP_RECVFRAGSIZE, "fragsize"}};
static const struct opt o6[] = {{IPV6_RECVPKTINFO, "pktinfo"}, {IPV6_RECVHOPLIMIT, "hoplimit"}, {IPV6_RECVTCLASS, "tclass"}, {11, "flowinfo"}, {IPV6_RECVHOPOPTS, "hopopts"}, {IPV6_RECVRTHDR, "rthdr"}, {IPV6_RECVDSTOPTS, "dstopts"}, {74, "origdst"}, {77, "fragsize"}, {IPV6_2292PKTINFO, "old pktinfo"}, {IPV6_2292HOPLIMIT, "old hoplimit"}};
#define N4 8
#define N6 11

static struct sockaddr_storage to;
static socklen_t tolen;
static void addr(int v6, const char *ip) {
    struct sockaddr_in *a = (void *)&to;
    struct sockaddr_in6 *b = (void *)&to;
    memset(&to, 0, sizeof to);
    to.ss_family = v6 ? AF_INET6 : AF_INET;
    inet_pton(to.ss_family, ip, v6 ? (void *)&b->sin6_addr : &a->sin_addr);
    tolen = v6 ? sizeof *b : sizeof *a;
}
static void show(struct msghdr *m) {
    char t[60];
    for (struct cmsghdr *c = CMSG_FIRSTHDR(m); c; c = CMSG_NXTHDR(m, c)) {
        int len = c->cmsg_len - CMSG_LEN(0);
        printf(" [%d/%d", c->cmsg_level, c->cmsg_type);
        unsigned char *d = CMSG_DATA(c);
        if (c->cmsg_level == 0 && c->cmsg_type == IP_PKTINFO) {
            struct in_pktinfo *p = (void *)d;
            printf(" if %d spec %s", p->ipi_ifindex, inet_ntoa(p->ipi_spec_dst));
            printf(" addr %s", inet_ntoa(p->ipi_addr));
        } else if (len == 20 && c->cmsg_level == 41) {
            struct in6_pktinfo *p = (void *)d;
            printf(" if %d addr %s", p->ipi6_ifindex, inet_ntop(AF_INET6, &p->ipi6_addr, t, 60));
        } else if (c->cmsg_level == 0 && c->cmsg_type == IP_CHECKSUM && len == 4) {
            unsigned short h[2];
            memcpy(h, d, 4);
            printf(" sum %x", h[0] + h[1]); // of a whole message with its checksum
        } else if (c->cmsg_level == SOL_SOCKET && c->cmsg_type != SO_MARK && c->cmsg_type != SO_PRIORITY)
            printf(" len %d", len);
        else
            for (int i = 0; i < len; i++)
                if ((len == 28 || len == 16) && ping && (i == 2 || i == 3))
                    printf(" .."); // the checksum
                else
                    printf(" %02x", d[i]);
        printf("]");
    }
}
static int get(int s, const char *who) {
    char b[300], ctl[600];
    struct sockaddr_storage f;
    struct iovec v = {b, sizeof b};
    struct msghdr m = {&f, sizeof f, &v, 1, ctl, sizeof ctl, 0};
    struct pollfd p = {s, POLLIN, 0};
    poll(&p, 1, 200);
    int n = recvmsg(s, &m, MSG_DONTWAIT);
    printf("    %s: %s %d flags %x", who, err(n), n, m.msg_flags);
    if (n >= 0)
        show(&m);
    puts("");
    return n;
}
static int make(int v6, int kind) {
    int f = v6 ? AF_INET6 : AF_INET;
    return kind ? socket(f, SOCK_DGRAM, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP) : socket(f, SOCK_RAW, 200);
}
static char msg[16];
static int say(int s, int level, int type, const void *d, int len) {
    char ctl[200] = {0};
    struct iovec v = {msg, 12};
    struct msghdr m = {&to, tolen, &v, 1, 0, 0, 0};
    if (len >= 0) {
        m.msg_control = ctl, m.msg_controllen = CMSG_SPACE(len);
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = level, c->cmsg_type = type, c->cmsg_len = CMSG_LEN(len);
        memcpy(CMSG_DATA(c), d, len);
    }
    return sendmsg(s, &m, 0);
}
static void drain(int s) {
    char b[300];
    while (recv(s, b, sizeof b, MSG_DONTWAIT) >= 0)
        ;
}

int main(void) {
    int c = socket(AF_INET, SOCK_DGRAM, 0), one = 1, off = 0;
    struct ifreq e = {.ifr_name = "lo"};
    ioctl(c, SIOCGIFFLAGS, &e), e.ifr_flags |= IFF_UP, ioctl(c, SIOCSIFFLAGS, &e);
    lo = if_nametoindex("lo");
    int f = open("/proc/sys/net/ipv4/ping_group_range", O_WRONLY);
    (void)!write(f, "0 100", 5), close(f);
    f = open("/proc/sys/net/ipv6/auto_flowlabels", O_WRONLY);
    (void)!write(f, "0", 1), close(f);
    for (int kind = 0; kind < 2; kind++)
        for (int v6 = 0; v6 < 2; v6++) {
            const struct opt *o = v6 ? o6 : o4;
            int level = v6 ? 41 : 0, n = v6 ? N6 : N4;
            const char *ip = v6 ? "::1" : "127.0.0.1", *other = v6 ? "::1" : "127.0.0.9";
            printf("%s, IPv%d\n", kind ? "ping" : "raw", v6 ? 6 : 4);
            ping = kind;
            msg[0] = kind ? (v6 ? 128 : 8) : 1;
            int r = make(v6, kind), s = kind ? r : make(v6, 0);
            addr(v6, ip);
            puts("  told");
            for (int i = 0; i < n; i++) {
                int v = -1;
                socklen_t l = sizeof v;
                printf("  %s %s", o[i].what, err(getsockopt(r, level, o[i].name, &v, &l)));
                printf(" %d", v);
                printf(", set %s", err(setsockopt(r, level, o[i].name, &one, sizeof one)));
                v = -1, l = sizeof v, getsockopt(r, level, o[i].name, &v, &l);
                printf(" %d", v);
                printf(", send %s\n", err(say(s, 0, 0, 0, -1)));
                get(r, "one");
                setsockopt(r, level, o[i].name, &off, sizeof off);
            }
            // Several at once.
            for (int i = 0; i < n; i++)
                setsockopt(r, level, o[i].name, &one, sizeof one);
            setsockopt(r, SOL_SOCKET, SO_TIMESTAMP, &one, sizeof one);
            say(s, 0, 0, 0, -1), get(r, "all");
            for (int i = 0; i < n; i++)
                setsockopt(r, level, o[i].name, &off, sizeof off);
            setsockopt(r, SOL_SOCKET, SO_TIMESTAMP, &off, sizeof off);
            setsockopt(r, level, v6 ? IPV6_RECVPKTINFO : IP_PKTINFO, &one, sizeof one);
            setsockopt(r, level, v6 ? IPV6_RECVHOPLIMIT : IP_RECVTTL, &one, sizeof one);
            setsockopt(r, level, v6 ? IPV6_RECVTCLASS : IP_RECVTOS, &one, sizeof one);
            addr(v6, other), say(s, 0, 0, 0, -1), get(r, "another address");

            puts("  set for one");
            int vals[] = {0, 1, 7, 255, 256, -1};
            for (int i = 0; i < 6; i++) {
                printf("  ttl %d: %s\n", vals[i], err(say(s, level, v6 ? IPV6_HOPLIMIT : IP_TTL, &vals[i], 4)));
                get(r, "got");
                printf("  tos %d: %s\n", vals[i], err(say(s, level, v6 ? IPV6_TCLASS : IP_TOS, &vals[i], 4)));
                get(r, "got");
            }
            printf("  tos of a byte: %s\n", err(say(s, level, v6 ? IPV6_TCLASS : IP_TOS, "\x10", 1)));
            get(r, "got");
            printf("  short ttl: %s\n", err(say(s, level, v6 ? IPV6_HOPLIMIT : IP_TTL, "\x10", 2)));
            get(r, "got");
            printf("  unknown: %s", err(say(s, level, 99, &one, 4)));
            printf(", other level: %s", err(say(s, 77, 1, &one, 4)));
            printf(", other family: %s", err(say(s, v6 ? 0 : 41, v6 ? IP_TTL : IPV6_HOPLIMIT, &one, 4)));
            printf(", socket's unknown: %s\n", err(say(s, SOL_SOCKET, 99, &one, 4)));
            usleep(20000), drain(r);
            printf("  mark: %s", err(say(s, SOL_SOCKET, SO_MARK, &one, 4)));
            printf(", priority: %s", err(say(s, SOL_SOCKET, SO_PRIORITY, &one, 4)));
            printf(", dontfrag: %s\n", err(say(s, 41, 62, &one, 4)));
            usleep(20000), drain(r);
            for (int i = 0; i < 6; i++) {
                struct in_pktinfo p = {0};
                struct in6_pktinfo p6 = {0};
                int dev[] = {0, lo, 0, lo, 99, 0};
                const char *src[] = {0, 0, v6 ? "::1" : "127.0.0.3", v6 ? "::1" : "127.0.0.3", 0, v6 ? "fd77::1" : "10.9.9.9"};
                p.ipi_ifindex = p6.ipi6_ifindex = dev[i];
                if (src[i])
                    inet_pton(AF_INET, src[i], &p.ipi_spec_dst), inet_pton(AF_INET6, src[i], &p6.ipi6_addr);
                int x = v6 ? say(s, 41, IPV6_PKTINFO, &p6, sizeof p6) : say(s, 0, IP_PKTINFO, &p, sizeof p);
                printf("  pktinfo by %d from %s: %s\n", dev[i], src[i] ? src[i] : "any", err(x));
                get(r, "got");
            }
            // The class is in the flow information.
            setsockopt(r, 41, 11, &one, sizeof one);
            int class = 0x28;
            say(s, 41, IPV6_TCLASS, &class, 4), get(r, "flow information");
            setsockopt(r, 41, 11, &off, sizeof off);
            if (s != r)
                close(s);
            close(r);
        }
    puts("two devices");
    // The control message's, and the address's or the socket's.
    int eth = if_nametoindex("eth0");
    strcpy(e.ifr_name, "eth0"), ioctl(c, SIOCGIFFLAGS, &e), e.ifr_flags |= IFF_UP, ioctl(c, SIOCSIFFLAGS, &e);
    for (int i = 0; i < 12; i++) {
        int v6 = i & 1, t = i / 4, s = t == 0 ? make(v6, 0) : t == 1 ? make(v6, 1) : socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
        addr(v6, v6 ? "::1" : "127.0.0.1");
        msg[0] = v6 ? 128 : 8;
        if (t == 2)
            ((struct sockaddr_in *)&to)->sin_port = htons(9);
        if (i & 2 && v6)
            ((struct sockaddr_in6 *)&to)->sin6_scope_id = eth, inet_pton(AF_INET6, "fe80::1", &((struct sockaddr_in6 *)&to)->sin6_addr);
        else
            setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, "eth0", 4);
        struct in_pktinfo p = {.ipi_ifindex = lo};
        struct in6_pktinfo p6 = {.ipi6_ifindex = lo};
        printf("  %s, IPv%d, %s: %s\n", t == 0 ? "raw" : t == 1 ? "ping" : "udp", v6 ? 6 : 4, i & 2 && v6 ? "scope" : "bound", err(v6 ? say(s, 41, IPV6_PKTINFO, &p6, sizeof p6) : say(s, 0, IP_PKTINFO, &p, sizeof p)));
        close(s);
    }
    ping = 0;
    puts("own header");
    int s = socket(AF_INET, SOCK_RAW, IPPROTO_RAW), r = make(0, 0);
    struct { struct iphdr h; char d[4]; } p = {{.version = 4, .ihl = 5, .ttl = 9, .tos = 4, .protocol = 200, .daddr = htonl(0x7f000001)}, "abc"};
    addr(0, "127.0.0.1");
    setsockopt(r, 0, IP_RECVTTL, &one, sizeof one), setsockopt(r, 0, IP_RECVTOS, &one, sizeof one);
    memcpy(msg, &p, 12);
    printf("  send %s\n", err(sendto(s, &p, sizeof p, 0, (void *)&to, tolen)));
    get(r, "got");
    // Too little room for them.
    say(make(0, 0), 0, 0, 0, -1);
    char b[50], ctl[20];
    struct iovec v = {b, 4};
    struct msghdr m = {0, 0, &v, 1, ctl, sizeof ctl, 0};
    usleep(20000);
    int n = recvmsg(r, &m, MSG_DONTWAIT);
    printf("  short %d, flags %x, %zu of them\n", n, m.msg_flags, m.msg_controllen);
    puts("TEST PASS rawcmsg");
}
