// IP_RECVTTL, IP_RECVTOS, IPV6_RECVHOPLIMIT and IPV6_RECVTCLASS on UDP
// sockets over loopback: the control messages, their order and short
// control buffers.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int peek; // MSG_PEEK for show

static void show(const char *what, int s, size_t space) {
    char data[16], ctl[256];
    struct iovec iov = {data, sizeof data};
    struct msghdr m = {0};
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = space ? ctl : NULL;
    m.msg_controllen = space;
    struct pollfd p = {s, POLLIN, 0};
    poll(&p, 1, 1000);
    ssize_t n = recvmsg(s, &m, MSG_DONTWAIT | peek);
    printf("%s: n=%zd flags=%x clen=%zu", what, n, m.msg_flags, (size_t)m.msg_controllen);
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        printf(" [%d/%d len=%zu", c->cmsg_level, c->cmsg_type, (size_t)c->cmsg_len);
        size_t dl = c->cmsg_len - CMSG_LEN(0);
        unsigned char *d = CMSG_DATA(c);
        if ((c->cmsg_level == IPPROTO_IP && (c->cmsg_type == IP_TTL || c->cmsg_type == IP_TOS)) ||
            (c->cmsg_level == IPPROTO_IPV6 && (c->cmsg_type == IPV6_HOPLIMIT || c->cmsg_type == IPV6_TCLASS))) {
            int v = 0;
            memcpy(&v, d, dl < sizeof v ? dl : sizeof v);
            printf(" v=%d", dl == 1 ? d[0] : v);
        }
        printf("]");
    }
    printf("\n");
}

static int on = 1;

int main(void) {
    // IPv4.
    int r = socket(AF_INET, SOCK_DGRAM, 0), t = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    bind(r, (struct sockaddr *)&a, sizeof a);
    socklen_t al = sizeof a;
    getsockname(r, (struct sockaddr *)&a, &al);
    int v = -1;
    socklen_t vl = sizeof v;
    getsockopt(r, IPPROTO_IP, IP_RECVTTL, &v, &vl);
    printf("recvttl default %d len %u\n", v, vl);
    sendto(t, "a", 1, 0, (struct sockaddr *)&a, sizeof a);
    show("v4 none", r, 256);
    setsockopt(r, IPPROTO_IP, IP_RECVTTL, &on, sizeof on);
    setsockopt(r, IPPROTO_IP, IP_RECVTOS, &on, sizeof on);
    v = -1;
    getsockopt(r, IPPROTO_IP, IP_RECVTTL, &v, &vl);
    printf("recvttl set %d\n", v);
    sendto(t, "b", 1, 0, (struct sockaddr *)&a, sizeof a);
    show("v4 ttl+tos", r, 256);
    int ttl = 33;
    setsockopt(t, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl);
    sendto(t, "c", 1, 0, (struct sockaddr *)&a, sizeof a);
    show("v4 sender-ttl33", r, 256);
    setsockopt(r, IPPROTO_IP, IP_PKTINFO, &on, sizeof on);
    sendto(t, "d", 1, 0, (struct sockaddr *)&a, sizeof a);
    show("v4 pktinfo+ttl+tos", r, 256);
    for (size_t sp = 0; sp <= 64; sp += 8) {
        char w[32];
        sendto(t, "e", 1, 0, (struct sockaddr *)&a, sizeof a);
        snprintf(w, sizeof w, "v4 space %zu", sp);
        show(w, r, sp);
    }
    sendto(t, "f", 1, 0, (struct sockaddr *)&a, sizeof a);
    show("v4 space 20", r, 20);
    close(r);

    // The same payload and port to two local addresses with different TTLs,
    // received in reverse order: each gets its own; a peek agrees.
    int ra = socket(AF_INET, SOCK_DGRAM, 0), rb = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in pa = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    bind(ra, (struct sockaddr *)&pa, sizeof pa);
    al = sizeof pa;
    getsockname(ra, (struct sockaddr *)&pa, &al);
    struct sockaddr_in pb = pa;
    pb.sin_addr.s_addr = htonl(INADDR_LOOPBACK + 1);
    bind(rb, (struct sockaddr *)&pb, sizeof pb);
    for (int i = 0; i < 2; i++) {
        int rs = i ? rb : ra, tl = i ? 22 : 11;
        setsockopt(rs, IPPROTO_IP, IP_RECVTTL, &on, sizeof on);
        setsockopt(rs, IPPROTO_IP, IP_RECVTOS, &on, sizeof on);
        setsockopt(t, IPPROTO_IP, IP_TTL, &tl, sizeof tl);
        sendto(t, "same", 4, 0, (struct sockaddr *)(i ? &pb : &pa), sizeof pa);
    }
    peek = MSG_PEEK;
    show("pair b peek", rb, 256);
    peek = 0;
    show("pair b", rb, 256);
    show("pair a", ra, 256);
    close(ra);
    close(rb);

    // A receiver closed with a datagram unread, its address and port bound
    // again, the same bytes sent with another TTL: the new one's TTL.
    int rc = socket(AF_INET, SOCK_DGRAM, 0);
    bind(rc, (struct sockaddr *)&pa, sizeof pa);
    setsockopt(rc, IPPROTO_IP, IP_RECVTTL, &on, sizeof on);
    ttl = 10;
    setsockopt(t, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl);
    sendto(t, "again", 5, 0, (struct sockaddr *)&pa, sizeof pa);
    struct pollfd pc = {rc, POLLIN, 0};
    poll(&pc, 1, 1000);
    close(rc);
    rc = socket(AF_INET, SOCK_DGRAM, 0);
    bind(rc, (struct sockaddr *)&pa, sizeof pa);
    setsockopt(rc, IPPROTO_IP, IP_RECVTTL, &on, sizeof on);
    ttl = 20;
    setsockopt(t, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl);
    sendto(t, "again", 5, 0, (struct sockaddr *)&pa, sizeof pa);
    show("rebound", rc, 256);
    close(rc);

    // Sent with TTL 10 to a port nobody has bound (dropped), then bound and
    // the same bytes sent from the same port with TTL 20: 20.
    rc = socket(AF_INET, SOCK_DGRAM, 0);
    bind(rc, (struct sockaddr *)&pa, sizeof pa);
    struct sockaddr_in free_a;
    al = sizeof free_a;
    getsockname(rc, (struct sockaddr *)&free_a, &al);
    close(rc);
    ttl = 10;
    setsockopt(t, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl);
    sendto(t, "drop", 4, 0, (struct sockaddr *)&pa, sizeof pa);
    struct timespec ds = {0, 100000000};
    nanosleep(&ds, NULL);
    rc = socket(AF_INET, SOCK_DGRAM, 0);
    bind(rc, (struct sockaddr *)&pa, sizeof pa);
    setsockopt(rc, IPPROTO_IP, IP_RECVTTL, &on, sizeof on);
    ttl = 20;
    setsockopt(t, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl);
    sendto(t, "drop", 4, 0, (struct sockaddr *)&pa, sizeof pa);
    show("after drop", rc, 256);
    close(rc);

    // Two members of a group, sent to with IP_MULTICAST_TTL 5 over lo:
    // each copy carries it.
    int m1 = socket(AF_INET, SOCK_DGRAM, 0), m2 = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in g = {.sin_family = AF_INET, .sin_port = pa.sin_port};
    inet_pton(AF_INET, "239.7.7.7", &g.sin_addr);
    struct ip_mreqn mr = {.imr_ifindex = 1};
    mr.imr_multiaddr = g.sin_addr;
    struct in_addr lo = {htonl(INADDR_LOOPBACK)};
    for (int i = 0; i < 2; i++) {
        int ms = i ? m2 : m1;
        setsockopt(ms, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
        bind(ms, (struct sockaddr *)&g, sizeof g);
        setsockopt(ms, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mr, sizeof mr);
        setsockopt(ms, IPPROTO_IP, IP_RECVTTL, &on, sizeof on);
    }
    int mttl = 5;
    setsockopt(t, IPPROTO_IP, IP_MULTICAST_TTL, &mttl, sizeof mttl);
    setsockopt(t, IPPROTO_IP, IP_MULTICAST_IF, &lo, sizeof lo);
    sendto(t, "grp", 3, 0, (struct sockaddr *)&g, sizeof g);
    show("member 1", m1, 256);
    show("member 2", m2, 256);
    close(m1);
    close(m2);
    close(t);

    // IPv6.
    r = socket(AF_INET6, SOCK_DGRAM, 0);
    t = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 b = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    bind(r, (struct sockaddr *)&b, sizeof b);
    al = sizeof b;
    getsockname(r, (struct sockaddr *)&b, &al);
    setsockopt(r, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof on);
    setsockopt(r, IPPROTO_IPV6, IPV6_RECVTCLASS, &on, sizeof on);
    v = -1;
    getsockopt(r, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &v, &vl);
    printf("recvhoplimit set %d\n", v);
    sendto(t, "g", 1, 0, (struct sockaddr *)&b, sizeof b);
    show("v6 hoplimit+tclass", r, 256);
    int hops = 7;
    setsockopt(t, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &hops, sizeof hops);
    sendto(t, "h", 1, 0, (struct sockaddr *)&b, sizeof b);
    show("v6 sender-hops7", r, 256);
    setsockopt(r, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof on);
    sendto(t, "i", 1, 0, (struct sockaddr *)&b, sizeof b);
    show("v6 pktinfo+hoplimit+tclass", r, 256);
    close(r);
    close(t);

    // A dual-stack IPv6 socket receiving IPv4, with IPv4 and IPv6 options.
    r = socket(AF_INET6, SOCK_DGRAM, 0);
    t = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in6 any = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_ANY_INIT};
    bind(r, (struct sockaddr *)&any, sizeof any);
    al = sizeof any;
    getsockname(r, (struct sockaddr *)&any, &al);
    a.sin_port = any.sin6_port;
    setsockopt(r, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof on);
    sendto(t, "j", 1, 0, (struct sockaddr *)&a, sizeof a);
    show("dual v6-hoplimit", r, 256);
    setsockopt(r, IPPROTO_IP, IP_RECVTTL, &on, sizeof on);
    setsockopt(r, IPPROTO_IP, IP_RECVTOS, &on, sizeof on);
    sendto(t, "k", 1, 0, (struct sockaddr *)&a, sizeof a);
    show("dual +ip-ttl+tos", r, 256);
    printf("TEST PASS recvttl\n");
    return 0;
}
