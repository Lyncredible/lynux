// UDP datagrams made of several sends: MSG_MORE and UDP_CORK.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
static int s, r, r2, v6, one = 1, zero = 0;
static char b[70000], in[70000];
static struct sockaddr_storage to, to2;
static socklen_t len;
static int rx(struct sockaddr_storage *a) {
    int f = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    memset(a, 0, sizeof *a), a->ss_family = v6 ? AF_INET6 : AF_INET, len = v6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
    if (v6) ((struct sockaddr_in6 *)a)->sin6_addr = in6addr_loopback; else ((struct sockaddr_in *)a)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t l = len;
    bind(f, (void *)a, len), getsockname(f, (void *)a, &l);
    return f;
}
static void res(const char *w, long n) { n < 0 ? printf(" %s=%s", w, strerrorname_np(errno)) : printf(" %s=%ld", w, n); }
static void got(void) { // the datagrams that came: length and first bytes
    usleep(500);
    for (int k = 0; k < 2; k++) {
        long n;
        while ((n = recv(k ? r2 : r, in, sizeof in, 0)) >= 0) printf(" [%s%ld %.*s]", k ? "other: " : "", n, n > 12 ? 12 : (int)n, in);
    }
    printf(" ;");
}
static long out(const char *d, int flags, void *a) { return sendto(s, d, strlen(d), flags, a, a ? len : 0); }
static void cork(int v) { if (setsockopt(s, 17, 1, &v, 4)) res("cork", -1); }
static void begin(const char *w, int conn) {
    s = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0), r = rx(&to), r2 = rx(&to2), printf("  %s:", w);
    if (conn) connect(s, (void *)&to, len);
}
static void end(void) {
    int e; socklen_t l = 4;
    getsockopt(s, 1, SO_ERROR, &e, &l);
    if (e) printf(" SO_ERROR %s", strerrorname_np(e));
    puts(""), close(s), close(r), close(r2);
}
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0), alarm(50), memset(b, 'b', sizeof b);
    for (v6 = 0; v6 < 2; v6++) {
        printf("case: IPv%d\n", v6 ? 6 : 4);
        begin("MSG_MORE", 1), res("a", out("one", MSG_MORE, 0)), got(), res("b", out("two", 0, 0)), got(), end();
        begin("then another address", 0), res("a", out("one", MSG_MORE, &to)), res("b", out("two", 0, &to2)), got(), end();
        begin("then no address", 0), res("a", out("one", MSG_MORE, &to)), res("b", out("two", 0, 0)), got(), end();
        begin("then an empty send", 1), out("one", MSG_MORE, 0), res("b", send(s, "", 0, 0)), got(), end();
        begin("an empty one first", 1), res("a", send(s, "", 0, MSG_MORE)), got(), res("b", out("two", 0, 0)), got(), end();
        begin("then UDP_CORK 0", 1), out("one", MSG_MORE, 0), cork(0), got(), end();
        begin("then UDP_CORK 1 and 0", 1), out("one", MSG_MORE, 0), cork(1), got(), cork(0), got(), end();
        begin("UDP_CORK", 1), cork(1), out("one", 0, 0), out("two", 0, 0), got(), cork(1), got(), cork(0), got(), end();
        begin("UDP_CORK, nothing sent", 1), cork(1), cork(0), got(), out("one", 0, 0), got(), end();
        begin("UDP_CORK, an empty send", 1), cork(1), res("a", send(s, "", 0, 0)), cork(0), got(), end();
        begin("then close", 1), out("one", MSG_MORE, 0), close(s), got(), s = dup(r), end();
        begin("then shutdown", 1), out("one", MSG_MORE, 0), res("shut", shutdown(s, SHUT_WR)), got(), res("b", out("two", MSG_NOSIGNAL, 0)), got(), cork(0), got(), end();
        begin("then connect elsewhere", 1), out("one", MSG_MORE, 0), res("conn", connect(s, (void *)&to2, len)), res("b", out("two", 0, 0)), got(), res("c", out("three", 0, 0)), got(), end();
        begin("then AF_UNSPEC", 1);
        struct sockaddr u = {AF_UNSPEC};
        out("one", MSG_MORE, 0), res("conn", connect(s, &u, sizeof u)), res("b", out("two", 0, 0)), got(), cork(0), got(), end();
        begin("the name", 0), res("a", out("one", MSG_MORE, &to));
        struct sockaddr_storage me; socklen_t l = sizeof me;
        getsockname(s, (void *)&me, &l), printf(" port %d", !!((struct sockaddr_in *)&me)->sin_port), out("two", 0, 0), got(), end();
        begin("too long", 1), res("a", send(s, b, 40000, MSG_MORE)), res("b", send(s, b, 40000, 0)), got(), res("c", out("three", 0, 0)), got(), end();
        begin("too long, then UDP_CORK 0", 1), cork(1), res("a", send(s, b, 40000, 0)), res("b", send(s, b, 40000, 0)), got(), cork(0), got(), end();
        begin("too long at first", 1), res("a", send(s, b, 65508 + 20 * v6, MSG_MORE)), got(), res("b", out("two", 0, 0)), got(), end();
        begin("65507 in two", 1), res("a", send(s, b, 60000, MSG_MORE)), res("b", send(s, b, 5507, 0)), got(), end();
        begin("two of MTU size", 1), send(s, b, 1500, MSG_MORE), send(s, b, 1500, MSG_MORE), send(s, b, 1, 0), got(), end();
        int v = 0;
        begin("SIOCOUTQ, poll", 1), out("one", MSG_MORE, 0), ioctl(s, TIOCOUTQ, &v), printf(" %s", v ? "some" : "none");
        struct pollfd p = {s, POLLIN | POLLOUT};
        poll(&p, 1, 0), printf(" %x", p.revents), out("two", 0, 0), got(), end();
        l = 4, begin("getsockopt", 0), getsockopt(s, 17, 1, &v, &l), printf(" %d", v), cork(7), getsockopt(s, 17, 1, &v, &l), printf(" %d", v), out("one", MSG_MORE, &to), cork(0), getsockopt(s, 17, 1, &v, &l), printf(" %d", v), got(), end();
        begin("to nobody", 0), close(r), res("a", out("one", MSG_MORE, &to)), res("b", out("two", 0, 0)), usleep(1000), r = dup(r2), end();
        begin("a bad address", 0);
        struct sockaddr_in x = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
        res("a", sendto(s, "one", 3, MSG_MORE, (void *)&x, sizeof x)), res("b", out("two", 0, 0)), res("c", out("two", 0, &to)), got(), end();
        begin("MSG_MORE|MSG_OOB", 1), res("a", out("one", MSG_MORE | MSG_OOB, 0)), res("b", out("two", 0, 0)), got(), end();
        begin("a bad buffer", 1), out("one", MSG_MORE, 0), res("b", send(s, (void *)8, 5, 0)), got(), res("c", out("three", 0, 0)), got(), end();
        // Options and control data: the first send's count.
        begin("TOS and TTL", 1);
        setsockopt(r, 0, IP_RECVTOS, &one, 4), setsockopt(r, 0, IP_RECVTTL, &one, 4), setsockopt(r, 41, IPV6_RECVTCLASS, &one, 4), setsockopt(r, 41, IPV6_RECVHOPLIMIT, &one, 4);
        for (int k = 0; k < 3; k++) {
            int t = 0x20, h = 33, lev = v6 ? 41 : 0, dt = 0, dh = 64;
            char c[64] = {0}, c2[256];
            struct iovec io = {"one", 3}, io2 = {in, 100};
            struct msghdr m = {0, 0, &io, 1, c, CMSG_SPACE(4)}, m2 = {0, 0, &io2, 1, c2, sizeof c2};
            struct cmsghdr *h1 = CMSG_FIRSTHDR(&m);
            h1->cmsg_len = CMSG_LEN(4), h1->cmsg_level = lev, h1->cmsg_type = v6 ? IPV6_TCLASS : IP_TOS, *(int *)CMSG_DATA(h1) = t;
            if (k == 0) out("one", MSG_MORE, 0), setsockopt(s, lev, v6 ? IPV6_TCLASS : IP_TOS, &t, 4), setsockopt(s, lev, v6 ? IPV6_UNICAST_HOPS : IP_TTL, &h, 4), out("two", 0, 0), setsockopt(s, lev, v6 ? IPV6_TCLASS : IP_TOS, &dt, 4), setsockopt(s, lev, v6 ? IPV6_UNICAST_HOPS : IP_TTL, &dh, 4);
            if (k == 1) sendmsg(s, &m, MSG_MORE), out("two", 0, 0);
            if (k == 2) out("two", MSG_MORE, 0), sendmsg(s, &m, 0);
            usleep(500), printf(" %s %ld", k == 0 ? "set after" : k == 1 ? "control first" : "control later", (long)recvmsg(r, &m2, 0));
            for (struct cmsghdr *q = CMSG_FIRSTHDR(&m2); q; q = CMSG_NXTHDR(&m2, q)) printf(" %d:%d", q->cmsg_type, q->cmsg_len == CMSG_LEN(1) ? *(unsigned char *)CMSG_DATA(q) : *(int *)CMSG_DATA(q));
        }
        end();
    }
    v6 = 0;
    puts("case: others");
    begin("sendmmsg", 1);
    struct iovec io[3] = {{"one", 3}, {"two", 3}, {"three", 5}};
    struct mmsghdr mm[3] = {0};
    for (int i = 0; i < 3; i++) mm[i].msg_hdr.msg_iov = io + i, mm[i].msg_hdr.msg_iovlen = 1;
    res("a", sendmmsg(s, mm, 3, 0)), got(), res("b", sendmmsg(s, mm, 3, MSG_MORE)), got(), out("", 0, 0), got(), end();
    begin("splice SPLICE_F_MORE", 1);
    int q[2];
    pipe(q), write(q[1], "onetwo", 6), res("a", splice(q[0], 0, s, 0, 3, SPLICE_F_MORE)), got(), res("b", splice(q[0], 0, s, 0, 3, 0)), got(), end();
    begin("write", 1), out("one", MSG_MORE, 0), res("b", write(s, "two", 3)), got(), end();
    begin("a multicast group", 0);
    struct sockaddr_in g = {AF_INET, ((struct sockaddr_in *)&to)->sin_port, {inet_addr("224.0.0.77")}};
    struct ip_mreqn mr = {g.sin_addr, {htonl(INADDR_LOOPBACK)}, 1};
    int gr = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    close(r), r = gr, bind(gr, (void *)&g, sizeof g), setsockopt(gr, 0, IP_ADD_MEMBERSHIP, &mr, sizeof mr), setsockopt(s, 0, IP_MULTICAST_IF, &mr, sizeof mr), res("a", sendto(s, "one", 3, MSG_MORE, (void *)&g, sizeof g)), res("b", out("two", 0, 0)), got(), end();
    begin("two sockets by dup", 1);
    int d = dup(s);
    out("one", MSG_MORE, 0), send(d, "two", 3, 0), got(), end(), close(d);
    puts("case: addresses");
    for (v6 = 0; v6 < 2; v6++) {
        static const char *const w[] = {"port 0", "IPv4 address", "IPv4 address, port 0", "IPv4 address, IPv6 only", "short IPv4 address", "AF_UNSPEC", "AF_UNIX", "connected, IPv4 address", "bound to ::1, IPv4 address"};
        for (int k = 0; k < 9; k++) {
            begin(w[k], k == 7);
            printf(" (IPv%d)", v6 ? 6 : 4);
            struct sockaddr_storage a = to;
            struct sockaddr_in *i4 = (void *)&a;
            socklen_t al = len;
            in_port_t port = i4->sin_port;
            if (k == 0) i4->sin_port = 0;
            if (k) memset(&a, 0, sizeof a), i4->sin_family = k == 5 ? AF_UNSPEC : k == 6 ? AF_UNIX : AF_INET, i4->sin_port = k == 2 ? 0 : port, i4->sin_addr.s_addr = htonl(INADDR_LOOPBACK), al = k == 4 ? 8 : 16;
            if (k == 3) setsockopt(s, 41, IPV6_V6ONLY, &one, 4);
            if (k == 8 && v6) { struct sockaddr_in6 l = {AF_INET6, 0, 0, IN6ADDR_LOOPBACK_INIT}; bind(s, (void *)&l, sizeof l); }
            // A receiver of IPv4 on that port.
            if (v6) { int one4 = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0); struct sockaddr_in l = {AF_INET, port, {htonl(INADDR_LOOPBACK)}}; bind(one4, (void *)&l, sizeof l), close(r2), r2 = one4; }
            res("send", sendto(s, "one", 3, 0, (void *)&a, al)), res("more", sendto(s, "two", 3, MSG_MORE, (void *)&a, al)), cork(0), got(), end();
        }
    }
    puts("case: connected to another family");
    for (int k = 0; k < 6; k++) {
        static const char *const w[] = {"IPv4 to IPv6", "IPv4 with IP_PKTINFO to IPv6", "IPv6 to IPv4", "IPv6 with IPV6_PKTINFO to IPv4", "IPv4 to IPv6, UDP_CORK 0", "IPv6 to IPv4, UDP_CORK 0"};
        int first4 = k < 2 || k == 4;
        v6 = 1, begin(w[k], 0), close(r2);
        struct sockaddr_in6 six = *(struct sockaddr_in6 *)&to, four = six;
        inet_pton(AF_INET6, "::ffff:127.0.0.1", &four.sin6_addr);
        r2 = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
        struct sockaddr_in l = {AF_INET, six.sin6_port, {htonl(INADDR_LOOPBACK)}};
        bind(r2, (void *)&l, sizeof l);
        char c[64] = {0};
        struct iovec io = {"one", 3};
        struct msghdr m = {first4 ? &four : &six, sizeof six, &io, 1, 0, 0};
        if (k == 1 || k == 3) {
            m.msg_control = c, m.msg_controllen = first4 ? CMSG_SPACE(sizeof(struct in_pktinfo)) : CMSG_SPACE(sizeof(struct in6_pktinfo));
            struct cmsghdr *h = CMSG_FIRSTHDR(&m);
            h->cmsg_level = first4 ? 0 : 41, h->cmsg_type = first4 ? IP_PKTINFO : IPV6_PKTINFO;
            if (first4) h->cmsg_len = CMSG_LEN(sizeof(struct in_pktinfo)), ((struct in_pktinfo *)CMSG_DATA(h))->ipi_spec_dst.s_addr = htonl(INADDR_LOOPBACK);
            else h->cmsg_len = CMSG_LEN(sizeof(struct in6_pktinfo)), ((struct in6_pktinfo *)CMSG_DATA(h))->ipi6_addr = in6addr_loopback;
        }
        res("a", sendmsg(s, &m, MSG_MORE)), res("conn", connect(s, first4 ? (void *)&six : (void *)&four, sizeof six));
        if (k < 4) res("b", send(s, "two", 3, 0)); else cork(0);
        got(), res("c", send(s, "three", 5, 0)), got(), end();
    }
    puts("case: errors");
    for (v6 = 0; v6 < 2; v6++) {
        begin("a bad buffer for write", 1), out("one", MSG_MORE, 0), res("b", write(s, (void *)8, 5)), got(), res("c", out("three", 0, 0)), got(), end();
        begin("a pending error, UDP_CORK 0", 0);
        struct sockaddr_storage nobody;
        close(rx(&nobody)), connect(s, (void *)&nobody, len), out("x", 0, 0), usleep(2000), connect(s, (void *)&to, len), cork(1), res("a", out("one", 0, 0)), res("a", out("one", 0, 0)), cork(0), got(), end();
        begin("an error while held", 0), cork(1), connect(s, (void *)&nobody, len), out("x", 0, 0), cork(0), cork(1), connect(s, (void *)&to, len), out("one", 0, 0), usleep(2000), cork(0), got(), end();
    }
    v6 = 1, begin("MSG_OOB to an IPv4 address", 0);
    struct sockaddr_in6 four = {AF_INET6, htons(9)};
    inet_pton(AF_INET6, "::ffff:127.0.0.1", &four.sin6_addr), res("a", sendto(s, "x", 1, MSG_OOB, (void *)&four, sizeof four)), end();
    puts("TEST PASS udpcork");
}
