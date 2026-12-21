// IP_PKTINFO and IPV6_RECVPKTINFO on UDP sockets: option values, the
// control message for each destination address, and short control buffers
// (MSG_CTRUNC). Output as Linux 7.0's.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (errno %d)\n", __LINE__, #c, errno); exit(1); } } while (0)

static int get(int s, int level, int name) {
    int v = -1;
    socklen_t l = sizeof v;
    CHECK(getsockopt(s, level, name, &v, &l) == 0);
    return v;
}

// Receive one datagram with `cap` bytes of control buffer; print the
// messages found and the flags.
static void show(const char *what, int s, size_t cap) {
    union { struct cmsghdr h; char b[256]; } c;
    memset(&c, 0xee, sizeof c);
    char buf[8];
    struct iovec v = {buf, sizeof buf};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = cap ? c.b : NULL, .msg_controllen = cap};
    struct pollfd pf = {s, POLLIN, 0};
    CHECK(poll(&pf, 1, 2000) == 1);
    CHECK(recvmsg(s, &m, MSG_DONTWAIT) == 2);
    printf("%s cap=%zu clen=%zu flags=%#x", what, cap, (size_t)m.msg_controllen, m.msg_flags);
    for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) {
        printf(" [%d/%d/%zu", h->cmsg_level, h->cmsg_type, (size_t)h->cmsg_len);
        char a[INET6_ADDRSTRLEN], b[INET6_ADDRSTRLEN];
        if (h->cmsg_level == IPPROTO_IP && h->cmsg_type == IP_PKTINFO && h->cmsg_len >= CMSG_LEN(sizeof(struct in_pktinfo))) {
            struct in_pktinfo p;
            memcpy(&p, CMSG_DATA(h), sizeof p);
            printf(" if=%d spec=%s addr=%s", p.ipi_ifindex, inet_ntop(AF_INET, &p.ipi_spec_dst, a, sizeof a),
                   inet_ntop(AF_INET, &p.ipi_addr, b, sizeof b));
        } else if (h->cmsg_level == IPPROTO_IPV6 && h->cmsg_type == IPV6_PKTINFO && h->cmsg_len >= CMSG_LEN(sizeof(struct in6_pktinfo))) {
            struct in6_pktinfo p;
            memcpy(&p, CMSG_DATA(h), sizeof p);
            printf(" if=%d addr=%s", p.ipi6_ifindex, inet_ntop(AF_INET6, &p.ipi6_addr, a, sizeof a));
        }
        printf("]");
    }
    printf("\n");
}

static void v4(void) {
    int r = socket(AF_INET, SOCK_DGRAM, 0), on = 1;
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_ANY)};
    socklen_t l = sizeof sa;
    CHECK(bind(r, (void *)&sa, sizeof sa) == 0 && getsockname(r, (void *)&sa, &l) == 0);
    printf("v4 opt-before %d\n", get(r, IPPROTO_IP, IP_PKTINFO));
    CHECK(setsockopt(r, IPPROTO_IP, IP_PKTINFO, &on, sizeof on) == 0);
    printf("v4 opt-after %d\n", get(r, IPPROTO_IP, IP_PKTINFO));
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    const char *dsts[] = {"127.0.0.1", "127.0.0.2", "127.1.2.3"};
    for (int i = 0; i < 3; i++) {
        inet_pton(AF_INET, dsts[i], &sa.sin_addr);
        CHECK(sendto(s, "hi", 2, 0, (void *)&sa, sizeof sa) == 2);
        char w[32];
        snprintf(w, sizeof w, "v4 to %s", dsts[i]);
        show(w, r, 256);
    }
    size_t caps[] = {0, 8, 16, 20, 24, 27, 28, 31, 32};
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    for (unsigned i = 0; i < sizeof caps / sizeof caps[0]; i++) {
        CHECK(sendto(s, "hi", 2, 0, (void *)&sa, sizeof sa) == 2);
        show("v4 short", r, caps[i]);
    }
    int off = 0;
    CHECK(setsockopt(r, IPPROTO_IP, IP_PKTINFO, &off, sizeof off) == 0);
    CHECK(sendto(s, "hi", 2, 0, (void *)&sa, sizeof sa) == 2);
    show("v4 off", r, 256);
    close(r);
    close(s);
}

static void v6(void) {
    int r = socket(AF_INET6, SOCK_DGRAM, 0), on = 1;
    struct sockaddr_in6 sa = {.sin6_family = AF_INET6, .sin6_addr = in6addr_any};
    socklen_t l = sizeof sa;
    CHECK(bind(r, (void *)&sa, sizeof sa) == 0 && getsockname(r, (void *)&sa, &l) == 0);
    printf("v6 opt-before %d\n", get(r, IPPROTO_IPV6, IPV6_RECVPKTINFO));
    CHECK(setsockopt(r, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof on) == 0);
    printf("v6 opt-after %d\n", get(r, IPPROTO_IPV6, IPV6_RECVPKTINFO));
    int s = socket(AF_INET6, SOCK_DGRAM, 0);
    sa.sin6_addr = in6addr_loopback;
    CHECK(sendto(s, "hi", 2, 0, (void *)&sa, sizeof sa) == 2);
    show("v6 to ::1", r, 256);
    size_t caps[] = {16, 32, 35, 36, 40};
    for (unsigned i = 0; i < sizeof caps / sizeof caps[0]; i++) {
        CHECK(sendto(s, "hi", 2, 0, (void *)&sa, sizeof sa) == 2);
        show("v6 short", r, caps[i]);
    }
    // IPv4 to a dual-stack socket: IP_PKTINFO on the IPv6 socket.
    CHECK(setsockopt(r, IPPROTO_IP, IP_PKTINFO, &on, sizeof on) == 0);
    int s4 = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a4 = {.sin_family = AF_INET, .sin_port = sa.sin6_port, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    CHECK(sendto(s4, "hi", 2, 0, (void *)&a4, sizeof a4) == 2);
    show("v6 from v4", r, 256);
    close(r);
    close(s);
    close(s4);
}

int main(void) {
    v4();
    v6();
    printf("TEST PASS pktinfo\n");
    return 0;
}
