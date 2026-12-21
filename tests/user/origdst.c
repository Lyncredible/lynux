// IP_RECVORIGDSTADDR and IPV6_RECVORIGDSTADDR on UDP sockets: the
// original destination as a sockaddr, after the other IP messages.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#ifndef IP_RECVORIGDSTADDR
#define IP_RECVORIGDSTADDR 20
#endif
#ifndef IPV6_RECVORIGDSTADDR
#define IPV6_RECVORIGDSTADDR 74
#endif

static void show(const char *what, int s, int port, size_t space) {
    char data[16], ctl[256];
    struct iovec iov = {data, sizeof data};
    struct msghdr m = {0};
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = space ? ctl : NULL;
    m.msg_controllen = space;
    struct pollfd p = {s, POLLIN, 0};
    poll(&p, 1, 1000);
    ssize_t n = recvmsg(s, &m, MSG_DONTWAIT);
    printf("%s: n=%zd flags=%x clen=%zu", what, n, m.msg_flags, (size_t)m.msg_controllen);
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        printf(" [%d/%d len=%zu", c->cmsg_level, c->cmsg_type, (size_t)c->cmsg_len);
        size_t dl = c->cmsg_len - CMSG_LEN(0);
        char a[64] = "";
        if (c->cmsg_type == IP_RECVORIGDSTADDR && c->cmsg_level == IPPROTO_IP && dl >= sizeof(struct sockaddr_in)) {
            struct sockaddr_in sa;
            memcpy(&sa, CMSG_DATA(c), sizeof sa);
            inet_ntop(AF_INET, &sa.sin_addr, a, sizeof a);
            printf(" fam=%d %s port=%s", sa.sin_family, a, ntohs(sa.sin_port) == port ? "same" : "other");
        }
        if (c->cmsg_type == IPV6_RECVORIGDSTADDR && c->cmsg_level == IPPROTO_IPV6 && dl >= sizeof(struct sockaddr_in6)) {
            struct sockaddr_in6 sa;
            memcpy(&sa, CMSG_DATA(c), sizeof sa);
            inet_ntop(AF_INET6, &sa.sin6_addr, a, sizeof a);
            printf(" fam=%d %s port=%s flow=%u scope=%u", sa.sin6_family, a,
                   ntohs(sa.sin6_port) == port ? "same" : "other", sa.sin6_flowinfo, sa.sin6_scope_id);
        }
        printf("]");
    }
    printf("\n");
}

static int on = 1;

// Two readers on one wildcard socket: each datagram's payload names the
// address it was sent to, which IP_ORIGDSTADDR must report with it.
// Counts per reader: datagrams checked and mismatches. Receives time out
// after 2 s (SO_RCVTIMEO), so a lost datagram can't hang the test.
static int rsock;
enum { BURST = 40 };
struct tally {
    int seen, bad;
};
static void *reader(void *arg) {
    struct tally *t = arg;
    for (;;) {
        char data[16] = "", ctl[128];
        struct iovec iov = {data, sizeof data - 1};
        struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = ctl, .msg_controllen = sizeof ctl};
        if (recvmsg(rsock, &m, 0) < 0 || !strcmp(data, "stop"))
            break;
        t->seen++;
        struct sockaddr_in sa = {0};
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c))
            if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_RECVORIGDSTADDR)
                memcpy(&sa, CMSG_DATA(c), sizeof sa);
        char a[32] = "";
        inet_ntop(AF_INET, &sa.sin_addr, a, sizeof a);
        t->bad += strcmp(a, data) != 0;
    }
    return NULL;
}

int main(void) {
    int r = socket(AF_INET, SOCK_DGRAM, 0), t = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET};
    bind(r, (struct sockaddr *)&a, sizeof a);
    socklen_t al = sizeof a;
    getsockname(r, (struct sockaddr *)&a, &al);
    int port = ntohs(a.sin_port);
    setsockopt(r, IPPROTO_IP, IP_RECVORIGDSTADDR, &on, sizeof on);
    int v = -1;
    socklen_t vl = sizeof v;
    getsockopt(r, IPPROTO_IP, IP_RECVORIGDSTADDR, &v, &vl);
    printf("opt %d\n", v);
    const char *dsts[] = {"127.0.0.1", "127.0.0.5"};
    for (int i = 0; i < 2; i++) {
        inet_pton(AF_INET, dsts[i], &a.sin_addr);
        sendto(t, "a", 1, 0, (struct sockaddr *)&a, sizeof a);
        char w[32];
        snprintf(w, sizeof w, "v4 to %s", dsts[i]);
        show(w, r, port, 256);
    }
    setsockopt(r, IPPROTO_IP, IP_RECVTTL, &on, sizeof on);
    setsockopt(r, IPPROTO_IP, IP_PKTINFO, &on, sizeof on);
    sendto(t, "b", 1, 0, (struct sockaddr *)&a, sizeof a);
    show("v4 with pktinfo+ttl", r, port, 256);
    for (size_t sp = 48; sp <= 96; sp += 16) {
        char w[32];
        sendto(t, "c", 1, 0, (struct sockaddr *)&a, sizeof a);
        snprintf(w, sizeof w, "v4 space %zu", sp);
        show(w, r, port, sp);
    }

    // Concurrent receives of datagrams to two local addresses.
    // A burst well under the socket's 64-datagram queue, stops included.
    rsock = r;
    struct timeval tv = {2, 0};
    setsockopt(r, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    pthread_t th[2];
    struct tally tl[2] = {{0}};
    for (int i = 0; i < 2; i++)
        pthread_create(&th[i], NULL, reader, &tl[i]);
    int sent = 0;
    for (int i = 0; i < BURST; i++) {
        inet_pton(AF_INET, dsts[i % 2], &a.sin_addr);
        sent += sendto(t, dsts[i % 2], strlen(dsts[i % 2]) + 1, 0, (struct sockaddr *)&a, sizeof a) > 0;
    }
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    for (int i = 0; i < 2; i++)
        sendto(t, "stop", 5, 0, (struct sockaddr *)&a, sizeof a);
    for (int i = 0; i < 2; i++)
        pthread_join(th[i], NULL);
    printf("concurrent sent %d checked %d mismatched %d\n", sent, tl[0].seen + tl[1].seen, tl[0].bad + tl[1].bad);
    close(r);
    close(t);

    r = socket(AF_INET6, SOCK_DGRAM, 0);
    t = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 b = {.sin6_family = AF_INET6};
    bind(r, (struct sockaddr *)&b, sizeof b);
    al = sizeof b;
    getsockname(r, (struct sockaddr *)&b, &al);
    port = ntohs(b.sin6_port);
    setsockopt(r, IPPROTO_IPV6, IPV6_RECVORIGDSTADDR, &on, sizeof on);
    b.sin6_addr = in6addr_loopback;
    sendto(t, "d", 1, 0, (struct sockaddr *)&b, sizeof b);
    show("v6 to ::1", r, port, 256);
    setsockopt(r, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof on);
    sendto(t, "e", 1, 0, (struct sockaddr *)&b, sizeof b);
    show("v6 with hoplimit", r, port, 256);
    // IPv4 to the dual-stack socket: IP_ORIGDSTADDR only if asked at IP level.
    int t4 = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in c = {.sin_family = AF_INET, .sin_port = htons(port)};
    inet_pton(AF_INET, "127.0.0.1", &c.sin_addr);
    sendto(t4, "f", 1, 0, (struct sockaddr *)&c, sizeof c);
    show("dual v4 v6-opt", r, port, 256);
    setsockopt(r, IPPROTO_IP, IP_RECVORIGDSTADDR, &on, sizeof on);
    sendto(t4, "g", 1, 0, (struct sockaddr *)&c, sizeof c);
    show("dual v4 ip-opt", r, port, 256);
    printf("TEST PASS origdst\n");
    return 0;
}
