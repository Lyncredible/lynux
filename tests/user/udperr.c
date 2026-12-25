// ICMP errors reach UDP sockets: pending errors, and the error queue.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/errqueue.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static struct sockaddr_in a = {.sin_family = AF_INET};
static struct sockaddr_in6 a6 = {.sin6_family = AF_INET6};

static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }

static int soerr(int s) {
    int e = -1;
    socklen_t n = sizeof e;
    getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &n);
    return e;
}

static int ev(int s) {
    struct pollfd p = {s, POLLIN | POLLOUT | POLLPRI, 0};
    poll(&p, 1, 0);
    return p.revents;
}

static void sendx(int s, const char *w) {
    printf("%s: send %s", w, err(send(s, "hello", 5, 0)));
    usleep(20000);
}

static void queue(int s, const char *w, int flags) {
    char data[100], ctl[512];
    struct sockaddr_storage from;
    memset(&from, 0, sizeof from);
    struct iovec v = {data, sizeof data};
    struct msghdr m = {&from, sizeof from, &v, 1, ctl, sizeof ctl, 0};
    int n = recvmsg(s, &m, MSG_ERRQUEUE | MSG_DONTWAIT | flags);
    printf("%s: %d %s", w, n, err(n));
    if (n < 0) {
        puts("");
        return;
    }
    printf(" flags %x name %d", m.msg_flags, m.msg_namelen);
    if (from.ss_family == AF_INET) {
        struct sockaddr_in *f = (void *)&from;
        printf(" port %d addr %x", ntohs(f->sin_port), ntohl(f->sin_addr.s_addr));
    } else if (from.ss_family == AF_INET6) {
        struct sockaddr_in6 *f = (void *)&from;
        printf(" port %d last %d", ntohs(f->sin6_port), f->sin6_addr.s6_addr[15]);
    }
    puts("");
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        struct sock_extended_err *e = (void *)CMSG_DATA(c);
        printf("  cmsg %d/%d len %d", c->cmsg_level, c->cmsg_type, (int)c->cmsg_len);
        if (c->cmsg_type == IP_RECVERR || c->cmsg_type == IPV6_RECVERR) {
            struct sockaddr *o = SO_EE_OFFENDER(e);
            printf(" errno %s origin %d type %d code %d info %u data %u offender %d", strerrorname_np(e->ee_errno),
                   e->ee_origin, e->ee_type, e->ee_code, e->ee_info, e->ee_data, o->sa_family);
        }
        puts("");
    }
}

static int opt(int s, int l, int o, int v) { return setsockopt(s, l, o, &v, sizeof v); }

static void family(int f, void *to, int len) {
    int lv = f == AF_INET ? IPPROTO_IP : IPPROTO_IPV6, re = f == AF_INET ? IP_RECVERR : IPV6_RECVERR;
    char b[10];
    printf("family %d\n", f);
    // Connected: the next call reports it, once.
    int s = socket(f, SOCK_DGRAM, 0);
    connect(s, to, len);
    sendx(s, "first");
    printf(", poll %x", ev(s));
    printf(", recv %s", err(recv(s, b, 10, MSG_DONTWAIT)));
    printf(", again %s, poll %x\n", err(recv(s, b, 10, MSG_DONTWAIT)), ev(s));
    sendx(s, "by send");
    printf(", next %s", err(send(s, "x", 1, 0)));
    usleep(20000);
    printf(", SO_ERROR %d, then %d\n", soerr(s), soerr(s));
    int q = -1;
    sendx(s, "by FIONREAD");
    printf(" %s", err(ioctl(s, FIONREAD, &q)));
    printf(" %d", q);
    printf(", SO_ERROR %d\n", soerr(s));
    sendx(s, "by peek");
    printf(", %s", err(recv(s, b, 10, MSG_DONTWAIT | MSG_PEEK)));
    printf(", then %s\n", err(recv(s, b, 10, MSG_DONTWAIT)));
    // Blocking too.
    struct timeval t = {1, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof t);
    send(s, "x", 1, 0);
    printf("blocking: %s\n", err(recv(s, b, 10, 0)));
    queue(s, "no queue", 0);
    close(s);

    // Unconnected: nothing.
    s = socket(f, SOCK_DGRAM, 0);
    sendto(s, "x", 1, 0, to, len);
    usleep(20000);
    printf("unconnected: poll %x, %s, %d\n", ev(s), err(recv(s, b, 10, MSG_DONTWAIT)), soerr(s));
    // With RECVERR, queued as well as pending.
    printf("recverr %s\n", err(opt(s, lv, re, 1)));
    sendto(s, "hello", 5, 0, to, len);
    usleep(20000);
    printf("queued: poll %x, SO_ERROR %d, poll %x\n", ev(s), soerr(s), ev(s));
    queue(s, "peek", MSG_PEEK);
    queue(s, "take", 0);
    queue(s, "empty", 0);
    printf("after: poll %x, %d\n", ev(s), soerr(s));
    // Two of them; taking one leaves the next one's error pending.
    sendto(s, "one", 3, 0, to, len);
    usleep(20000);
    sendto(s, "two2", 4, 0, to, len);
    usleep(20000);
    printf("two: recv %s", err(recv(s, b, 10, MSG_DONTWAIT)));
    printf(", again %s\n", err(recv(s, b, 10, MSG_DONTWAIT)));
    queue(s, "one", 0);
    printf("pending %d\n", soerr(s));
    queue(s, "two", 0);
    printf("pending %d\n", soerr(s));
    // Both queued: the next one's error becomes pending again.
    sendto(s, "one", 3, 0, to, len);
    usleep(20000);
    printf("both queued: %d", soerr(s));
    sendto(s, "two2", 4, 0, to, len);
    usleep(20000);
    printf(", %d\n", soerr(s));
    queue(s, "one", 0);
    printf("pending %d\n", soerr(s));
    queue(s, "two", 0);
    printf("pending %d\n", soerr(s));
    // Turning it off drops the queue.
    sendto(s, "x", 1, 0, to, len);
    usleep(20000);
    opt(s, lv, re, 0);
    queue(s, "off", 0);
    printf("off: %d\n", soerr(s));
    close(s);
    // Too big, reported locally.
    static char big[70000];
    s = socket(f, SOCK_DGRAM, 0);
    opt(s, lv, re, 1);
    printf("too long: %s\n", err(sendto(s, big, 65530, 0, to, len)));
    queue(s, "too long", 0);
    close(s);
}

int main(void) {
    setbuf(stdout, NULL);
    a.sin_port = htons(4999);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a6.sin6_port = htons(4999);
    a6.sin6_addr = in6addr_loopback;
    family(AF_INET, &a, sizeof a);
    family(AF_INET6, &a6, sizeof a6);
    // An IPv6 socket sending to an IPv4 address.
    int s = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 m = a6;
    inet_pton(AF_INET6, "::ffff:127.0.0.1", &m.sin6_addr);
    opt(s, IPPROTO_IPV6, IPV6_RECVERR, 1);
    sendto(s, "map", 3, 0, (void *)&m, sizeof m);
    usleep(20000);
    queue(s, "mapped v6 option", 0);
    printf("pending %d\n", soerr(s));
    opt(s, IPPROTO_IP, IP_RECVERR, 1);
    sendto(s, "map", 3, 0, (void *)&m, sizeof m);
    usleep(20000);
    queue(s, "mapped v4 option", 0);
    // The options read back.
    static const int o[][3] = {{IPPROTO_IPV6, IPV6_RECVERR, 5}, {IPPROTO_IPV6, IPV6_MTU_DISCOVER, 0},
                               {IPPROTO_IPV6, IPV6_MTU_DISCOVER, 6}, {IPPROTO_IP, IP_RECVERR, 7},
                               {IPPROTO_IP, IP_MTU_DISCOVER, 3}};
    for (int k = 0; k < 5; k++) {
        int q = socket(AF_INET6, SOCK_DGRAM, 0), was = -1, is = -1;
        socklen_t n = sizeof was;
        getsockopt(q, o[k][0], o[k][1], &was, &n);
        printf("option %d/%d: %d, set %s", o[k][0], o[k][1], was, err(opt(q, o[k][0], o[k][1], o[k][2])));
        getsockopt(q, o[k][0], o[k][1], &is, &n);
        printf(", %d\n", is);
        close(q);
    }
    // A datagram received meanwhile isn't lost to the error.
    int r = socket(AF_INET, SOCK_DGRAM, 0), c = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in ra = a, ca = a;
    char b[10];
    ra.sin_port = htons(5001);
    ca.sin_port = htons(5002);
    bind(r, (void *)&ra, sizeof ra);
    bind(c, (void *)&ca, sizeof ca);
    connect(c, (void *)&ra, sizeof ra);
    sendto(r, "data", 4, 0, (void *)&ca, sizeof ca);
    close(r);
    send(c, "x", 1, 0);
    usleep(20000);
    printf("both: poll %x, recv %s", ev(c), err(recv(c, b, 10, MSG_DONTWAIT)));
    int n = recv(c, b, 10, MSG_DONTWAIT);
    printf(", then %d %s\n", n, err(n));
    // Sockets closing while errors arrive for others.
    pid_t kid = fork();
    if (kid == 0) {
        for (;;) {
            int c = socket(AF_INET, SOCK_DGRAM, 0);
            struct sockaddr_in any = {.sin_family = AF_INET};
            bind(c, (void *)&any, sizeof any);
            close(c);
        }
    }
    struct sockaddr_in gone = {.sin_family = AF_INET, .sin_port = htons(4999), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int refused = 0;
    for (int k = 0; k < 20000; k++) {
        int c = socket(AF_INET, SOCK_DGRAM, 0);
        connect(c, (void *)&gone, sizeof gone);
        send(c, "x", 1, 0);
        refused += soerr(c) == ECONNREFUSED;
        close(c);
    }
    kill(kid, SIGKILL);
    waitpid(kid, 0, 0);
    printf("both at once: refused %s\n", refused > 19000 ? "ok" : "too few");
    puts("TEST PASS udperr");
}
