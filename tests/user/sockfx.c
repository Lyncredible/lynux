// Socket options with an effect on what is received: SO_PEEK_OFF on TCP and
// UDP, SO_RCVMARK, SO_RCVPRIORITY, SO_TIMESTAMPING, IP_TOS's priority.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#ifndef SO_RCVPRIORITY
#define SO_RCVPRIORITY 82
#endif
#ifndef SO_RCVMARK
#define SO_RCVMARK 75
#endif

static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }
static int opt(int s, int l, int n, int v) { return setsockopt(s, l, n, &v, sizeof v); }
static int get(int s, int l, int n) {
    int v = -99;
    socklen_t len = sizeof v;
    return getsockopt(s, l, n, &v, &len) ? -errno : v;
}
static struct sockaddr_in at(int port) {
    return (struct sockaddr_in){.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
}

static void peek(const char *what, int s, int n, int flags) {
    char b[64] = "";
    int r = recv(s, b, n, flags | MSG_DONTWAIT);
    printf("  %s %d: %s '%.*s', offset %d\n", what, n, err(r), r > 0 ? r : 0, b, get(s, SOL_SOCKET, SO_PEEK_OFF));
}

static void offsets(const char *name, int s, int c, int stream) {
    printf("%s: at first %d", name, get(s, SOL_SOCKET, SO_PEEK_OFF));
    printf(", set %s\n", err(opt(s, SOL_SOCKET, SO_PEEK_OFF, 0)));
    send(c, "abcdefgh", 8, 0);
    send(c, "ijkl", 4, 0);
    usleep(50000);
    peek("peek", s, 3, MSG_PEEK);
    peek("peek", s, 3, MSG_PEEK);
    peek("peek trunc", s, 3, MSG_PEEK | MSG_TRUNC);
    peek("peek", s, 20, MSG_PEEK);
    peek("peek", s, 20, MSG_PEEK);
    peek("read", s, 2, 0);
    peek("peek", s, 20, MSG_PEEK);
    printf("  set 1 %s\n", err(opt(s, SOL_SOCKET, SO_PEEK_OFF, 1)));
    peek("peek", s, 2, MSG_PEEK);
    peek("read", s, 20, 0);
    printf("  set -1 %s\n", err(opt(s, SOL_SOCKET, SO_PEEK_OFF, -1)));
    send(c, "mnop", 4, 0);
    usleep(50000);
    peek("peek", s, 2, MSG_PEEK);
    peek("peek", s, 2, MSG_PEEK);
    printf("  set -5 %s", err(opt(s, SOL_SOCKET, SO_PEEK_OFF, -5)));
    printf(", %d\n", get(s, SOL_SOCKET, SO_PEEK_OFF));
}

static void show(const char *what, int s) {
    char b[64], c[512];
    struct iovec v = {b, sizeof b};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c};
    int r = recvmsg(s, &m, MSG_DONTWAIT);
    printf("%s: %s %d", what, err(r), r);
    if (r >= 0)
        for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) {
            printf(", cmsg %d/%d len %d", h->cmsg_level, h->cmsg_type, (int)(h->cmsg_len - CMSG_LEN(0)));
            if (h->cmsg_len == CMSG_LEN(4))
                printf(" = %d", *(int *)CMSG_DATA(h));
            if (h->cmsg_len == CMSG_LEN(48)) {
                struct timespec t[3], now;
                memcpy(t, CMSG_DATA(h), 48);
                clock_gettime(CLOCK_REALTIME, &now);
                for (int i = 0; i < 3; i++)
                    printf(" %s", t[i].tv_sec == 0 ? "0" : now.tv_sec - t[i].tv_sec <= 2 ? "now" : "odd");
            }
        }
    puts("");
}

int main(void) {
    setbuf(stdout, NULL);
    int f = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq q = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    ioctl(f, SIOCSIFFLAGS, &q);
    struct sockaddr_in a = at(4001), b = at(4002);
    int s = socket(AF_INET, SOCK_DGRAM, 0), c = socket(AF_INET, SOCK_DGRAM, 0);
    bind(s, (void *)&a, sizeof a);
    connect(c, (void *)&a, sizeof a);
    offsets("udp", s, c, 0);
    int l = socket(AF_INET, SOCK_STREAM, 0), t = socket(AF_INET, SOCK_STREAM, 0);
    bind(l, (void *)&b, sizeof b);
    listen(l, 5);
    connect(t, (void *)&b, sizeof b);
    int p = accept(l, 0, 0);
    offsets("tcp", p, t, 1);
    // What came with a datagram.
    s = socket(AF_INET, SOCK_DGRAM, 0);
    a = at(4003);
    bind(s, (void *)&a, sizeof a);
    connect(c, (void *)&a, sizeof a);
    printf("rcvmark %s", err(opt(s, SOL_SOCKET, SO_RCVMARK, 1)));
    printf(" %d", get(s, SOL_SOCKET, SO_RCVMARK));
    printf(", mark %s\n", err(opt(c, SOL_SOCKET, SO_MARK, 77)));
    send(c, "x", 1, 0);
    show("marked", s);
    opt(c, SOL_SOCKET, SO_MARK, 0);
    send(c, "x", 1, 0);
    show("unmarked", s);
    opt(s, SOL_SOCKET, SO_RCVMARK, 0);
    printf("rcvpriority %s", err(opt(s, SOL_SOCKET, SO_RCVPRIORITY, 1)));
    printf(" %d", get(s, SOL_SOCKET, SO_RCVPRIORITY));
    printf(", priority %s\n", err(opt(c, SOL_SOCKET, SO_PRIORITY, 5)));
    send(c, "x", 1, 0);
    show("priority 5", s);
    static const int tos[] = {0, 0x08, 0x10, 0x18, 0x02, 0xb8, 0x1c, 0xff};
    for (int i = 0; i < 8; i++) {
        printf("tos %#x %s", tos[i], err(opt(c, IPPROTO_IP, IP_TOS, tos[i])));
        printf(", priority %d, tos %#x\n", get(c, SOL_SOCKET, SO_PRIORITY), get(c, IPPROTO_IP, IP_TOS));
    }
    send(c, "x", 1, 0);
    show("by tos", s);
    opt(s, SOL_SOCKET, SO_RCVPRIORITY, 0);
    static const int ts[] = {0, 0x18, 0x58, 0x1000000, 0x18};
    for (int i = 0; i < 5; i++) {
        printf("timestamping %#x %s", ts[i], err(opt(s, SOL_SOCKET, SO_TIMESTAMPING, ts[i])));
        printf(" %#x\n", get(s, SOL_SOCKET, SO_TIMESTAMPING));
        usleep(100000); // Linux turns stamps on a little later.
        send(c, "x", 1, 0);
        usleep(1000);
        show("  got", s);
    }
    opt(s, SOL_SOCKET, SO_TIMESTAMPING, 0x18);
    opt(s, SOL_SOCKET, SO_TIMESTAMPNS, 1);
    opt(s, SOL_SOCKET, SO_RCVMARK, 1);
    opt(s, SOL_SOCKET, SO_RCVPRIORITY, 1);
    opt(s, IPPROTO_IP, IP_RECVTTL, 1);
    send(c, "x", 1, 0);
    show("all", s);
    // The peer won't read any more.
    printf("shut rd %s", err(shutdown(p, SHUT_RD)));
    printf(", peer sends %s", err(send(t, "abc", 3, MSG_NOSIGNAL)));
    usleep(50000);
    printf(", again %s", err(send(t, "abc", 3, MSG_NOSIGNAL)));
    char z[9];
    int r;
    printf(", read %d", (int)recv(p, z, 9, MSG_DONTWAIT));
    printf(", then %d\n", (int)recv(p, z, 9, MSG_DONTWAIT));
    printf("poll-free read of an empty one %d\n", (int)recv(p, z, 9, 0));
    int t2 = socket(AF_INET, SOCK_STREAM, 0);
    connect(t2, (void *)&b, sizeof b);
    int p2 = accept(l, 0, 0);
    if (fork() == 0) {
        usleep(200000);
        shutdown(p2, SHUT_RD);
        _exit(0);
    }
    alarm(20);
    printf("shut rd while blocked: read %d\n", (int)recv(p2, z, 9, 0));
    alarm(0);
    // Peeks past the last byte: the end, or a reset. And empty datagrams.
    for (int how = 0; how < 3; how++) {
        t2 = socket(AF_INET, SOCK_STREAM, 0);
        connect(t2, (void *)&b, sizeof b);
        p2 = accept(l, 0, 0);
        opt(p2, SOL_SOCKET, SO_PEEK_OFF, 0);
        send(t2, "abcd", 4, 0);
        if (how == 2)
            setsockopt(t2, SOL_SOCKET, SO_LINGER, &(struct linger){1, 0}, sizeof(struct linger));
        if (how)
            close(t2);
        usleep(50000);
        struct pollfd pf = {p2, POLLIN | POLLRDHUP, 0};
        poll(&pf, 1, 0);
        printf("%s: poll %x", how == 0 ? "open" : how == 1 ? "closed" : "reset", pf.revents);
        for (int k = 0; k < 3; k++) {
            r = recv(p2, z, 9, MSG_PEEK | (how ? 0 : MSG_DONTWAIT));
            printf(", peek %s %d", err(r), r);
        }
        r = recv(p2, z, 9, 0);
        printf(", read %s %d\n", err(r), r);
    }
    int e = socket(AF_INET, SOCK_DGRAM, 0);
    a = at(4007);
    bind(e, (void *)&a, sizeof a);
    opt(e, SOL_SOCKET, SO_PEEK_OFF, 0);
    static const char *const bits[] = {"ab", "", "", "xy"};
    for (int k = 0; k < 4; k++)
        sendto(c, bits[k], strlen(bits[k]), 0, (void *)&a, sizeof a);
    for (int k = 0; k < 6; k++)
        peek("with empty ones", e, 9, MSG_PEEK);
    int u[2];
    socketpair(AF_UNIX, SOCK_DGRAM, 0, u);
    opt(u[1], SOL_SOCKET, SO_TIMESTAMPING, 0x18);
    send(u[0], "x", 1, 0);
    show("unix", u[1]);
    // Control messages on the send win over the options.
    struct { struct cmsghdr h; int v; } cm[2] = {{{CMSG_LEN(4), SOL_SOCKET, SO_MARK}, 9}, {{CMSG_LEN(4), SOL_SOCKET, SO_PRIORITY}, 3}};
    struct iovec v = {"y", 1};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = cm, .msg_controllen = sizeof cm};
    opt(s, SOL_SOCKET, SO_TIMESTAMPNS, 0);
    opt(s, SOL_SOCKET, SO_TIMESTAMPING, 0);
    printf("by cmsg %s\n", err(sendmsg(c, &m, 0)));
    show("mark and priority", s);
    cm[0].v = 0x10;
    cm[0].h.cmsg_level = IPPROTO_IP;
    cm[0].h.cmsg_type = IP_TOS;
    m.msg_controllen = sizeof cm[0];
    printf("by tos %s\n", err(sendmsg(c, &m, 0)));
    show("tos and its priority", s);
    // IPv6, TCLASS leaving the priority alone.
    struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_port = htons(4006), .sin6_addr = in6addr_loopback};
    int s6 = socket(AF_INET6, SOCK_DGRAM, 0), c6 = socket(AF_INET6, SOCK_DGRAM, 0);
    bind(s6, (void *)&a6, sizeof a6);
    connect(c6, (void *)&a6, sizeof a6);
    opt(s6, SOL_SOCKET, SO_RCVMARK, 1);
    opt(s6, SOL_SOCKET, SO_RCVPRIORITY, 1);
    opt(c6, SOL_SOCKET, SO_MARK, 6);
    printf("tclass %s", err(opt(c6, IPPROTO_IPV6, IPV6_TCLASS, 0x10)));
    printf(", priority %d\n", get(c6, SOL_SOCKET, SO_PRIORITY));
    send(c6, "x", 1, 0);
    show("v6", s6);
    puts("TEST PASS sockfx");
}
