// Socket filters on TCP: they see each segment, drop or trim it, and an
// accepted connection has a copy of its listener's. A raw socket getting a
// segment doesn't stop the reset it is due.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/filter.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define LD(sz, k) BPF_STMT(BPF_LD | sz | BPF_ABS, k)
#define RET(k) BPF_STMT(BPF_RET | BPF_K, k)
#define EQ(k, t, f) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, k, t, f)
#define ATTACH(fd, p) attach(fd, p, sizeof p / sizeof *p)

static struct sockaddr_in a = {.sin_family = AF_INET};
static int port = 4100;

static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }

static int attach(int fd, struct sock_filter *p, int n) {
    struct sock_fprog f = {n, p};
    return setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &f, sizeof f);
}

static int detach(int fd) { return setsockopt(fd, SOL_SOCKET, SO_DETACH_FILTER, &fd, sizeof fd); }

static int listener(void) {
    int l = socket(AF_INET, SOCK_STREAM, 0);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(++port);
    bind(l, (void *)&a, sizeof a);
    listen(l, 4);
    return l;
}

static int dial(int ms) {
    int c = socket(AF_INET, SOCK_STREAM, 0);
    struct timeval t = {ms / 1000, ms % 1000 * 1000};
    setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &t, sizeof t);
    if (connect(c, (void *)&a, sizeof a)) {
        printf("connect %s\n", err(-1));
        close(c);
        return -1;
    }
    return c;
}

static int insns(int fd) {
    socklen_t n = 0;
    return getsockopt(fd, SOL_SOCKET, SO_GET_FILTER, NULL, &n) ? -1 : (int)n;
}

static void get(const char *w, int fd, int ms) {
    char b[100];
    struct pollfd p = {fd, POLLIN, 0};
    if (poll(&p, 1, ms) == 0) {
        printf("%s: nothing\n", w);
        return;
    }
    int n = recv(fd, b, sizeof b - 1, 0);
    b[n > 0 ? n : 0] = 0;
    printf("%s: %d '%s' %s\n", w, n, b, err(n));
}

int main(void) {
    setbuf(stdout, NULL);
    struct sock_filter none[] = {RET(0)};
    int l = listener(), c = dial(5000), s = accept(l, 0, 0);

    // Dropped, then sent again.
    usleep(50000);
    printf("attach %s\n", err(ATTACH(s, none)));
    send(c, "hello", 5, 0);
    get("dropping", s, 100);
    printf("detach %s\n", err(detach(s)));
    get("detached", s, 20000);

    // What it sees: the TCP header, the IP one, the protocol and device.
    struct sock_filter sees[] = {
        LD(BPF_H, 2),                                  EQ(port, 0, 9),
        LD(BPF_B, SKF_NET_OFF + 9),                    EQ(6, 0, 7),
        LD(BPF_W, SKF_NET_OFF + 16),                   EQ(INADDR_LOOPBACK, 0, 5),
        LD(BPF_W, SKF_AD_OFF + SKF_AD_PROTOCOL),       EQ(0x800, 0, 3),
        LD(BPF_W, SKF_AD_OFF + SKF_AD_IFINDEX),        EQ(1, 0, 1),
        RET(-1u),                                      RET(0),
    };
    printf("attach %s\n", err(ATTACH(s, sees)));
    send(c, "seen", 4, 0);
    get("seen", s, 5000);

    // Four bytes of payload are kept of each segment; the rest comes again.
    struct sock_filter trim[] = {
        LD(BPF_B, 12),
        BPF_STMT(BPF_ALU | BPF_RSH | BPF_K, 4),
        BPF_STMT(BPF_ALU | BPF_LSH | BPF_K, 2),
        BPF_STMT(BPF_ALU | BPF_ADD | BPF_K, 4),
        BPF_STMT(BPF_RET | BPF_A, 0),
    };
    printf("attach %s\n", err(ATTACH(s, trim)));
    send(c, "abcdefgh", 8, 0);
    get("trimmed", s, 5000);
    get("rest", s, 20000);
    // Never into the header: no payload is left.
    struct sock_filter one[] = {RET(1)};
    ATTACH(s, one);
    send(c, "ijkl", 4, 0);
    get("header only", s, 100);
    detach(s);
    get("then", s, 20000);
    // The end of the stream too.
    ATTACH(s, none);
    shutdown(c, SHUT_WR);
    get("end dropped", s, 100);
    detach(s);
    get("end", s, 20000);
    close(c);
    close(s);

    // On a connecting socket: no answer gets in.
    c = socket(AF_INET, SOCK_STREAM, 0);
    struct timeval t = {0, 200000};
    setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &t, sizeof t);
    ATTACH(c, none);
    printf("deaf connect %s\n", err(connect(c, (void *)&a, sizeof a)));
    close(c);
    close(l);

    // A listener's: no connection is made while it drops them.
    l = listener();
    ATTACH(l, none);
    dial(200);
    close(l);

    // Connections have a copy, whatever becomes of the listener's.
    l = listener();
    struct sock_filter all[] = {LD(BPF_W, 0), RET(-1u)};
    ATTACH(l, all);
    c = dial(5000);
    usleep(50000);
    detach(l);
    s = accept(l, 0, 0);
    int c2 = dial(5000), s2 = accept(l, 0, 0);
    printf("filters: listener %d first %d second %d\n", insns(l), insns(s), insns(s2));
    ATTACH(s, none);
    send(c, "one", 3, 0);
    send(c2, "two", 3, 0);
    get("first", s, 100);
    get("second", s2, 5000);
    printf("detach first %s\n", err(detach(s)));
    printf("again %s\n", err(detach(s)));
    printf("second %s\n", err(detach(s2)));
    get("first", s, 20000);
    int lock = 1;
    ATTACH(l, all);
    setsockopt(l, SOL_SOCKET, SO_LOCK_FILTER, &lock, sizeof lock);
    int c3 = dial(5000), s3 = accept(l, 0, 0);
    printf("locked: detach %s\n", err(detach(s3)));
    close(c), close(c2), close(c3), close(s), close(s2), close(s3), close(l);

    // Segments for no socket are reset although a raw socket has them.
    int raw = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    a.sin_port = htons(4099);
    printf("closed port: ");
    if (dial(2000) >= 0)
        puts("connected");
    char b[200];
    int syn = 0, rst = 0;
    while (recv(raw, b, sizeof b, MSG_DONTWAIT) > 0) {
        struct tcphdr *h = (void *)(b + 4 * (b[0] & 15));
        syn += h->syn;
        rst += h->rst;
    }
    printf("raw saw %d syn %d rst\n", syn, rst);
    // Nor the port unreachable a datagram is due.
    int ru = socket(AF_INET, SOCK_RAW, IPPROTO_UDP), ri = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    sendto(u, "x", 1, 0, (void *)&a, sizeof a);
    usleep(50000);
    printf("closed udp port: raw %d", (int)recv(ru, b, sizeof b, MSG_DONTWAIT));
    int n = recv(ri, b, sizeof b, MSG_DONTWAIT);
    printf(", icmp %d type %d code %d\n", n, b[20], b[21]);
    puts("TEST PASS tcpfilter");
}
