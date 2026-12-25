// SO_REUSEPORT groups: who gets a datagram or connection, filters that choose,
// owners. The hash is random on Linux, so only what holds for any is printed.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SO_DETACH_REUSEPORT_BPF
#define SO_DETACH_REUSEPORT_BPF 68
#endif

#define N 4
static int port = 7000;
static const char *err(int r) { return r < 0 ? strerrorname_np(errno) : "ok"; }

static struct sockaddr_storage at(int fam, const char *ip, int p, socklen_t *l) {
    struct sockaddr_storage s = {.ss_family = fam};
    if (fam == AF_INET) {
        struct sockaddr_in *a = (void *)&s;
        a->sin_port = htons(p), inet_pton(fam, ip, &a->sin_addr), *l = sizeof *a;
    } else {
        struct sockaddr_in6 *a = (void *)&s;
        a->sin6_port = htons(p), inet_pton(fam, ip, &a->sin6_addr), *l = sizeof *a;
    }
    return s;
}
static int opt(int s, int o, int v) { return setsockopt(s, SOL_SOCKET, o, &v, sizeof v); }
static int sock(int fam, int ty, const char *ip, int p, int reuse) {
    socklen_t l;
    struct sockaddr_storage a = at(fam, ip, p, &l);
    int s = socket(fam, ty | SOCK_NONBLOCK, 0);
    if (reuse)
        opt(s, SO_REUSEPORT, 1);
    if (bind(s, (void *)&a, l) < 0) {
        int e = errno;
        close(s);
        errno = e;
        return -1;
    }
    return s;
}
static int to(int fam, int ty, const char *ip, int p) {
    socklen_t l;
    struct sockaddr_storage a = at(fam, ip, p, &l);
    int s = socket(fam, ty, 0);
    if (connect(s, (void *)&a, l) < 0) {
        int e = errno;
        close(s);
        errno = e;
        return -1;
    }
    return s;
}

// Returns K, or the byte at K of what the filter sees.
static int choose(int s, int load, int k) {
    struct sock_filter f[] = {
        load ? (struct sock_filter)BPF_STMT(BPF_LD | BPF_B | BPF_ABS, k)
             : (struct sock_filter)BPF_STMT(BPF_LD | BPF_IMM, k),
        BPF_STMT(BPF_RET | BPF_A, 0),
    };
    struct sock_fprog p = {2, f};
    return setsockopt(s, SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, &p, sizeof p);
}

// Who got something, after a while without news.
static void who(const char *what, int *g, int n, int tcp) {
    int got[8] = {0};
    char b[64];
    for (;;) {
        struct pollfd p[8];
        for (int i = 0; i < n; i++)
            p[i] = (struct pollfd){g[i], POLLIN, 0};
        if (poll(p, n, 100) <= 0)
            break;
        for (int i = 0; i < n; i++)
            if (p[i].revents) {
                int r = tcp ? accept(g[i], 0, 0) : recv(g[i], b, sizeof b, 0);
                if (r < 0) {
                    g[i] = -1;
                    continue;
                }
                got[i]++;
                if (tcp)
                    close(r);
            }
    }
    printf("  %s:", what);
    for (int i = 0; i < n; i++)
        printf(" %d", got[i]);
    printf("\n");
}

static void groups(int fam, int ty) {
    int tcp = ty == SOCK_STREAM, g[8], c[128], r;
    const char *lo = fam == AF_INET ? "127.0.0.1" : "::1";
    const char *any = fam == AF_INET ? "0.0.0.0" : "::";
    printf("%s %s\n", fam == AF_INET ? "IPv4" : "IPv6", tcp ? "TCP" : "UDP");
    int p = ++port;
    for (int i = 0; i < N; i++) {
        g[i] = sock(fam, ty, lo, p, 1);
        if (tcp)
            listen(g[i], 128);
    }
    // Every one gets a part; a flow stays with one.
    int got[N] = {0}, split = 0, sum = 0;
    for (int i = 0; i < 128; i++) {
        c[i] = to(fam, ty, lo, p);
        if (!tcp)
            for (int k = 0; k < 3; k++)
                send(c[i], "x", 1, 0);
        usleep(1000);
        int one = 0;
        for (int k = 0; k < N; k++) {
            char b[8];
            int n = 0;
            while ((r = tcp ? accept(g[k], 0, 0) : recv(g[k], b, 8, 0)) >= 0) {
                n++;
                if (tcp)
                    close(r);
            }
            got[k] += n > 0, one += n > 0, sum += n;
        }
        split += one != 1;
    }
    int fair = 0;
    for (int k = 0; k < N; k++)
        fair += got[k] >= 10 && got[k] <= 64;
    printf("  %d of %d got a fair part, %d in all, %d flows split\n", fair, N, sum, split);
    for (int i = 0; i < 128; i++)
        close(c[i]);

#define SEND(what, byte)                                                                       \
    do {                                                                                       \
        for (int i = 0; i < 8; i++) {                                                          \
            c[i] = to(fam, ty, lo, p);                                                         \
            if (!tcp)                                                                          \
                send(c[i], (char[]){byte, 1, 2}, 3, 0);                                        \
        }                                                                                      \
        who(what, g, N, tcp);                                                                  \
        for (int i = 0; i < 8; i++)                                                            \
            close(c[i]);                                                                       \
    } while (0)
    // A filter chooses.
    printf("  detach none: %s\n", err(opt(g[0], SO_DETACH_REUSEPORT_BPF, 0)));
    for (int k = 0; k < N; k++) {
        printf("  choose %d: %s\n", k, err(choose(g[k], 0, k)));
        SEND("got", 0);
    }
    if (!tcp) {
        printf("  first byte: %s\n", err(choose(g[0], 1, 0)));
        SEND("byte 3", 3);
        SEND("byte 1", 1);
        printf("  third byte: %s\n", err(choose(g[0], 1, 2)));
        SEND("byte 2", 0);
    }
    // The last takes the place of one that closes.
    choose(g[0], 0, 1);
    close(g[1]);
    g[1] = -1;
    SEND("1 closed", 0);
    g[1] = sock(fam, ty, lo, p, 1);
    if (tcp)
        listen(g[1], 128);
    choose(g[0], 0, 3);
    SEND("a new one, choose 3", 0);
    printf("  detach: %s\n", err(opt(g[2], SO_DETACH_REUSEPORT_BPF, 0)));
    printf("  again: %s\n", err(opt(g[2], SO_DETACH_REUSEPORT_BPF, 0)));
    // A better match than the group.
    int w = sock(fam, ty, any, p, 1);
    printf("  on any address: %s\n", err(w));
    if (tcp)
        listen(w, 8);
    c[0] = to(fam, ty, lo, p);
    if (!tcp)
        send(c[0], "x", 1, 0);
    usleep(1000);
    struct pollfd q = {w, POLLIN, 0};
    printf("  it got: %d\n", poll(&q, 1, 50));
    close(c[0]);
    for (int i = 0; i < N; i++)
        close(g[i]);
    c[0] = to(fam, ty, lo, p);
    if (!tcp)
        send(c[0], "x", 1, 0);
    printf("  alone it got: %d\n", poll(&q, 1, 50));
    close(c[0]), close(w);

    // Before bind, and without a group.
    p = ++port;
    r = socket(fam, ty, 0);
    printf("  attach without the option: %s\n", err(choose(r, 0, 0)));
    opt(r, SO_REUSEPORT, 1);
    printf("  before bind: %s\n", err(choose(r, 0, 1)));
    socklen_t l;
    struct sockaddr_storage a = at(fam, lo, p, &l);
    printf("  bind: %s\n", err(bind(r, (void *)&a, l)));
    g[0] = r;
    if (tcp)
        listen(r, 8);
    g[1] = sock(fam, ty, lo, p, 1);
    if (tcp)
        listen(g[1], 8);
    for (int i = 0; i < 8; i++) {
        c[i] = to(fam, ty, lo, p);
        if (!tcp)
            send(c[i], "x", 1, 0);
    }

    fcntl(g[0], F_SETFL, O_NONBLOCK);
    who("got", g, 2, tcp);
    for (int i = 0; i < 8; i++)
        close(c[i]);
    close(g[0]), close(g[1]);
    p = ++port;
    r = sock(fam, ty, lo, p, 0);
    printf("  bound without: attach %s", err(choose(r, 0, 0)));
    printf(", set %s", err(opt(r, SO_REUSEPORT, 1)));
    printf(", attach %s", err(choose(r, 0, 0)));
    w = sock(fam, ty, lo, p, 1);
    printf(", another %s\n", err(w));
    close(w), close(r);

    // Only the same user's.
    p = ++port;
    g[0] = sock(fam, ty, lo, p, 1);
    if (tcp)
        listen(g[0], 8);
    fflush(stdout);
    if (!fork()) {
        setuid(1000);
        printf("  another user: same address %s", err(sock(fam, ty, lo, p, 1)));
        printf(", any %s", err(sock(fam, ty, any, p, 1)));
        r = socket(fam, ty, 0);
        opt(r, SO_REUSEPORT, 1), opt(r, SO_REUSEADDR, 1);
        a = at(fam, lo, p, &l);
        printf(", REUSEADDR too %s\n", err(bind(r, (void *)&a, l)));
        fflush(stdout);
        _exit(0);
    }
    wait(0);
    close(g[0]);
}

int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0);
    groups(AF_INET, SOCK_DGRAM);
    groups(AF_INET, SOCK_STREAM);
    groups(AF_INET6, SOCK_DGRAM);
    groups(AF_INET6, SOCK_STREAM);

    // Connected UDP sockets of a group get their peer's datagrams only.
    printf("connected\n");
    int p = ++port, g[3];
    for (int i = 0; i < 3; i++)
        g[i] = sock(AF_INET, SOCK_DGRAM, "127.0.0.1", p, 1);
    int a = sock(AF_INET, SOCK_DGRAM, "127.0.0.1", ++port, 0);
    socklen_t l;
    struct sockaddr_storage peer = at(AF_INET, "127.0.0.1", port, &l);
    printf("  connect: %s\n", err(connect(g[1], (void *)&peer, l)));
    struct sockaddr_storage d = at(AF_INET, "127.0.0.1", p, &l);
    for (int i = 0; i < 8; i++)
        sendto(a, "x", 1, 0, (void *)&d, l);
    who("its peer's", g, 3, 0);
    int n = 0;
    for (int i = 0; i < 64; i++) {
        int c = to(AF_INET, SOCK_DGRAM, "127.0.0.1", p);
        send(c, "x", 1, 0), close(c);
    }
    usleep(1000);
    char b[8];
    while (recv(g[1], b, 8, 0) > 0)
        n++;
    printf("  others' to it: %d\n", n);
    // Odd segments to a listener, and to a closed port.
    printf("segments\n");
    int raw = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    p = ++port;
    int t = sock(AF_INET, SOCK_STREAM, "127.0.0.1", p, 1);
    listen(t, 8);
    static const struct {
        const char *name;
        int flags;
    } seg[] = {{"none", 0}, {"FIN", 1}, {"PSH", 8}, {"FIN PSH URG", 0x29}, {"RST", 4}, {"ACK", 0x10}, {"FIN ACK", 0x11}};
    for (int open = 1; open >= 0; open--)
        for (unsigned i = 0; i < sizeof seg / sizeof *seg; i++) {
            unsigned char h[20] = {0x30, 0x39, (p + !open) >> 8, p + !open, 0, 0, 0, 1, 0, 0, 0, 2, 0x50, seg[i].flags, 1};
            unsigned sum = 0x7f00 + 1 + 0x7f00 + 1 + 6 + 20;
            for (int k = 0; k < 20; k += 2)
                sum += h[k] << 8 | h[k + 1];
            sum = (sum & 0xffff) + (sum >> 16), sum += sum >> 16, sum = ~sum;
            h[16] = sum >> 8, h[17] = sum;
            d = at(AF_INET, "127.0.0.1", 0, &l);
            sendto(raw, h, 20, 0, (void *)&d, l);
            int flags = -1, seq = 0, ack = 0;
            struct pollfd q = {raw, POLLIN, 0};
            while (poll(&q, 1, 100) > 0) {
                unsigned char r[128];
                // Not the copy of what was sent.
                if (recv(raw, r, sizeof r, 0) >= 40 && r[22] == 0x30 && r[23] == 0x39)
                    flags = r[33], seq = r[27], ack = r[31];
            }
            printf("  %s %s: answer %x seq %d ack %d\n", open ? "open" : "closed", seg[i].name, flags, seq, ack);
        }
    close(t);
    // Nor to a group.
    p = ++port;
    t = sock(AF_INET, SOCK_STREAM, "0.0.0.0", p, 0);
    listen(t, 8);
    struct ip_mreqn lo = {.imr_ifindex = 1};
    setsockopt(raw, IPPROTO_IP, IP_MULTICAST_IF, &lo, sizeof lo);
    for (int i = 0; i < 2; i++) {
        const char *ip = i ? "127.0.0.1" : "224.0.0.1";
        unsigned char h[20] = {0x30, 0x39, p >> 8, p, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 1}, d4[4];
        inet_pton(AF_INET, ip, d4);
        unsigned sum = 0x7f00 + 1 + (d4[0] << 8 | d4[1]) + (d4[2] << 8 | d4[3]) + 6 + 20;
        for (int k = 0; k < 20; k += 2)
            sum += h[k] << 8 | h[k + 1];
        sum = (sum & 0xffff) + (sum >> 16), sum += sum >> 16, sum = ~sum;
        h[16] = sum >> 8, h[17] = sum;
        d = at(AF_INET, ip, 0, &l);
        printf("  SYN to %s: %s", ip, err(sendto(raw, h, 20, 0, (void *)&d, l)));
        int flags = -1;
        struct pollfd q = {raw, POLLIN, 0};
        while (poll(&q, 1, 100) > 0) {
            unsigned char r[128];
            if (recv(raw, r, sizeof r, 0) >= 40 && r[22] == 0x30 && r[23] == 0x39 && flags < 0)
                flags = r[33];
        }
        printf(", answer %x\n", flags);
    }
    close(t);
    // A socket bound to a group: connects from an address of the route's.
    t = sock(AF_INET, SOCK_STREAM, "127.0.0.1", ++port, 0);
    listen(t, 8);
    int g1 = sock(AF_INET, SOCK_STREAM, "224.0.0.1", port + 1, 0);
    printf("  bound to a group: %s", err(g1));
    d = at(AF_INET, "127.0.0.1", port++, &l);
    connect(g1, (void *)&d, l);
    struct pollfd gp = {t, POLLIN, 0};
    printf(", arrives %d", poll(&gp, 1, 200));
    for (int i = 0; i < 2; i++) {
        struct sockaddr_in me = {0};
        socklen_t n = sizeof me;
        char x[32];
        getsockname(g1, (void *)&me, &n);
        printf(", name %s", inet_ntop(AF_INET, &me.sin_addr, x, sizeof x));
        struct sockaddr none = {.sa_family = AF_UNSPEC};
        if (!i)
            printf(", disconnect %s", err(connect(g1, &none, sizeof none)));
    }
    printf(", listen %s\n", err(listen(g1, 1)));
    close(g1), close(t);
    // Another listen after a shutdown.
    p = ++port;
    int two[2];
    for (int i = 0; i < 2; i++)
        two[i] = sock(AF_INET, SOCK_STREAM, "127.0.0.1", p, 1), listen(two[i], 64);
    printf("  shutdown: %s\n", err(shutdown(two[1], SHUT_RDWR)));
    for (int again = 0; again < 2; again++) {
        int c[8];
        choose(two[0], 0, 1);
        for (int i = 0; i < 8; i++)
            c[i] = to(AF_INET, SOCK_STREAM, "127.0.0.1", p);
        who(again ? "both again" : "one left", two, again ? 2 : 1, 1);
        for (int i = 0; i < 8; i++)
            close(c[i]);
        if (!again)
            printf("  listen: %s\n", err(listen(two[1], 64)));
    }
    printf("done\n");
    return 0;
}
