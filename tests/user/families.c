// IPv4 and IPv6 sockets side by side: which binds clash, and which socket
// gets a connection or a datagram.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
static const char *name(int e) { return e ? strerrorname_np(e) : "ok"; }
static const struct { const char *w; int fam, only; const char *ip; } K[] = {
    {"0.0.0.0", AF_INET, 0, "0.0.0.0"},
    {"127.0.0.1", AF_INET, 0, "127.0.0.1"},
    {"[::]", AF_INET6, 0, "::"},
    {"[::] only", AF_INET6, 1, "::"},
    {"[::1]", AF_INET6, 0, "::1"},
    {"[::1] only", AF_INET6, 1, "::1"},
    {"[::ffff:127.0.0.1]", AF_INET6, 0, "::ffff:127.0.0.1"},
    {"[::ffff:0.0.0.0]", AF_INET6, 0, "::ffff:0.0.0.0"},
};
#define N 8
static socklen_t at(struct sockaddr_storage *s, int fam, const char *ip, int port) {
    memset(s, 0, sizeof *s);
    s->ss_family = fam;
    struct sockaddr_in *a = (void *)s;
    struct sockaddr_in6 *b = (void *)s;
    a->sin_port = htons(port);
    inet_pton(fam, ip, fam == AF_INET ? (void *)&a->sin_addr : (void *)&b->sin6_addr);
    return fam == AF_INET ? sizeof *a : sizeof *b;
}
static int make(int k, int type, int port, int reuse, int *e) {
    int s = socket(K[k].fam, type, 0), on = 1;
    struct sockaddr_storage a;
    socklen_t l = at(&a, K[k].fam, K[k].ip, port);
    if (reuse)
        setsockopt(s, SOL_SOCKET, reuse, &on, sizeof on);
    if (K[k].only)
        setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof on);
    *e = bind(s, (void *)&a, l) ? errno : 0;
    if (!*e && type == SOCK_STREAM && !reuse)
        *e = listen(s, 5) ? errno : 0;
    return s;
}
// Which of the two sockets something for `ip` reaches.
static void reach(int type, int fam, const char *ip, int port, int *s) {
    struct sockaddr_storage a;
    socklen_t l = at(&a, fam, ip, port);
    int c = socket(fam, type, 0);
    int e = connect(c, (void *)&a, l) ? errno : 0;
    if (type == SOCK_DGRAM && !e) {
        send(c, "x", 1, 0);
        usleep(1000);
        e = send(c, "y", 1, 0) < 0 ? errno : 0;
    }
    struct pollfd p[2] = {{s[0], POLLIN, 0}, {s[1], POLLIN, 0}};
    poll(p, 2, e ? 0 : 200);
    printf(" %s", e ? name(e) : p[0].revents ? "first" : p[1].revents ? "second" : "neither");
    for (int i = 0; i < 2; i++)
        if (p[i].revents) {
            l = sizeof a;
            if (type == SOCK_STREAM) {
                close(accept(s[i], (void *)&a, &l));
            } else {
                char b[4];
                while (recvfrom(s[i], b, 4, MSG_DONTWAIT, (void *)&a, &l) > 0)
                    ;
            }
            printf("(%d)", a.ss_family);
        }
    close(c);
}
static int only(int s) {
    int v = -1;
    socklen_t l = sizeof v;
    getsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &v, &l);
    return v;
}

// Its address, and whether it has a port.
static void self(int s) {
    struct sockaddr_storage a = {0};
    socklen_t l = sizeof a;
    char b[64];
    int four;
    getsockname(s, (void *)&a, &l);
    four = a.ss_family == AF_INET;
    printf(" (%s %s port)", inet_ntop(a.ss_family, four ? (void *)&((struct sockaddr_in *)&a)->sin_addr : (void *)&((struct sockaddr_in6 *)&a)->sin6_addr, b, sizeof b), ((struct sockaddr_in *)&a)->sin_port ? "a" : "no");
}

static int bindto(int s, int fam, const char *ip, int port) {
    struct sockaddr_storage a;
    socklen_t l = at(&a, fam, ip, port);
    return bind(s, (void *)&a, l) ? errno : 0;
}

static int connto(int s, int fam, const char *ip, int port) {
    struct sockaddr_storage a;
    socklen_t l = at(&a, fam, ip, port);
    return connect(s, (void *)&a, l) ? errno : 0;
}

// How /proc/net/tcp6 or udp6 shows the socket on `port`.
static void row(const char *file, int port) {
    char b[512], want[16];
    FILE *f = fopen(file, "r");
    snprintf(want, sizeof want, ":%04X ", port);
    while (fgets(b, sizeof b, f)) {
        char *l = strchr(b, ':');
        if (l && !strncmp(l + 34, want, 6)) {
            printf(" row %.37s", l + 2);
            break;
        }
    }
    fclose(f);
}

// Binds that fail, and what is left after a disconnect.
static void again(void) {
    static const char *ips[] = {"127.0.0.1", "::ffff:127.0.0.1", "::ffff:0.0.0.0", "::1", "::"};
    struct sockaddr un = {.sa_family = AF_UNSPEC};
    int port = 7000;
    for (int t = 0; t < 2; t++)
        for (int i = 0; i < 5; i++)
            for (int how = 0; how < 4; how++) {
                int type = t ? SOCK_DGRAM : SOCK_STREAM, fam = i ? AF_INET6 : AF_INET, e;
                const char *peer = !i ? "127.0.0.1" : i == 3 ? "::1" : "::ffff:127.0.0.1";
                int to = ++port, busy = ++port, own = ++port;
                int l = make(1, type, to, 0, &e), b = make(1, type, busy, 0, &e);
                int s = socket(fam, type, 0);
                printf("  again %s %s %d:", t ? "UDP" : "TCP", ips[i], how);
                if (how)
                    printf(" bind %s", name(bindto(s, fam, ips[i], how == 3 ? own : 0)));
                if (how)
                    printf(" connect %s", name(connto(s, fam, peer, to)));
                if (how)
                    printf(" disconnect %s", name(connect(s, &un, sizeof un) ? errno : 0));
                self(s);
                printf(" only %d", i ? only(s) : 0);
                if (how < 3) {
                    printf(" bind busy %s", name(bindto(s, fam, ips[i], busy)));
                    self(s);
                    printf(" only %d", i ? only(s) : 0);
                }
                if (how == 2 || (how == 3 && !t)) {
                    struct sockaddr_storage a;
                    socklen_t n = sizeof a;
                    printf(" listen %s", name(listen(s, 5) ? errno : 0));
                    getsockname(s, (void *)&a, &n);
                    int p = ntohs(((struct sockaddr_in *)&a)->sin_port), four = socket(AF_INET, type, 0), six = socket(AF_INET6, type, 0);
                    if (!t) {
                        printf(" by IPv4 %s", name(connto(four, AF_INET, "127.0.0.1", p)));
                        printf(" by IPv6 %s", name(connto(six, AF_INET6, "::1", p)));
                    }
                    if (how == 3) {
                        int o = make(3, type, p, 0, &e);
                        printf(" beside %s", name(e));
                        close(o);
                        if (i)
                            row("/proc/net/tcp6", p);
                    }
                    close(four);
                    close(six);
                } else {
                    printf(" connect %s", name(connto(s, fam, peer, to)));
                    self(s);
                }
                puts("");
                close(s);
                close(l);
                close(b);
            }
    for (int t = 0; t < 2; t++)
        for (int o = 0; o < 2; o++) {
            static const char *far[] = {"::ffff:9.9.9.9", "2001:db8::9", "::ffff:127.0.0.9"};
            for (int i = 0; i < 3; i++) {
                int s = socket(AF_INET6, t ? SOCK_DGRAM : SOCK_STREAM, 0);
                setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &o, sizeof o);
                printf("  far %s only %d: %s", far[i], o, name(bindto(s, AF_INET6, far[i], 0)));
                printf(" only %d\n", only(s));
                close(s);
            }
        }
    for (int own = 0; own < 2; own++) {
        int e, l = make(1, SOCK_DGRAM, 6990 + own, 0, &e), s = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_storage a;
        socklen_t n = sizeof a;
        char b[8];
        if (own)
            bindto(s, AF_INET, "127.0.0.1", 6995);
        connto(s, AF_INET, "127.0.0.1", 6990 + own);
        getsockname(s, (void *)&a, &n);
        sendto(l, "1", 1, 0, (void *)&a, n);
        connect(s, &un, sizeof un);
        printf("  queued, own port %d: late send %s", own, name(sendto(l, "22", 2, 0, (void *)&a, n) < 0 ? errno : 0));
        printf(" recv %d", (int)recv(s, b, sizeof b, MSG_DONTWAIT));
        self(s);
        printf(" recv %d", (int)recv(s, b, sizeof b, MSG_DONTWAIT));
        self(s);
        int o = socket(AF_INET, SOCK_DGRAM, 0);
        printf(" its port %s", name(bind(o, (void *)&a, n) ? errno : 0));
        printf(" connect %s", name(connto(s, AF_INET, "127.0.0.1", 6990 + own)));
        n = sizeof a;
        getsockname(s, (void *)&a, &n);
        sendto(l, "333", 3, 0, (void *)&a, n);
        printf(" recv %d\n", (int)recv(s, b, sizeof b, MSG_DONTWAIT));
        close(o);
        close(s);
        close(l);
    }
    int s = socket(AF_INET6, SOCK_DGRAM, 0);
    bindto(s, AF_INET6, "::ffff:0.0.0.0", 6999);
    printf("  udp6");
    row("/proc/net/udp6", 6999);
    puts("");
    close(s);
}

int main(void) {
    setbuf(stdout, NULL);
    struct ifreq r = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    ioctl(socket(AF_INET, SOCK_DGRAM, 0), SIOCSIFFLAGS, &r);
    usleep(200000);
    int port = 5000, opts[] = {0, SO_REUSEADDR, SO_REUSEPORT};
    for (int t = 0; t < 2; t++) {
        int type = t ? SOCK_DGRAM : SOCK_STREAM;
        for (int o = 0; o < 3; o++)
            for (int i = 0; i < N; i++)
                for (int j = 0; j < N; j++) {
                    int e, f, s[2];
                    port++;
                    s[0] = make(i, type, port, opts[o], &e);
                    s[1] = make(j, type, port, opts[o], &f);
                    printf("  %s %d %s, %s: %s %s", t ? "UDP" : "TCP", o, K[i].w, K[j].w, name(e), name(f));
                    // Among equals Linux hashes or takes the newest.
                    if (!o) {
                        printf(";");
                        reach(type, AF_INET, "127.0.0.1", port, s);
                        reach(type, AF_INET6, "::1", port, s);
                        reach(type, AF_INET6, "::ffff:127.0.0.1", port, s);
                    }
                    puts("");
                    close(s[0]);
                    close(s[1]);
                }
    }
    // Sending and connecting from each, and what getsockname says.
    for (int t = 0; t < 2; t++)
        for (int i = 0; i < 2 * N; i++) {
            int k = i % N, on = 1, e = 0, type = t ? SOCK_DGRAM : SOCK_STREAM, to = 4000;
            struct sockaddr_storage a;
            int l4 = make(2, type, ++to, 0, &e);
            printf("  from %s %s%s:", t ? "UDP" : "TCP", K[k].w, i < N ? "" : " unbound");
            static const char *ips[] = {"::ffff:127.0.0.1", "::1", "::", "::ffff:0.0.0.0"};
            for (int j = 0; j < 4; j++) {
                int s = socket(K[k].fam, type, 0);
                if (K[k].only)
                    setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof on);
                if (i < N) {
                    socklen_t l = at(&a, K[k].fam, K[k].ip, 0);
                    bind(s, (void *)&a, l);
                }
                socklen_t l = K[k].fam == AF_INET ? at(&a, AF_INET, "127.0.0.1", to) : at(&a, AF_INET6, ips[j], to);
                if (t)
                    printf(" send %s", name(sendto(s, "x", 1, 0, (void *)&a, l) < 0 ? errno : 0));
                printf(" connect %s", name(connect(s, (void *)&a, l) ? errno : 0));
                l = sizeof a;
                getsockname(s, (void *)&a, &l);
                char b[64];
                printf(" (%s)", inet_ntop(a.ss_family, a.ss_family == AF_INET ? (void *)&((struct sockaddr_in *)&a)->sin_addr : (void *)&((struct sockaddr_in6 *)&a)->sin6_addr, b, sizeof b));
                close(s);
            }
            puts("");
            close(l4);
        }
    for (int t = 0; t < 2; t++)
        for (int k = 2; k < N; k++) {
            int s = socket(AF_INET6, t ? SOCK_DGRAM : SOCK_STREAM, 0), on = 1;
            struct sockaddr_storage a;
            char b[64];
            setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof on);
            socklen_t l = at(&a, AF_INET6, K[k].ip, 0);
            printf("  only, bind %s: %s", K[k].w, name(bind(s, (void *)&a, l) ? errno : 0));
            on = 0;
            printf(", change %s", name(setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof on) ? errno : 0));
            printf(", bind %s", name(bind(s, (void *)&a, l) ? errno : 0));
            l = sizeof a;
            getsockname(s, (void *)&a, &l);
            printf(" (%s)\n", inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&a)->sin6_addr, b, sizeof b));
            close(s);
        }
    again();
    puts("TEST PASS families");
}
