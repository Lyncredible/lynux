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
    puts("TEST PASS families");
}
