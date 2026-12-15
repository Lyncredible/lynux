// Socket options of TCP and UDP sockets: Linux defaults, set/get round
// trips and validation.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <net/if.h>
#include <sys/ioctl.h>
struct o { const char *n; int lvl, opt; };
#define O(l, x) {#x, l, x}
static struct o opts[] = {
    O(SOL_SOCKET, SO_TYPE), O(SOL_SOCKET, SO_PROTOCOL), O(SOL_SOCKET, SO_DOMAIN), O(SOL_SOCKET, SO_ACCEPTCONN),
    O(SOL_SOCKET, SO_REUSEADDR), O(SOL_SOCKET, SO_REUSEPORT), O(SOL_SOCKET, SO_KEEPALIVE), O(SOL_SOCKET, SO_OOBINLINE),
    O(SOL_SOCKET, SO_DONTROUTE), O(SOL_SOCKET, SO_BROADCAST), O(SOL_SOCKET, SO_RCVLOWAT), O(SOL_SOCKET, SO_SNDLOWAT),
    O(SOL_SOCKET, SO_PRIORITY), O(SOL_SOCKET, SO_MARK), O(SOL_SOCKET, SO_TIMESTAMP), O(SOL_SOCKET, SO_PASSCRED),
    O(SOL_SOCKET, SO_ZEROCOPY), O(SOL_SOCKET, SO_INCOMING_CPU), O(SOL_SOCKET, SO_BUSY_POLL),
    O(IPPROTO_TCP, TCP_NODELAY), O(IPPROTO_TCP, TCP_MAXSEG), O(IPPROTO_TCP, TCP_CORK), O(IPPROTO_TCP, TCP_KEEPIDLE),
    O(IPPROTO_TCP, TCP_KEEPINTVL), O(IPPROTO_TCP, TCP_KEEPCNT), O(IPPROTO_TCP, TCP_SYNCNT), O(IPPROTO_TCP, TCP_LINGER2),
    O(IPPROTO_TCP, TCP_DEFER_ACCEPT), O(IPPROTO_TCP, TCP_WINDOW_CLAMP), O(IPPROTO_TCP, TCP_QUICKACK),
    O(IPPROTO_TCP, TCP_USER_TIMEOUT), O(IPPROTO_TCP, TCP_NOTSENT_LOWAT), O(IPPROTO_TCP, TCP_FASTOPEN),
    O(IPPROTO_TCP, TCP_THIN_LINEAR_TIMEOUTS), O(IPPROTO_TCP, TCP_TX_DELAY),
    O(IPPROTO_IP, IP_TOS), O(IPPROTO_IP, IP_TTL), O(IPPROTO_IP, IP_MTU_DISCOVER), O(IPPROTO_IP, IP_MTU),
    O(IPPROTO_IP, IP_RECVERR), O(IPPROTO_IP, IP_FREEBIND), O(IPPROTO_IP, IP_TRANSPARENT), O(IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT),
};
static void dump(const char *tag, int s) {
    for (unsigned i = 0; i < sizeof opts / sizeof *opts; i++) {
        int v = -999;
        socklen_t l = sizeof v;
        int r = getsockopt(s, opts[i].lvl, opts[i].opt, &v, &l);
        // Values that come from the connection's TCP state.
        if (r == 0 && !strcmp(tag, "conn") && (opts[i].opt == TCP_MAXSEG || opts[i].opt == TCP_WINDOW_CLAMP) &&
            opts[i].lvl == IPPROTO_TCP)
            printf("%s %s: sane %d\n", tag, opts[i].n, v >= 536 && v <= 1 << 30);
        else if (r < 0)
            printf("%s %s: %s\n", tag, opts[i].n, strerrorname_np(errno));
        else
            printf("%s %s: %d (len %u)\n", tag, opts[i].n, v, l);
    }
    char cc[32] = {0};
    socklen_t l = sizeof cc;
    int r = getsockopt(s, IPPROTO_TCP, TCP_CONGESTION, cc, &l);
    printf("%s TCP_CONGESTION: %s %s\n", tag, r < 0 ? strerrorname_np(errno) : "ok", r < 0 ? "" : cc);
    struct linger lg = {9, 9};
    l = sizeof lg;
    getsockopt(s, SOL_SOCKET, SO_LINGER, &lg, &l);
    printf("%s SO_LINGER: %d %d len %u\n", tag, lg.l_onoff, lg.l_linger, l);
}
static void seti(int s, const char *n, int lvl, int opt, int v) {
    int r = setsockopt(s, lvl, opt, &v, sizeof v);
    int g = -999;
    socklen_t l = sizeof g;
    getsockopt(s, lvl, opt, &g, &l);
    printf("set %s %d: %s, now %d\n", n, v, r < 0 ? strerrorname_np(errno) : "ok", g);
}
#define SETI(s, l, o, v) seti(s, #o, l, o, v)
int main() {
    setvbuf(stdout, 0, _IONBF, 0);
    int s0 = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    ioctl(s0, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    ioctl(s0, SIOCSIFFLAGS, &ifr);
    int f = socket(AF_INET, SOCK_STREAM, 0);
    dump("fresh", f);
    int l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {AF_INET, htons(45002), {htonl(INADDR_LOOPBACK)}};
    bind(l, (void *)&a, sizeof a);
    listen(l, 1);
    dump("listen", l);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)&a, sizeof a);
    int acc = accept(l, NULL, NULL);
    dump("conn", c);
    int t = socket(AF_INET, SOCK_STREAM, 0);
    SETI(t, IPPROTO_TCP, TCP_KEEPIDLE, 30);
    SETI(t, IPPROTO_TCP, TCP_KEEPIDLE, 0);
    SETI(t, IPPROTO_TCP, TCP_KEEPIDLE, 32768);
    SETI(t, IPPROTO_TCP, TCP_KEEPINTVL, 5);
    SETI(t, IPPROTO_TCP, TCP_KEEPCNT, 127);
    SETI(t, IPPROTO_TCP, TCP_KEEPCNT, 128);
    SETI(t, IPPROTO_TCP, TCP_SYNCNT, 2);
    SETI(t, IPPROTO_TCP, TCP_SYNCNT, 128);
    SETI(t, IPPROTO_TCP, TCP_MAXSEG, 1000);
    SETI(t, IPPROTO_TCP, TCP_MAXSEG, 10);
    SETI(t, IPPROTO_TCP, TCP_QUICKACK, 0);
    SETI(t, IPPROTO_TCP, TCP_USER_TIMEOUT, 5000);
    SETI(t, IPPROTO_TCP, TCP_USER_TIMEOUT, -1);
    SETI(t, IPPROTO_TCP, TCP_DEFER_ACCEPT, 5);
    SETI(t, IPPROTO_TCP, TCP_CORK, 7);
    SETI(t, IPPROTO_TCP, TCP_LINGER2, 30);
    SETI(t, IPPROTO_TCP, TCP_NOTSENT_LOWAT, 4096);
    SETI(t, IPPROTO_TCP, TCP_WINDOW_CLAMP, 100);
    SETI(t, SOL_SOCKET, SO_KEEPALIVE, 5);
    {
        // Negative: INT_MAX capped to half tcp_rmem's maximum (memory-sized).
        int v = -5, g = 0;
        socklen_t gl = sizeof g;
        int r = setsockopt(t, SOL_SOCKET, SO_RCVLOWAT, &v, sizeof v);
        getsockopt(t, SOL_SOCKET, SO_RCVLOWAT, &g, &gl);
        printf("set SO_RCVLOWAT -5: %s, now large %d\n", r < 0 ? strerrorname_np(errno) : "ok", g >= 1 << 20);
    }
    SETI(t, SOL_SOCKET, SO_RCVLOWAT, 100);
    SETI(t, SOL_SOCKET, SO_SNDLOWAT, 100);
    SETI(t, SOL_SOCKET, SO_PRIORITY, 6);
    SETI(t, SOL_SOCKET, SO_OOBINLINE, 1);
    SETI(t, SOL_SOCKET, SO_BROADCAST, 1);
    SETI(t, SOL_SOCKET, SO_TIMESTAMP, 1);
    SETI(t, IPPROTO_IP, IP_TTL, 0);
    SETI(t, IPPROTO_IP, IP_TTL, 200);
    SETI(t, IPPROTO_IP, IP_TTL, -1);
    SETI(t, IPPROTO_IP, IP_TOS, 0x10);
    SETI(t, IPPROTO_IP, IP_MTU_DISCOVER, 2);
    SETI(t, IPPROTO_IP, IP_MTU_DISCOVER, 9);
    SETI(t, IPPROTO_IP, IP_FREEBIND, 1);
    SETI(t, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, 1);
    struct linger lg = {1, 5}, lg2 = {0, 0};
    socklen_t ll = sizeof lg2;
    printf("set SO_LINGER: %d\n", setsockopt(t, SOL_SOCKET, SO_LINGER, &lg, sizeof lg));
    getsockopt(t, SOL_SOCKET, SO_LINGER, &lg2, &ll);
    printf("SO_LINGER now %d %d\n", lg2.l_onoff, lg2.l_linger);
    printf("set SO_LINGER short: %s\n", setsockopt(t, SOL_SOCKET, SO_LINGER, &lg, 4) < 0 ? strerrorname_np(errno) : "ok");
    char cc[32];
    for (int i = 0; i < 3; i++) {
        const char *n = i == 0 ? "reno" : i == 1 ? "nosuch" : "cubic";
        int r = setsockopt(t, IPPROTO_TCP, TCP_CONGESTION, n, strlen(n));
        memset(cc, 0, sizeof cc);
        socklen_t cl = sizeof cc;
        getsockopt(t, IPPROTO_TCP, TCP_CONGESTION, cc, &cl);
        printf("set TCP_CONGESTION %s: %s, now %s len %u\n", n, r < 0 ? strerrorname_np(errno) : "ok", cc, cl);
    }
    int sm = 0;
    socklen_t sl = 2;
    printf("short getsockopt: %s\n", getsockopt(t, IPPROTO_TCP, TCP_KEEPCNT, &sm, &sl) < 0 ? strerrorname_np(errno) : "ok");
    printf("short getsockopt len %u\n", sl);
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    dump("udp", u);
    SETI(u, IPPROTO_TCP, TCP_NODELAY, 1);
    printf("TEST PASS tcpopts\n");
}
