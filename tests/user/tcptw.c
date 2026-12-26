// TIME-WAIT: which end is kept in it, what may use its port meanwhile, and what
// it answers.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void set(const char *name, const char *v) {
    char p[100];
    snprintf(p, sizeof p, "/proc/sys/net/ipv4/%s", name);
    int f = open(p, O_WRONLY);
    write(f, v, strlen(v)), close(f);
}
static void rows(const char *when) {
    char l[300];
    int n[16] = {0}, tw = -1, uid = -1;
    unsigned long ino = 1;
    FILE *f = fopen("/proc/net/tcp", "r");
    fgets(l, sizeof l, f);
    while (fgets(l, sizeof l, f)) {
        unsigned st, u;
        unsigned long i;
        sscanf(l, "%*d: %*x:%*x %*x:%*x %x %*x:%*x %*x:%*x %*x %u %*u %lu", &st, &u, &i);
        n[st & 15]++;
        if (st == 6)
            uid = u, ino = i;
    }
    fclose(f);
    f = fopen("/proc/net/sockstat", "r");
    while (fgets(l, sizeof l, f))
        sscanf(l, "TCP: inuse %*d orphan %*d tw %d", &tw);
    fclose(f);
    printf("  %s:", when);
    for (int i = 1; i < 16; i++)
        if (n[i] && i != 10)
            printf(" %d in state %d", n[i], i);
    printf("; sockstat tw %d", tw);
    if (n[6])
        printf(", uid %d inode %lu", uid, ino);
    puts("");
}
static int sock(int reuse) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (reuse)
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof reuse);
    return s;
}
static int at(int s, const char *ip, int port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = inet_addr(ip)};
    return bind(s, (void *)&a, sizeof a) ? -errno : 0;
}
static int to(int s, int port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    return connect(s, (void *)&a, sizeof a) ? -errno : 0;
}
// A connection from port 6000 to `port`, closed first by one end.
static void once(int port, int server_first, int reuse, int wait) {
    char b;
    int l = sock(reuse), c = sock(reuse);
    int r = at(l, "127.0.0.1", port);
    listen(l, 5);
    int q = at(c, "127.0.0.1", 6000), k = to(c, port);
    if (r || q || k) {
        printf("  bind %d %d, connect %d\n", r, q, k);
        close(l), close(c);
        return;
    }
    int s = accept(l, 0, 0), x = server_first ? s : c, y = server_first ? c : s;
    close(x), recv(y, &b, 1, 0), close(y), close(l);
    usleep(wait);
}
static void tries(int port) {
    int s;
    printf("  port %d:", port);
    s = sock(0), printf(" bind %d", at(s, "127.0.0.1", port)), close(s);
    s = sock(0), printf(", to any %d", at(s, "0.0.0.0", port)), close(s);
    s = sock(0), printf(", to another address %d", at(s, "127.0.0.2", port)), close(s);
    s = sock(1), printf(", with SO_REUSEADDR %d", at(s, "127.0.0.1", port)), printf(" listen %d\n", listen(s, 1) ? -errno : 0), close(s);
}
static void lo_up(void) {
    unshare(CLONE_NEWNET);
    struct ifreq i = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
    ioctl(socket(AF_INET, SOCK_DGRAM, 0), SIOCSIFFLAGS, &i);
}
// Connecting again from a port in TIME-WAIT.
static void again(void) {
    int p[24][2];
    for (int k = 0; k < 24; k++) {
        int reuse = k / 8, stamps = k >> 2 & 1, bound = k >> 1 & 1, late = k & 1;
        pipe(p[k]);
        if (fork())
            continue;
        char v[2] = {'0' + reuse}, o[200];
        lo_up(), set("tcp_tw_reuse", v), set("tcp_timestamps", stamps ? "1" : "0");
        if (!bound)
            set("ip_local_port_range", "6000 6000");
        int r[2];
        for (int j = 0; j < 2; j++) {
            char b;
            int l = sock(1), c = sock(1);
            at(l, "127.0.0.1", 5000), listen(l, 5);
            if (bound)
                at(c, "127.0.0.1", 6000);
            r[j] = to(c, 5000);
            if (!r[j]) {
                int s = accept(l, 0, 0);
                close(c), recv(s, &b, 1, 0), close(s);
            }
            close(l), usleep(late ? 1600000 : 100000);
        }
        int n = sprintf(o, "  tcp_tw_reuse %d, %s stamps, port %s, %s: %d %d\n", reuse, stamps ? "with" : "no", bound ? "bound" : "picked", late ? "later" : "at once", r[0], r[1]);
        write(p[k][1], o, n), _exit(0);
    }
    for (int k = 0; k < 24; k++) {
        char o[200];
        close(p[k][1]);
        int n = read(p[k][0], o, sizeof o);
        fwrite(o, 1, n > 0 ? n : 0, stdout);
    }
    while (wait(0) > 0)
        ;
}
typedef unsigned short __attribute__((may_alias)) half;
struct seg {
    struct tcphdr h;
    unsigned char o[12];
    char d[1];
};
static int raw;
static unsigned ours, theirs, clock_;
// What the end in TIME-WAIT, port 6000, answers to a segment from 5000.
static void answer(const char *what, int off, int flags, int len, int stamp) {
    struct seg g = {0};
    int hl = 20 + (stamp ? 12 : 0);
    g.h.source = htons(5000), g.h.dest = htons(6000), g.h.doff = hl / 4;
    g.h.seq = htonl(theirs + off), g.h.window = htons(1000);
    ((unsigned char *)&g.h)[13] = flags;
    if (flags & TH_ACK)
        g.h.ack_seq = htonl(ours);
    if (stamp) {
        unsigned t = htonl(clock_ + stamp);
        memcpy(g.o, "\1\1\10\12", 4), memcpy(g.o + 4, &t, 4);
    }
    struct {
        unsigned s, d;
        unsigned short p, l;
    } ps = {htonl(INADDR_LOOPBACK), htonl(INADDR_LOOPBACK), htons(6), htons(hl + len)};
    unsigned sum = 0;
    for (int i = 0; i < 6; i++)
        sum += ((half *)&ps)[i];
    for (int i = 0; i < (hl + len + 1) / 2; i++)
        sum += ((half *)&g)[i];
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    g.h.check = ~sum;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    unsigned char b[2000];
    sendto(raw, &g, hl + len, 0, (void *)&a, sizeof a);
    printf("  %s:", what);
    struct pollfd p = {raw, POLLIN};
    while (poll(&p, 1, 100) > 0) {
        recv(raw, b, sizeof b, 0);
        struct tcphdr *h = (void *)(b + 20);
        if (ntohs(h->source) == 6000)
            printf(" flags %x seq %d ack %d%s", b[33], ntohl(h->seq) - ours, h->ack ? (int)(ntohl(h->ack_seq) - theirs) : 0, h->doff > 5 ? " stamped" : "");
    }
    puts("");
}
static void segments(int stamps) {
    lo_up(), set("tcp_timestamps", stamps ? "1" : "0");
    raw = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    once(5000, 0, 1, 50000);
    unsigned char b[2000];
    while (recv(raw, b, sizeof b, MSG_DONTWAIT) > 0) {
        struct tcphdr *h = (void *)(b + 20);
        if (ntohs(h->source) != 5000)
            continue;
        theirs = ntohl(h->seq) + h->syn + h->fin, ours = ntohl(h->ack_seq);
        unsigned char *o = b + 40, *end = b + 20 + h->doff * 4;
        while (o < end && *o && *o != 8)
            o += *o == 1 ? 1 : o[1];
        if (o < end && *o)
            memcpy(&clock_, o + 2, 4), clock_ = ntohl(clock_);
    }
    int s = stamps ? 1000 : 0;
    // The answers go to a port nobody has, which resets.
    set("tcp_rfc1337", "1");
    answer("the FIN again", -1, TH_FIN | TH_ACK, 0, s);
    answer("and again", -1, TH_FIN | TH_ACK, 0, s);
    answer("the last ACK", 0, TH_ACK, 0, s), usleep(600000);
    answer("an old ACK", -1, TH_ACK, 0, s);
    answer("another", -1, TH_ACK, 0, s);
    answer("data", 0, TH_ACK, 1, s), usleep(600000);
    answer("an old SYN", -5, TH_SYN, 0, stamps ? -5 : 0), usleep(600000);
    answer("a SYN with ACK", 5, TH_SYN | TH_ACK, 0, s);
    if (stamps)
        usleep(600000), answer("an old stamp", 0, TH_ACK, 0, -5);
    answer("a new SYN, nobody listens", 100000, TH_SYN, 0, s ? 2000 : 0);
    rows("then");
    answer("a reset elsewhere", 1, TH_RST, 0, s), rows("then");
    answer("a reset", 0, TH_RST, 0, s), rows("then");
    set("tcp_rfc1337", "0");
    answer("a reset, tcp_rfc1337 0", 0, TH_RST, 0, s), rows("then");
}
static void rows6(const char *when) {
    char l[300];
    int n[2] = {0};
    for (int i = 0; i < 2; i++) {
        FILE *f = fopen(i ? "/proc/net/tcp6" : "/proc/net/tcp", "r");
        while (fgets(l, sizeof l, f))
            n[i] += strstr(l, " 06 ") != 0;
        fclose(f);
    }
    printf("  %s: tcp %d, tcp6 %d\n", when, n[0], n[1]);
}
// An IPv6 connection, or IPv4 ones of an IPv6 socket.
static void six(int mapped) {
    char b;
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons(5000)}, m = a;
    inet_pton(AF_INET6, mapped ? "::ffff:127.0.0.1" : "::1", &a.sin6_addr), m = a, m.sin6_port = htons(6000);
    int l = socket(AF_INET6, SOCK_STREAM, 0), c = socket(AF_INET6, SOCK_STREAM, 0);
    int x = bind(l, (void *)&a, sizeof a) | listen(l, 5) | bind(c, (void *)&m, sizeof m) | connect(c, (void *)&a, sizeof a);
    int s = accept(l, 0, 0);
    shutdown(c, SHUT_WR), recv(s, &b, 1, 0), close(s), usleep(50000);
    printf("  %s: %d\n", mapped ? "mapped" : "IPv6", x), rows6("shut"), close(c), rows6("closed");
    s = socket(AF_INET6, SOCK_STREAM, 0);
    printf("  bind %d\n", bind(s, (void *)&m, sizeof m) ? -errno : 0), close(s), close(l);
}
static void more(void) {
    six(0), six(1);
    // After a socket that was shut down first.
    char b;
    int l = sock(0), c = sock(0);
    at(l, "127.0.0.1", 5001), listen(l, 5), at(c, "127.0.0.1", 6001), to(c, 5001);
    int s = accept(l, 0, 0);
    shutdown(c, SHUT_WR), recv(s, &b, 1, 0), close(s), usleep(50000), close(c), close(l), tries(6001);
    // The server goes, its connection stays.
    for (int r = 0; r < 2; r++) {
        l = sock(r), c = sock(0), at(l, "127.0.0.1", 5002 + r), listen(l, 5), to(c, 5002 + r), s = accept(l, 0, 0), close(l);
        tries(5002 + r);
        close(s), close(c);
    }
    // Two from one port to one peer.
    l = sock(0), at(l, "127.0.0.1", 5004), listen(l, 5);
    c = sock(1), s = sock(1);
    printf("  two: bind %d", at(c, "127.0.0.1", 6004)), printf(" %d", at(s, "127.0.0.1", 6004));
    printf(", connect %d", to(c, 5004)), printf(" %d\n", to(s, 5004));
    // New connections without stamps, from a port the server has in TIME-WAIT.
    lo_up(), set("tcp_timestamps", "0");
    int slow = 0;
    for (int k = 0; k < 8; k++) {
        struct timespec p, q;
        clock_gettime(CLOCK_MONOTONIC, &p), once(5005, 1, 1, 0), clock_gettime(CLOCK_MONOTONIC, &q);
        slow += (q.tv_sec - p.tv_sec) * 1000 + (q.tv_nsec - p.tv_nsec) / 1000000 > 500;
    }
    printf("  slow ones: %d\n", slow);
}
static const char *names[] = {"the client closes first", "the server closes first", "both ports again at once", "again after 1.1 s", "again, tcp_tw_reuse 0", "both at once", "shut down, not closed", "tcp_max_tw_buckets 1", "a new SYN to the server's", "after 5 s more", "the peer resets", "connecting again", "segments", "segments with stamps", "more"};
int main(void) {
    struct timespec t;
    setvbuf(stdout, 0, _IOFBF, 65536);
    // Linux takes a peer's stamp from the first second for none.
    while (clock_gettime(CLOCK_MONOTONIC, &t), t.tv_sec < 3)
        usleep(100000);
    for (int k = 0; k < 15; k++) {
        printf("case: %s\n", names[k]), fflush(stdout);
        if (fork()) {
            wait(0);
            continue;
        }
        lo_up();
        if (k == 11)
            again();
        if (k == 12 || k == 13)
            segments(k == 13);
        if (k == 14)
            more();
        if (k == 4)
            set("tcp_tw_reuse", "0");
        if (k == 7)
            set("tcp_max_tw_buckets", "1");
        if (k <= 1)
            once(5000, k, 0, 50000), rows("then"), tries(5000), tries(6000);
        if (k >= 2 && k <= 4) {
            once(5000, 0, 1, k == 2 ? 50000 : 1100000), rows("then"), once(5000, 0, 1, 50000), rows("again");
        }
        if (k == 5) {
            int l = sock(0), c = sock(0);
            at(l, "127.0.0.1", 5000), listen(l, 5), to(c, 5000);
            int s = accept(l, 0, 0);
            shutdown(c, SHUT_WR), shutdown(s, SHUT_WR);
            usleep(50000), rows("shut"), close(c), close(s), usleep(50000), rows("closed");
        }
        if (k == 6) {
            char b;
            int l = sock(0), c = sock(0);
            at(l, "127.0.0.1", 5000), listen(l, 5), at(c, "127.0.0.1", 6000), to(c, 5000);
            int s = accept(l, 0, 0);
            shutdown(c, SHUT_WR), recv(s, &b, 1, 0), close(s), usleep(50000);
            rows("shut"), printf("  reads %zd", recv(c, &b, 1, 0));
            struct sockaddr_in a;
            socklen_t n = sizeof a;
            printf(", peer %d", getpeername(c, (void *)&a, &n) ? -errno : 0);
            printf(", send %d\n", send(c, "x", 1, MSG_NOSIGNAL) < 0 ? -errno : 0);
            close(c), usleep(50000), rows("closed");
        }
        if (k == 7)
            for (int j = 0; j < 3; j++)
                once(5000 + j, 0, 1, 50000), rows("one more");
        if (k == 8) { // from the client's port, which the server still has
            once(5000, 1, 1, 50000), rows("then"), once(5000, 1, 1, 50000), rows("again");
        }
        if (k == 9)
            once(5000, 0, 0, 5050000), rows("then"), tries(6000);
        if (k == 10) {
            struct linger g = {1, 0};
            int l = sock(0), c = sock(0);
            at(l, "127.0.0.1", 5000), listen(l, 5), at(c, "127.0.0.1", 6000), to(c, 5000);
            int s = accept(l, 0, 0);
            setsockopt(s, SOL_SOCKET, SO_LINGER, &g, sizeof g), close(s), usleep(50000);
            rows("then"), close(c), close(l), tries(6000);
        }
        fflush(stdout), _exit(0);
    }
    puts("TEST PASS tcptw");
}
