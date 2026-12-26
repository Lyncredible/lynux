// The TCP settings of /proc/sys/net/ipv4 at work: what options read by default,
// and when segments go again and connections end. Each in a network namespace of
// its own.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/tcp.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}
static void set(const char *name, const char *v) {
    char p[100];
    snprintf(p, sizeof p, "/proc/sys/net/ipv4/tcp_%s", name);
    int f = open(p, O_WRONLY);
    int r = write(f, v, strlen(v));
    printf(" %s=%s%s", name, v, r < 0 ? " (failed)" : "");
    close(f);
}
static void deaf(int s, int on) {
    struct sock_filter none = BPF_STMT(BPF_RET | BPF_K, 0);
    struct sock_fprog f = {1, &none};
    setsockopt(s, SOL_SOCKET, on ? SO_ATTACH_FILTER : SO_DETACH_FILTER, &f, sizeof f);
}
static const struct { const char *name; int n; } opts[] = {
    {"KEEPIDLE", 4}, {"KEEPINTVL", 5}, {"KEEPCNT", 6}, {"SYNCNT", 7}, {"LINGER2", 8}, {"USER_TIMEOUT", 18}, {"RTO_MAX_MS", 44}, {"RTO_MIN_US", 45}, {"DELACK_MAX_US", 46},
};
static void show(int s) {
    for (int i = 0; i < 9; i++) {
        int v = -1;
        socklen_t n = sizeof v;
        int r = getsockopt(s, IPPROTO_TCP, opts[i].n, &v, &n);
        printf(" %s %d", opts[i].name, r ? -errno : v);
    }
    puts("");
}
static int nominal(double ms) {
    static const int all[] = {50, 100, 200, 400, 800, 1000, 1600, 2000, 3000, 4000};
    // Each is about twice the last: being late doesn't make it the next.
    for (int i = 9; i >= 0; i--)
        if (ms > all[i] * 0.95)
            return all[i];
    return 0;
}
// What goes to `port`, until `c` ends.
static void watch(int p, int port, int c, double lim) {
    double t = now(), last = 0;
    int ended = 0;
    printf("  sent at");
    while (now() - t < lim && ended < 2) {
        struct pollfd q[] = {{p, POLLIN, 0}, {c, 0, 0}};
        poll(q, 2, 10);
        if (!(q[0].revents & POLLIN)) {
            // Once more, for what went as it ended.
            if (q[1].revents & (POLLERR | POLLHUP))
                ended++, usleep(10000);
            continue;
        }
        unsigned char b[2000];
        struct sockaddr_ll a;
        char cb[200];
        struct iovec iov = {b, sizeof b};
        struct msghdr m = {.msg_name = &a, .msg_namelen = sizeof a, .msg_iov = &iov, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb};
        int len = recvmsg(p, &m, 0);
        if (len < 40 || a.sll_pkttype == PACKET_OUTGOING || b[9] != 6 || (b[22] << 8 | b[23]) != port)
            continue;
        // When it came, not when it is read.
        struct timespec at = {0};
        for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h))
            if (h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_TIMESTAMPNS)
                memcpy(&at, CMSG_DATA(h), sizeof at);
        double x = at.tv_sec * 1e3 + at.tv_nsec / 1e6;
        // With an interval of 0 it depends on how fast the answer is.
        if (last && !nominal(x - last))
            continue;
        printf(" %d", last ? nominal(x - last) : 0);
        last = x;
    }
    int e = 0;
    socklen_t n = sizeof e;
    getsockopt(c, SOL_SOCKET, SO_ERROR, &e, &n);
    printf("; %s at %d s, error %d\n", ended ? "ended" : "alive", (int)((now() - t) / 1000 + 0.3), e);
}
static struct sockaddr_in a;
static int listener(void) {
    socklen_t n = sizeof a;
    int l = socket(AF_INET, SOCK_STREAM, 0);
    a = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    bind(l, (void *)&a, sizeof a), listen(l, 5), getsockname(l, (void *)&a, &n);
    return l;
}
static void opt(int s, int n, int v) {
    int r = setsockopt(s, IPPROTO_TCP, n, &v, sizeof v), e = errno;
    socklen_t l = sizeof v;
    printf(" set %d: %d", v, r ? -e : 0);
    getsockopt(s, IPPROTO_TCP, n, &v, &l);
    printf(" is %d;", v);
}
// Data to a peer that hears nothing, unless the name says otherwise.
enum { READ, KEEP, KEEPLATE, SYN, SYNLIN, SYNSET, RETR, RETR8, MIN, MAX, OMAX, OMIN, KEEP0, KEEPNEG, KEEPUSER, RETRMIN, HALF, CLOSED, CLOSED0, CLOSEDLAST, BOUNDS, CASES };
static void run(int k) {
    unshare(CLONE_NEWNET);
    struct ifreq i = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
    int l, c, s, one = 1, p = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP));
    ioctl(p, SIOCSIFFLAGS, &i);
    setsockopt(p, SOL_SOCKET, SO_TIMESTAMPNS, &one, sizeof one);
    set("early_retrans", "0");
    if (k == READ || k == BOUNDS) {
        c = socket(AF_INET, SOCK_STREAM, 0);
        puts(""), printf("  before:"), show(c);
        if (k == BOUNDS) {
            printf("  RTO_MAX_MS:"), opt(c, 44, 999), opt(c, 44, 1000), opt(c, 44, 120000), opt(c, 44, 120001), opt(c, 44, 0), opt(c, 44, -1), puts("");
            printf("  RTO_MIN_US:"), opt(c, 45, 0), opt(c, 45, 1), opt(c, 45, 999), opt(c, 45, 1000), opt(c, 45, 1001), opt(c, 45, 2000), opt(c, 45, 2001), opt(c, 45, 7999), opt(c, 45, 8000), opt(c, 45, 8001), opt(c, 45, 123456), opt(c, 45, 200000), opt(c, 45, 200001), opt(c, 45, -1), puts("");
            printf("  DELACK_MAX_US:"), opt(c, 46, 0), opt(c, 46, 1), opt(c, 46, 1000), opt(c, 46, 1001), opt(c, 46, 2000), opt(c, 46, 4001), opt(c, 46, 200000), opt(c, 46, 200001), puts("");
            printf("  LINGER2:"), opt(c, 8, 0), opt(c, 8, -1), opt(c, 8, 30), opt(c, 8, 120), opt(c, 8, 121), opt(c, 8, 1000), puts("");
            return;
        }
        printf(" "), set("keepalive_time", "11"), set("keepalive_intvl", "12"), set("keepalive_probes", "13"), set("syn_retries", "4"), set("fin_timeout", "15"), set("rto_max_ms", "16000"), set("rto_min_us", "170000"), puts("");
        printf("  now:"), show(c);
        printf("  new:"), show(socket(AF_INET, SOCK_STREAM, 0));
        return;
    }
    if (k == KEEP)
        set("keepalive_time", "1"), set("keepalive_intvl", "1"), set("keepalive_probes", "2");
    if (k == KEEP0 || k == KEEPUSER)
        set("keepalive_time", "1"), set("keepalive_intvl", "0");
    if (k == KEEPNEG)
        set("keepalive_time", "1"), set("keepalive_intvl", "-1");
    if (k == RETRMIN)
        set("retries2", "1");
    if (k == CLOSED || k == CLOSED0 || k == CLOSEDLAST) // and not while the others measure theirs
        set("retries2", "3"), usleep(500000);
    if (k == HALF)
        set("retries2", "1");
    if (k == SYN)
        set("syn_retries", "1");
    if (k == SYNLIN)
        set("syn_linear_timeouts", "0"), set("syn_retries", "2");
    if (k == SYNSET)
        set("syn_retries", "1");
    // Few, so that a slow round trip changes nothing.
    if (k == RETR)
        set("retries2", "0");
    if (k == RETR8)
        set("retries2", "1");
    if (k == MIN)
        set("rto_min_us", "1000000");
    if (k == MAX)
        set("rto_max_ms", "1000");
    puts("");
    l = listener(), c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (k == SYN || k == SYNLIN || k == SYNSET) {
        deaf(l, 1);
        int two = 2;
        if (k == SYNSET)
            setsockopt(c, IPPROTO_TCP, TCP_SYNCNT, &two, sizeof two);
        connect(c, (void *)&a, sizeof a);
        watch(p, ntohs(a.sin_port), c, 9000);
        return;
    }
    if (k == HALF) { // the SYN-ACKs are lost for 4 s
        char b = 0;
        deaf(c, 1), connect(c, (void *)&a, sizeof a);
        sleep(4), deaf(c, 0);
        struct pollfd q[] = {{c, POLLOUT, 0}, {l, POLLIN, 0}};
        poll(q, 1, 10000), poll(q + 1, 1, 10000);
        s = accept(l, 0, 0), send(c, "x", 1, MSG_NOSIGNAL), recv(s, &b, 1, 0);
        printf("  opened all the same: %d %d\n", q[0].revents, b == 'x');
        return;
    }
    connect(c, (void *)&a, sizeof a), s = accept(l, 0, 0);
    if (k == OMAX)
        printf(" "), opt(c, 44, 1000), puts("");
    if (k == OMIN || k == RETRMIN)
        printf(" "), opt(c, 45, 50000), puts("");
    if (k == CLOSED || k == CLOSED0 || k == CLOSEDLAST) { // a peer that doesn't read for 10 s, or hears nothing
        static char b[65536];
        long all = 0, got = 0;
        double t;
        if (k == CLOSEDLAST) // it has closed its half
            shutdown(s, SHUT_WR);
        for (int full = 0; full < 5;) { // the window is closed, not only the buffer full
            ssize_t r = send(c, b, sizeof b, MSG_DONTWAIT);
            r > 0 ? (all += r, full = 0) : (usleep(100000), full++);
        }
        t = now(), deaf(s, k == CLOSED0);
        struct pollfd q = {c, 0, 0};
        if (k == CLOSEDLAST)
            close(c), sleep(10);
        else
            poll(&q, 1, k == CLOSED ? 10000 : 40000);
        if (k == CLOSED0) {
            // The probes before it were answered: from the next on.
            double x = (now() - t) / 1000;
            int e = 0;
            socklen_t n = sizeof e;
            getsockopt(c, SOL_SOCKET, SO_ERROR, &e, &n);
            printf("  ended: %d, error %d, within 3 to 30 s: %d\n", !!q.revents, e, x > 3 && x < 30);
            return;
        }
        if (k == CLOSED)
            printf("  after 10 s: %x\n", q.revents), close(c);
        for (ssize_t r; (r = recv(s, b, sizeof b, 0)) > 0;)
            got += r;
        printf("  all heard: %d\n", got == all);
        return;
    }
    usleep(50000);
    for (char b[2000]; recv(p, b, sizeof b, MSG_DONTWAIT) >= 0;)
        ;
    int to = 60000;
    if (k == KEEPUSER)
        setsockopt(c, IPPROTO_TCP, TCP_USER_TIMEOUT, &to, sizeof to);
    if (k == KEEP0 || k == KEEPNEG || k == KEEPUSER) { // to one that answers
        setsockopt(c, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
        if (k == KEEPNEG) { // how many probes go is Linux's secret
            struct pollfd q = {c, POLLIN, 0};
            printf("  ended: %d\n", poll(&q, 1, 3500));
            return;
        }
        watch(p, ntohs(a.sin_port), c, 3500);
        return;
    }
    if (k == KEEP || k == KEEPLATE)
        setsockopt(c, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
    if (k == KEEPLATE)
        printf(" "), set("keepalive_time", "1"), set("keepalive_intvl", "1"), set("keepalive_probes", "2"), puts("");
    deaf(s, 1);
    if (k != KEEP && k != KEEPLATE)
        send(c, "x", 1, 0);
    watch(p, ntohs(a.sin_port), c, k == RETRMIN ? 9000 : 4900);
}
int main(void) {
    int p[CASES][2];
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, 0, _IOFBF, 65536);
    for (int k = 0; k < CASES; k++) {
        pipe(p[k]);
        if (!fork()) {
            // One by one: the RTO is from how long the handshake took.
            usleep(k * 50000), dup2(p[k][1], 1), run(k), fflush(stdout), _exit(0);
        }
        close(p[k][1]);
    }
    for (int k = 0; k < CASES; k++) {
        char b[4000];
        printf("case %d:", k);
        for (ssize_t n; (n = read(p[k][0], b, sizeof b)) > 0;)
            fwrite(b, 1, n, stdout);
    }
    while (wait(0) > 0)
        ;
    puts("TEST PASS tcpsysctl");
}
