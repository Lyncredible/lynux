// SO_KEEPALIVE: when probes start, how often they go out, and when a peer that
// doesn't answer them is given up (TCP_KEEPIDLE, KEEPINTVL, KEEPCNT,
// TCP_USER_TIMEOUT). The peer is made deaf by a socket filter.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/filter.h>
#include <linux/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
static void opt(int s, int l, int n, int v) {
    if (setsockopt(s, l, n, &v, sizeof v))
        printf("[option %d: errno %d] ", n, errno);
}
static void deaf(int s, int on) {
    struct sock_filter none = BPF_STMT(BPF_RET | BPF_K, 0);
    struct sock_fprog f = {1, &none};
    setsockopt(s, SOL_SOCKET, on ? SO_ATTACH_FILTER : SO_DETACH_FILTER, &f, sizeof f);
}
static struct tcp_info info(int c) {
    struct tcp_info i = {0};
    socklen_t n = sizeof i;
    getsockopt(c, IPPROTO_TCP, TCP_INFO, &i, &n);
    return i;
}
static void keep(int, int, int, int);
static void pair(int *c, int *s, int kept) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t n = sizeof a;
    int l = socket(AF_INET, SOCK_STREAM, 0);
    bind(l, (void *)&a, sizeof a), (kept ? keep(l, 1, 1, 2) : (void)0), listen(l, 1), getsockname(l, (void *)&a, &n);
    *c = socket(AF_INET, SOCK_STREAM, 0);
    connect(*c, (void *)&a, sizeof a);
    *s = accept(l, 0, 0);
    close(l);
}
static void keep(int c, int idle, int intvl, int cnt) {
    opt(c, IPPROTO_TCP, TCP_KEEPIDLE, idle);
    opt(c, IPPROTO_TCP, TCP_KEEPINTVL, intvl);
    opt(c, IPPROTO_TCP, TCP_KEEPCNT, cnt);
    opt(c, SOL_SOCKET, SO_KEEPALIVE, 1);
}
// Wait up to `lim` seconds for the end, telling when probes go out.
static void watch(int c, double t, double lim) {
    unsigned last = 0;
    struct pollfd p = {c, 0, 0};
    while (now() - t < lim) {
        if (poll(&p, 1, 10))
            break;
        unsigned n = info(c).tcpi_probes;
        if (n != last) // not one whose answer is on its way
            usleep(20000), n = info(c).tcpi_probes;
        if (n != last)
            printf(" %u at %.0f,", n, now() - t);
        last = n;
    }
    int e = 0;
    socklen_t n = sizeof e;
    getsockopt(c, SOL_SOCKET, SO_ERROR, &e, &n);
    printf(" %s at %.0f: events %x error %d state %d\n", p.revents ? "ended" : "alive", now() - t, p.revents, e, info(c).tcpi_state);
}
enum { PLAIN, ONCE, HEARS, LATER, USER1, USER5, DATA, OFF, DEAFEN, AGAIN, SHUT, TWO, LONGER, SHORTER, FEWER, ENDED, LISTENER, CASES };
static const char *names[] = {"deaf, 1 1 2", "deaf, 1 2 1", "hears, 1 1 2", "set after 2 s idle", "user timeout 1500", "user timeout 4500",
                              "data waiting", "turned off", "deaf after 2 s", "hears again", "half closed", "deaf, 2 1 3",
                              "idle raised to 4 at 1.5 s", "idle lowered to 1 at 1.5 s", "count lowered to 1 at 2.5 s", "peer closed its side", "from the listener"};
static void run(int k) {
    int c, s;
    pair(&c, &s, k == LISTENER);
    if (k == LISTENER) {
        int x = c;
        c = s, s = x;
    }
    double t = now();
    printf("%s:", names[k]);
    if (k == ENDED)
        shutdown(s, SHUT_WR), usleep(100000);
    if (k != HEARS && k != DEAFEN)
        deaf(s, 1);
    if (k == USER1 || k == USER5)
        opt(c, IPPROTO_TCP, TCP_USER_TIMEOUT, k == USER1 ? 1500 : 4500);
    if (k == LATER)
        usleep(2000000);
    if (k == SHUT)
        deaf(s, 0), shutdown(c, SHUT_WR), usleep(100000), deaf(s, 1);
    if (k != LISTENER)
        keep(c, k == TWO || k == SHORTER ? 2 : 1, k == ONCE ? 2 : 1, k == ONCE ? 1 : k == TWO ? 3 : k == FEWER || k == AGAIN ? 5 : 2);
    if (k == DATA)
        send(c, "x", 1, 0);
    if (k == OFF)
        usleep(1500000), opt(c, SOL_SOCKET, SO_KEEPALIVE, 0);
    if (k == DEAFEN)
        usleep(2500000), deaf(s, 1);
    if (k == AGAIN)
        usleep(2500000), deaf(s, 0);
    if (k == LONGER || k == SHORTER)
        usleep(1500000), opt(c, IPPROTO_TCP, TCP_KEEPIDLE, k == LONGER ? 4 : 1);
    if (k == FEWER)
        usleep(2500000), opt(c, IPPROTO_TCP, TCP_KEEPCNT, 1);
    watch(c, t, 8);
    // The peer was told.
    deaf(s, 0);
    char b;
    ssize_t n = recv(s, &b, 1, MSG_DONTWAIT);
    printf("  peer: %zd %d, state %d\n", n, n < 0 ? errno : 0, info(s).tcpi_state);
}
int main(void) {
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, 0, _IOFBF, 65536);
    int p[CASES][2];
    for (int k = 0; k < CASES; k++) {
        pipe(p[k]);
        if (!fork()) {
            dup2(p[k][1], 1);
            run(k);
            fflush(stdout);
            _exit(0);
        }
        close(p[k][1]);
    }
    for (int k = 0; k < CASES; k++) {
        char b[2000];
        for (ssize_t n; (n = read(p[k][0], b, sizeof b)) > 0;)
            fwrite(b, 1, n, stdout);
    }
    while (wait(0) > 0)
        ;
    puts("TEST PASS keepcnt");
}
