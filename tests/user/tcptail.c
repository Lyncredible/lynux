// When lost TCP segments are sent again, with Linux's defaults (tail loss
// probes, timestamps): the peer is made deaf by a socket
// filter, and what goes out on lo is seen by a packet socket.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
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
static int port;
// The nearest doubling of 200 ms (a second counts as 800).
static int nominal(double ms) {
    for (int n = 200; n <= 64000; n *= 2)
        if (ms > n * 0.7 && ms < n * 1.4)
            return n;
    return ms < 50 ? 0 : (int)ms;
}
// Until `c`, if any, is ready.
static int wire(int p, double lim, int c) {
    double t = now(), last = 0;
    while (now() - t < lim) {
        struct pollfd q[] = {{p, POLLIN, 0}, {c, POLLOUT, 0}};
        poll(q, 2, 10);
        if (!q[0].revents && q[1].revents)
            return 1;
        if (!q[0].revents)
            continue;
        static unsigned char b[70000];
        struct sockaddr_ll a;
        socklen_t n = sizeof a;
        int len = recvfrom(p, b, sizeof b, 0, (void *)&a, &n);
        if (len < 40 || a.sll_pkttype == PACKET_OUTGOING || b[9] != 6 || (b[22] << 8 | b[23]) != port)
            continue;
        double x = now();
        len = (b[2] << 8 | b[3]) - 20 - (b[32] >> 4) * 4;
        printf("  %d bytes%s after %d\n", len, b[33] & 2 ? " SYN" : b[33] & 1 ? " FIN" : "", last ? nominal(x - last) : 0);
        last = x;
    }
    return 0;
}
static void timers(int c) {
    struct tcp_info i = info(c);
    printf("  timeouts %u, backoff %u, sent again %u, total %u, rto %d\n", i.tcpi_retransmits, i.tcpi_backoff, i.tcpi_total_retrans, i.tcpi_total_rto, nominal(i.tcpi_rto / 1000.0));
}
static void drain(int p) {
    char b[10];
    while (recv(p, b, sizeof b, MSG_DONTWAIT) >= 0)
        ;
}
static const char *names[] = {"two segments", "one segment", "after 20 exchanges", "end", "heard again, and lost again", "a byte each 50 ms", "connecting", "connecting, TCP_SYNCNT 1", "connecting, TCP_SYNCNT 2"};
enum { TWO, ONE, TALKED, END, AGAIN, STEADY, SYN, SYN1, SYN2, CASES };
static void run(int k) {
    static char b[3000];
    int p = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP)), room = 1 << 20;
    setsockopt(p, SOL_SOCKET, SO_RCVBUF, &room, sizeof room);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t n = sizeof a;
    int one = 1, l = socket(AF_INET, SOCK_STREAM, 0);
    bind(l, (void *)&a, sizeof a), listen(l, 1), getsockname(l, (void *)&a, &n);
    port = ntohs(a.sin_port);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    printf("%s\n", names[k]);
    if (k >= SYN) {
        int tries = k - SYN, e = 0;
        if (tries)
            setsockopt(c, IPPROTO_TCP, TCP_SYNCNT, &tries, sizeof tries);
        deaf(l, 1);
        fcntl(c, F_SETFL, O_NONBLOCK);
        double t = now();
        connect(c, (void *)&a, sizeof a);
        int r = wire(p, 10000, c);
        printf("  %.0f s\n", (now() - t) / 1000);
        timers(c);
        n = sizeof e;
        getsockopt(c, SOL_SOCKET, SO_ERROR, &e, &n);
        printf("  ended %d, error %d\n", r, e);
        return;
    }
    connect(c, (void *)&a, sizeof a);
    int s = accept(l, 0, 0);
    if (k == TALKED)
        for (int i = 0; i < 20; i++)
            send(c, "x", 1, 0), recv(s, b, 1, 0), send(s, "x", 1, 0), recv(c, b, 1, 0);
    usleep(100000);
    printf("  rto %d\n", nominal(info(c).tcpi_rto / 1000.0));
    drain(p);
    deaf(s, 1);
    if (k == STEADY) {
        for (int i = 0; i < 40; i++)
            send(c, "x", 1, 0), usleep(50000);
        struct tcp_info i = info(c);
        printf("  the timer ends all the same: timeouts %d, backoff %d, total %d\n", i.tcpi_retransmits >= 2, i.tcpi_backoff >= 2, i.tcpi_total_rto >= 2);
        deaf(s, 0);
        int got = 0;
        for (struct pollfd q = {s, POLLIN, 0}; got < 40 && poll(&q, 1, 5000) == 1;)
            got += recv(s, b, sizeof b, 0);
        printf("  all heard: %d\n", got);
        return;
    }
    if (k == END)
        shutdown(c, SHUT_WR);
    else
        send(c, b, 100, 0);
    if (k == TWO)
        send(c, b, 200, 0);
    wire(p, k == TWO ? 120 : 3700, -1);
    timers(c);
    if (k == TWO) // then both or the first go again
        return;
    deaf(s, 0);
    printf("  heard again: %zd\n", recv(s, b, sizeof b, 0));
    usleep(100000);
    timers(c);
    if (k == AGAIN) {
        send(c, b, 10, 0), usleep(100000);
        timers(c);
        drain(p), deaf(s, 1);
        send(c, b, 50, 0);
        wire(p, 1000, -1);
        timers(c);
    }
}
int main(void) {
    int p[CASES][2];
    setvbuf(stdout, 0, _IOFBF, 65536), fflush(stdout);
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
    puts("TEST PASS tcptail");
}
