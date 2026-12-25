// TCP_USER_TIMEOUT, as Linux 7.0: the default 0, a negative value EINVAL;
// with a timeout, a connection whose peer stops reading (zero window) is
// given up about that long after the window closed: poll reports
// POLLIN|POLLERR|POLLHUP, SO_ERROR ETIMEDOUT, a write EPIPE; the peer
// reads the data, then ECONNRESET. Also when set after the window closed.
// Without a timeout the connection stays. Durations in coarse buckets.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
static int pair(int *srv, int ut) {
    int l = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    bind(l, (void *)&a, sizeof a);
    listen(l, 1);
    socklen_t al = sizeof a;
    getsockname(l, (void *)&a, &al);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    if (ut >= 0) setsockopt(c, IPPROTO_TCP, TCP_USER_TIMEOUT, &ut, sizeof ut);
    connect(c, (void *)&a, sizeof a);
    *srv = accept(l, 0, 0);
    close(l);
    return c;
}
// Until both sides' buffers are full.
static void fill(int c) {
    char b[65536] = {0};
    for (;;) {
        long n = 0;
        while (send(c, b, sizeof b, MSG_DONTWAIT) > 0) n++;
        usleep(50000);
        if (send(c, b, sizeof b, MSG_DONTWAIT) <= 0 && n == 0) break;
    }
}
static const char *bucket(double d) {
    return d < 0.3 ? "<0.3s" : d < 1 ? "0.3-1s" : d < 3 ? "1-3s" : d < 8 ? "3-8s" : ">8s";
}
static void watch(const char *what, int c, int s, double lim, int dead) {
    double t = now();
    struct pollfd p = {c, POLLIN, 0};
    int r = poll(&p, 1, lim * 1000);
    double d = now() - t;
    int e = 0;
    socklen_t el = sizeof e;
    getsockopt(c, SOL_SOCKET, SO_ERROR, &e, &el);
    printf("%s: poll %d revents %x after %s, SO_ERROR %d", what, r, p.revents, bucket(d), e);
    if (dead) {
        errno = 0;
        ssize_t n = send(c, "x", 1, MSG_DONTWAIT);
        printf(", write %zd errno %d", n, errno);
        // The peer: the data, then the reset.
        char b[65536];
        long got = 0;
        ssize_t k;
        while ((k = recv(s, b, sizeof b, MSG_DONTWAIT)) > 0) got += k;
        printf(", peer read data %d then %zd errno %d", got > 0, k, errno);
    }
    printf("\n");
}
int main(void) {
    signal(SIGPIPE, SIG_IGN);
    int s, c, v;
    socklen_t vl = sizeof v;
    c = pair(&s, -1);
    getsockopt(c, IPPROTO_TCP, TCP_USER_TIMEOUT, &v, &vl);
    printf("default %d\n", v);
    v = -1;
    int r = setsockopt(c, IPPROTO_TCP, TCP_USER_TIMEOUT, &v, sizeof v);
    printf("negative %d errno %d\n", r, errno);
    v = 1234;
    setsockopt(c, IPPROTO_TCP, TCP_USER_TIMEOUT, &v, sizeof v);
    getsockopt(c, IPPROTO_TCP, TCP_USER_TIMEOUT, &v, &vl);
    printf("set %d\n", v);
    close(c);
    close(s);
    c = pair(&s, 500);
    fill(c);
    watch("zero window, 500ms", c, s, 10, 1);
    close(c);
    close(s);
    c = pair(&s, 2000);
    fill(c);
    watch("zero window, 2000ms", c, s, 10, 1);
    close(c);
    close(s);
    // Longer than a probe interval: answered probes don't restart it.
    c = pair(&s, 3500);
    fill(c);
    watch("zero window, 3500ms", c, s, 15, 1);
    close(c);
    close(s);
    // Set after the window closed.
    c = pair(&s, -1);
    fill(c);
    v = 500;
    setsockopt(c, IPPROTO_TCP, TCP_USER_TIMEOUT, &v, sizeof v);
    watch("zero window, 500ms set later", c, s, 10, 1);
    close(c);
    close(s);
    c = pair(&s, 0);
    fill(c);
    watch("zero window, none", c, s, 3, 0);
    close(c);
    close(s);
    printf("TEST PASS tcpusertimeout\n");
    return 0;
}
