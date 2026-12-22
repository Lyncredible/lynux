// An accepted TCP socket takes the listener's options as they were when
// its connection was established, not when accept runs.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static int l;
static struct sockaddr_in a;

static void set_opts(long sec, int on) {
    struct timeval tv = {sec, 0};
    struct linger lg = {on, (int)sec};
    if (setsockopt(l, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) ||
        setsockopt(l, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) ||
        setsockopt(l, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof on) ||
        setsockopt(l, SOL_SOCKET, SO_LINGER, &lg, sizeof lg) ||
        setsockopt(l, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on) ||
        setsockopt(l, SOL_SOCKET, SO_TIMESTAMP, &on, sizeof on))
        printf("setsockopt: errno %d\n", errno);
}

static int queued(void) {
    int c = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(c, (struct sockaddr *)&a, sizeof a))
        printf("connect: errno %d\n", errno);
    return c;
}

static int ready(void) {
    struct pollfd p = {.fd = l, .events = POLLIN};
    if (poll(&p, 1, 5000) != 1) {
        printf("listener not readable\n");
        return 0;
    }
    return 1;
}

static void show(const char *label, int s) {
    struct timeval rt, st;
    struct linger lg;
    int ka, nd, ts;
    socklen_t n;
    n = sizeof rt;
    getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &rt, &n);
    n = sizeof st;
    getsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &st, &n);
    n = sizeof lg;
    getsockopt(s, SOL_SOCKET, SO_LINGER, &lg, &n);
    n = sizeof ka;
    getsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &ka, &n);
    n = sizeof nd;
    getsockopt(s, IPPROTO_TCP, TCP_NODELAY, &nd, &n);
    n = sizeof ts;
    getsockopt(s, SOL_SOCKET, SO_TIMESTAMP, &ts, &n);
    printf("%s: rcvtimeo %ld sndtimeo %ld linger %d/%d keepalive %d nodelay %d timestamp %d\n", label,
           (long)rt.tv_sec, (long)st.tv_sec, lg.l_onoff, lg.l_linger, ka, nd, ts);
}

int main(void) {
    l = socket(AF_INET, SOCK_STREAM, 0);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t n = sizeof a;
    if (bind(l, (struct sockaddr *)&a, sizeof a) || listen(l, 8) || getsockname(l, (struct sockaddr *)&a, &n)) {
        printf("listen: errno %d\n", errno);
        return 1;
    }
    // Each connection is established once the listener is readable.
    set_opts(3, 1);
    int c1 = queued();
    if (!ready())
        return 1;
    set_opts(7, 0);
    show("listener", l);
    int s1 = accept(l, 0, 0);
    show("first", s1);
    int c2 = queued();
    if (!ready())
        return 1;
    // Changed after this connection was established: it keeps the old
    // values.
    set_opts(9, 1);
    int s2 = accept(l, 0, 0);
    show("second", s2);
    int c3 = queued();
    if (!ready())
        return 1;
    int s3 = accept(l, 0, 0);
    show("third", s3);
    if (s1 < 0 || s2 < 0 || s3 < 0)
        printf("accept: errno %d\n", errno);
    close(c1), close(c2), close(c3), close(s1), close(s2), close(s3), close(l);
    printf("TEST PASS acceptsnap\n");
    return 0;
}
