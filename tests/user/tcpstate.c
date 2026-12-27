// TCP options that depend on the socket's state, when that has changed.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
static int one = 1, zero = 0;
static int e(long r) { return r < 0 ? -errno : (int)r; }
static int set(int s, int o, int v) { return e(setsockopt(s, 6, o, &v, 4)); }
static void show(const char *what, int s) {
    printf("  %s:", what);
    printf(" fastopen %d", set(s, 23, 5));
    printf(" connect %d", set(s, 30, 1)), set(s, 30, 0);
    printf(" cookie %d", set(s, 34, 0));
    printf(" clamp %d", set(s, 10, 0));
    printf(" seq %d", set(s, 21, 1));
    printf(" key %d\n", set(s, 38, 1));
}
int main() {
    unshare(CLONE_NEWNET);
    int l = socket(AF_INET, SOCK_STREAM, 0);
    struct ifreq q = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
    ioctl(l, SIOCSIFFLAGS, &q);
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_addr = {htonl(0x7f000001)}}, no = at;
    socklen_t n = sizeof at;
    bind(l, (void *)&at, n), listen(l, 5), getsockname(l, (void *)&at, &n);
    no.sin_port = htons(1);
    puts("case: states");
    int s = socket(AF_INET, SOCK_STREAM, 0);
    show("new", s);
    bind(s, (void *)&(struct sockaddr_in){.sin_family = AF_INET}, n), show("bound", s);
    connect(s, (void *)&at, n);
    int a = accept(l, 0, 0);
    show("connected", s);
    struct sockaddr un = {.sa_family = AF_UNSPEC};
    printf("  segment size %d", set(s, 2, 1000));
    printf(" disconnect %d", e(connect(s, &un, sizeof un)));
    puts("");
    show("disconnected", s), close(s), close(a);
    s = socket(AF_INET, SOCK_STREAM, 0), connect(s, (void *)&at, n), a = accept(l, 0, 0);
    shutdown(s, SHUT_WR), usleep(20000), show("half closed", s), show("its peer", a);
    close(a), usleep(20000), show("closed by both", s), close(s);
    s = socket(AF_INET, SOCK_STREAM, 0), connect(s, (void *)&at, n), a = accept(l, 0, 0);
    struct linger lg = {1, 0};
    setsockopt(a, 1, SO_LINGER, &lg, sizeof lg), close(a), usleep(20000), show("reset", s), close(s);
    s = socket(AF_INET, SOCK_STREAM, 0);
    printf("  refused %d\n", e(connect(s, (void *)&no, n))), show("refused", s), close(s);
    s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    printf("  later %d\n", e(connect(s, (void *)&no, n))), usleep(20000), show("refused later", s), close(s);
    show("listener", l);
    shutdown(l, SHUT_RD), show("listener shut down", l);
    printf("  no key: %d %d\n", e(setsockopt(l, 6, 33, 0, 16)), e(setsockopt(l, 6, 33, 0, 32)));
    puts("TEST PASS tcpstate");
}
