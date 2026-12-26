// Data unread when both sides have closed, read after the TIME-WAIT is over.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <pthread.h>
#include <stdlib.h>
#include <netinet/tcp.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
static void pair(int *a, int *b) {
    struct sockaddr_in s = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t n = sizeof s;
    int l = socket(AF_INET, SOCK_STREAM, 0);
    bind(l, (void *)&s, n), listen(l, 1), getsockname(l, (void *)&s, &n);
    *a = socket(AF_INET, SOCK_STREAM, 0), connect(*a, (void *)&s, n), *b = accept(l, 0, 0), close(l);
}
static void look(const char *when, int a) {
    char b[200];
    int q = -1, e = 0;
    socklen_t n = sizeof e;
    struct pollfd p = {a, POLLIN | POLLOUT | POLLRDHUP};
    ioctl(a, FIONREAD, &q), poll(&p, 1, 0), getsockopt(a, SOL_SOCKET, SO_ERROR, &e, &n);
    int k = recv(a, b, sizeof b, MSG_PEEK | MSG_DONTWAIT);
    printf("  %s: queued %d, events %x, error %d, peek %d %s", when, q, p.revents, e, k, k < 0 ? strerror(errno) : "");
    struct tcp_info i;
    struct sockaddr_in s;
    n = sizeof i, getsockopt(a, IPPROTO_TCP, TCP_INFO, &i, &n), n = sizeof s;
    printf(", state %d, its peer %d, the mark %d\n", i.tcpi_state, getpeername(a, (void *)&s, &n) ? -errno : 0, sockatmark(a));
}
// What /proc/net/tcp has of a connection between the ports.
static void row(int from, int to) {
    char l[300], w[32];
    FILE *f = fopen("/proc/net/tcp", "r");
    sprintf(w, ":%04X 0100007F:%04X ", from, to), printf(" ");
    while (fgets(l, sizeof l, f))
        if (strstr(l, w))
            l[52] = 0, printf(" %s", strstr(l, w) + strlen(w));
    fclose(f), puts("");
}
static int port(int s, int peer) {
    struct sockaddr_in a;
    socklen_t n = sizeof a;
    (peer ? getpeername : getsockname)(s, (void *)&a, &n);
    return ntohs(a.sin_port);
}
static void *waits(void *p) {
    char b[200];
    int n = recv(*(int *)p, b, sizeof b, MSG_WAITALL);
    printf("  a reader that waits for more: %d\n", n);
    return p;
}
static void more(void) {
    int a, b, x, y;
    char buf[200] = "";
    pthread_t t;
    puts("case: a reader waits"), pair(&a, &b), shutdown(a, SHUT_WR), pthread_create(&t, 0, waits, &a), usleep(50000);
    write(b, buf, 100), usleep(50000), close(b), pthread_join(t, 0), look("then", a), close(a);
    puts("case: urgent data"), pair(&a, &b), shutdown(a, SHUT_WR), write(b, buf, 10), send(b, "u", 1, MSG_OOB), write(b, buf, 10), close(b), usleep(300000);
    x = recv(a, buf, 100, MSG_OOB), y = read(a, buf, 100), printf("  urgent %d, read %d", x, y), printf(", mark %d", sockatmark(a)), printf(", read %d\n", (int)read(a, buf, 100)), close(a);
    puts("case: in /proc/net/tcp"), pair(&a, &b), x = port(a, 0), y = port(a, 1), shutdown(a, SHUT_WR), write(b, buf, 100), close(b), usleep(300000), row(x, y), look("open", a), close(a), row(x, y), row(y, x);
    puts("case: shut down after"), pair(&a, &b), shutdown(a, SHUT_WR), write(b, buf, 100), close(b), usleep(300000);
    x = shutdown(a, SHUT_RD) ? -errno : 0, y = shutdown(a, SHUT_WR) ? -errno : 0, printf("  %d %d, read %d\n", x, y, (int)read(a, buf, 200));
    x = send(a, buf, 1, MSG_NOSIGNAL) < 0 ? -errno : 0, printf("  send %d\n", x), close(a);
}
int main(void) {
    int a[3], b[3];
    char buf[200];
    setvbuf(stdout, 0, _IOLBF, 0);
    for (int k = 0; k < 3; k++) {
        pair(&a[k], &b[k]);
        // 0: this side closes first (TIME-WAIT); 1: the other; 2: this one, read in part.
        if (k != 1) shutdown(a[k], SHUT_WR);
        write(b[k], memset(buf, 'x', 100), 100), close(b[k]);
        if (k == 1) usleep(100000), shutdown(a[k], SHUT_WR);
    }
    usleep(200000);
    read(a[2], buf, 40);
    for (int k = 0; k < 3; k++) printf("case: %d\n", k), look("soon", a[k]);
    more();
    sleep(12), puts("case: 12 s later");
    for (int k = 0; k < 3; k++) {
        look("late", a[k]);
        int n = read(a[k], buf, sizeof buf), e = errno, m = read(a[k], buf, sizeof buf);
        printf("  reads %d %s, then %d\n", n, n < 0 ? strerror(e) : "", m);
    }
    puts("TEST PASS tcpunread");
}
