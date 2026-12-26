// Urgent data over TCP: MSG_OOB, SO_OOBINLINE, SIOCATMARK, SIGURG, poll.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

static volatile int urg;
static void on_urg(int s) { urg++; }
static int c, s;
static void look(const char *when) {
    struct pollfd p = {s, POLLIN | POLLPRI | POLLRDBAND | POLLRDNORM};
    int m = -1, n = -1;
    fd_set e;
    struct timeval t = {0};
    FD_ZERO(&e);
    FD_SET(s, &e);
    usleep(20000);
    poll(&p, 1, 0);
    int x = select(s + 1, 0, 0, &e, &t);
    int r = ioctl(s, SIOCATMARK, &m) ? -errno : 0;
    ioctl(s, FIONREAD, &n);
    printf("  %s: poll %x, select %d, at mark %d %d, queued %d, signals %d\n", when, p.revents, x, r, m, n, urg);
}
static void rd(int len, int flags, const char *how) {
    char b[100] = {0};
    int n = recv(s, b, len, flags | MSG_DONTWAIT);
    if (n < 0)
        printf("  read %s: %d\n", how, -errno);
    else
        printf("  read %s: %d '%s'\n", how, n, b);
}
static void msg(int flags, const char *how) {
    char b[100] = {0};
    struct iovec v = {b, 50};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1};
    int n = recvmsg(s, &m, flags | MSG_DONTWAIT);
    printf("  recvmsg %s: %d '%s' flags %x\n", how, n < 0 ? -errno : n, b, n < 0 ? 0 : m.msg_flags);
}
static void tx(const char *d, int flags) {
    int n = send(c, d, strlen(d), flags);
    printf("  send '%s'%s: %d\n", d, flags & MSG_OOB ? " urgent" : "", n < 0 ? -errno : n);
}
static void pair(const char *name) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t n = sizeof a;
    if (c)
        close(c), close(s);
    int l = socket(AF_INET, SOCK_STREAM, 0);
    bind(l, (void *)&a, n), listen(l, 1), getsockname(l, (void *)&a, &n);
    c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)&a, n), s = accept(l, 0, 0), close(l);
    fcntl(s, F_SETOWN, getpid()), urg = 0;
    printf("case: %s\n", name);
}
static void inl(int on) {
    setsockopt(s, SOL_SOCKET, SO_OOBINLINE, &on, sizeof on);
}
int main(void) {
    signal(SIGURG, on_urg);
    pair("none");
    look("idle"), rd(10, MSG_OOB, "urgent"), msg(MSG_OOB, "urgent");
    pair("one between others");
    tx("abc", 0), tx("X", MSG_OOB), tx("def", 0), look("sent");
    rd(10, MSG_OOB | MSG_PEEK, "urgent, peeking"), rd(10, MSG_OOB, "urgent"), rd(10, MSG_OOB, "urgent again");
    look("taken"), rd(10, 0, "plain"), look("before the mark"), rd(10, 0, "plain"), look("after");
    rd(10, MSG_OOB, "urgent");
    pair("the last of several");
    tx("abcX", MSG_OOB), look("sent"), msg(MSG_OOB, "urgent"), rd(2, 0, "2"), look("on the way"), rd(10, 0, "plain"), look("at it"), rd(10, 0, "plain"), tx("yz", 0), look("more"), rd(10, 0, "plain"), look("after");
    pair("not taken");
    tx("abcX", MSG_OOB), tx("def", 0), look("sent"), rd(10, 0, "plain"), look("at it"), rd(10, 0, "plain"), look("after"), rd(10, MSG_OOB, "urgent");
    pair("inline");
    inl(1), tx("abcX", MSG_OOB), tx("def", 0), look("sent"), rd(10, MSG_OOB, "urgent"), rd(10, 0, "plain"), look("at it"), rd(10, 0, "plain"), look("after");
    pair("inline later");
    tx("abcX", MSG_OOB), tx("def", 0), look("sent"), inl(1), look("set"), rd(10, 0, "plain"), rd(10, 0, "plain");
    pair("taken, then inline");
    tx("abcX", MSG_OOB), tx("def", 0), look("sent"), rd(10, MSG_OOB, "urgent"), inl(1), look("set"), rd(10, 0, "plain"), rd(10, 0, "plain");
    pair("twice");
    tx("abX", MSG_OOB), look("one"), tx("cdY", MSG_OOB), look("two"), rd(10, MSG_OOB, "urgent"), rd(10, 0, "plain"), look("at it"), rd(10, 0, "plain");
    pair("twice, the first read");
    tx("abX", MSG_OOB), look("one"), rd(10, MSG_OOB, "urgent"), rd(10, 0, "plain"), tx("cdY", MSG_OOB), look("two"), rd(10, MSG_OOB, "urgent"), rd(10, 0, "plain"), look("at it");
    pair("twice, at the first");
    tx("X", MSG_OOB), look("one"), tx("Y", MSG_OOB), look("two"), rd(10, MSG_OOB, "urgent"), rd(10, 0, "plain"), look("after");
    pair("peeking");
    tx("abcX", MSG_OOB), tx("def", 0), look("sent"), rd(10, MSG_PEEK, "peeking"), rd(10, 0, "plain"), rd(10, MSG_PEEK, "peeking"), rd(10, 0, "plain");
    pair("waiting for all");
    tx("abcX", MSG_OOB), tx("def", 0), look("sent"), rd(6, MSG_WAITALL, "all"), rd(6, MSG_WAITALL, "all");
    pair("alone");
    tx("X", MSG_OOB), look("sent"), rd(10, 0, "plain"), rd(10, MSG_OOB, "urgent"), look("taken"), rd(10, 0, "plain");
    pair("then closed");
    tx("abX", MSG_OOB), shutdown(c, SHUT_WR), look("sent"), rd(10, 0, "plain"), look("at it"), rd(10, 0, "plain"), rd(10, MSG_OOB, "urgent"), rd(10, 0, "plain"), look("end"), rd(10, MSG_OOB, "urgent");
    pair("taken, then closed");
    tx("abX", MSG_OOB), shutdown(c, SHUT_WR), look("sent"), rd(10, MSG_OOB, "urgent"), rd(10, 0, "plain"), look("at it"), rd(10, MSG_PEEK, "peeking"), rd(10, 0, "plain"), look("end");
    pair("nothing");
    tx("", MSG_OOB), look("sent");
    pair("truncated");
    tx("aX", MSG_OOB), look("sent"), msg(MSG_OOB | MSG_TRUNC, "urgent, MSG_TRUNC"), rd(0, MSG_OOB, "urgent, no room");
    pair("while data is unacknowledged");
    for (int k = 0; k < 3; k++)
        tx("a", 0);
    tx("X", MSG_OOB), look("sent"), rd(10, 0, "plain");
    pair("epoll");
    int e = epoll_create1(0);
    struct epoll_event v = {.events = EPOLLPRI | EPOLLET};
    epoll_ctl(e, EPOLL_CTL_ADD, s, &v);
    tx("aX", MSG_OOB), usleep(20000);
    int n = epoll_wait(e, &v, 1, 0);
    printf("  events %d %x\n", n, n > 0 ? v.events : 0);
    tx("bY", MSG_OOB), usleep(20000), v.events = 0, n = epoll_wait(e, &v, 1, 0);
    printf("  events %d %x\n", n, n > 0 ? v.events : 0);
    puts("TEST PASS tcpurg");
}
