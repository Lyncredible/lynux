#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
// A connection whose local address is taken away: what was received, and more.
static int c;
static void addr(const char *a, int on) {
    struct ifreq r = {0};
    struct sockaddr_in *s = (void *)&r.ifr_addr;
    strcpy(r.ifr_name, "lo:1"), s->sin_family = AF_INET, inet_pton(AF_INET, on ? a : "0.0.0.0", &s->sin_addr);
    int k = ioctl(c, SIOCSIFADDR, &r);
    printf("  address %s: %d\n", on ? "set" : "gone", k < 0 ? -errno : 0);
}
static void look(const char *w, int a) {
    struct tcp_info i;
    struct pollfd p = {a, POLLIN | POLLOUT | POLLRDHUP};
    socklen_t n = sizeof i;
    int q = -1;
    getsockopt(a, IPPROTO_TCP, TCP_INFO, &i, &n), ioctl(a, FIONREAD, &q), poll(&p, 1, 0), printf("  %s: state %d, queued %d, events %x\n", w, i.tcpi_state, q, p.revents);
}
static void io(const char *w, long n) { printf("  %s: %ld %s\n", w, n, n < 0 ? strerror(errno) : ""); }
int main(void) {
    char b[300];
    setvbuf(stdout, 0, _IOLBF, 0), alarm(40);
    unshare(CLONE_NEWNET), c = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    ioctl(c, SIOCSIFFLAGS, &r);
    for (int k = 0; k < 3; k++) {
        printf("case: %s\n", (char *[]){"the client's", "both ends'", "after both closed"}[k]);
        struct sockaddr_in s = {.sin_family = AF_INET}, f = {.sin_family = AF_INET};
        addr("10.1.2.3", 1), inet_pton(AF_INET, k == 1 ? "10.1.2.3" : "127.0.0.1", &s.sin_addr), inet_pton(AF_INET, "10.1.2.3", &f.sin_addr);
        socklen_t n = sizeof s;
        int l = socket(AF_INET, SOCK_STREAM, 0), a = socket(AF_INET, SOCK_STREAM, 0), p;
        bind(l, (void *)&s, n), listen(l, 1), getsockname(l, (void *)&s, &n), bind(a, (void *)&f, n), io("connect", connect(a, (void *)&s, n)), p = accept(l, 0, 0);
        write(p, b, 100), write(a, b, 50);
        if (k == 2) shutdown(a, SHUT_WR), usleep(50000), close(p);
        usleep(100000), look("before", a), addr("", 0), usleep(300000), look("after", a);
        io("read", recv(a, b, 60, MSG_DONTWAIT)), usleep(300000), look("later", a), io("read", recv(a, b, 60, MSG_DONTWAIT)), io("again", recv(a, b, 60, MSG_DONTWAIT));
        if (k != 2) {
            io("send", send(a, b, 10, MSG_DONTWAIT | MSG_NOSIGNAL)), io("peer sends", send(p, b, 10, MSG_DONTWAIT | MSG_NOSIGNAL)), usleep(500000), look("sent", a), look("peer", p);
            addr("10.1.2.3", 1), sleep(3), look("back", a), look("peer", p), io("read", recv(a, b, 60, MSG_DONTWAIT)), io("peer reads", recv(p, b, 100, MSG_DONTWAIT)), close(p);
        }
        close(a), close(l);
    }
    puts("TEST PASS tcpaddr");
}
