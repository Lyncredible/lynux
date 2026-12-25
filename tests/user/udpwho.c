// Which UDP socket of several on a port gets a datagram.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }
static struct sockaddr_in ad(const char *a, int port) {
    struct sockaddr_in s = {AF_INET, htons(port)};
    s.sin_addr.s_addr = inet_addr(a);
    return s;
}
static int mk(const char *a, int port) {
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0), on = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, 4);
    struct sockaddr_in x = ad(a, port);
    if (bind(s, (void *)&x, sizeof x))
        printf("bind %s\n", err(-1));
    return s;
}
static int mk6(int port) {
    int s = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK, 0), on = 1, off = 0;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, 4);
    setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &off, 4);
    struct sockaddr_in6 x = {AF_INET6, htons(port)};
    if (bind(s, (void *)&x, sizeof x))
        printf("bind6 %s\n", err(-1));
    return s;
}
static void con(int s, const char *a, int port) {
    struct sockaddr_in x = ad(a, port);
    if (connect(s, (void *)&x, sizeof x))
        printf("connect %s\n", err(-1));
}
static int c1, c2;
static void who(const char *what, const char *to, int *s, int n) {
    struct sockaddr_in x = ad(to, 7100);
    sendto(c1, "1", 1, 0, (void *)&x, sizeof x);
    sendto(c2, "2", 1, 0, (void *)&x, sizeof x);
    usleep(10000);
    printf("%s, to %s:", what, to);
    for (int i = 0; i < n; i++) {
        char z[4];
        while (recv(s[i], z, 4, 0) > 0)
            printf(" %c%c", 'a' + i, z[0]);
    }
    puts("");
}
int main(void) {
    setbuf(stdout, NULL);
    struct ifreq q = {.ifr_name = "lo"};
    int c = socket(AF_INET, SOCK_DGRAM, 0), s[4];
    ioctl(c, SIOCGIFFLAGS, &q);
    q.ifr_flags |= IFF_UP;
    ioctl(c, SIOCSIFFLAGS, &q);
#define A "127.0.0.1"
#define B "127.0.0.2"
#define W "0.0.0.0"
    c1 = mk(A, 7101);
    c2 = mk(A, 7102);
    for (int o = 0; o < 2; o++) {
        s[o] = mk(W, 7100);
        s[!o] = mk(A, 7100);
        who(o ? "specific then any" : "any then specific", A, s, 2);
        who("same", B, s, 2);
        close(s[0]);
        close(s[1]);
    }
    s[0] = mk(W, 7100);
    s[1] = mk(W, 7100);
    s[2] = mk(W, 7100);
    who("three alike", A, s, 3);
    con(s[0], A, 7101);
    who("first connected", A, s, 3);
    con(s[1], A, 7102);
    who("second too", A, s, 3);
    close(s[2]);
    who("third closed", A, s, 2);
    struct sockaddr un = {AF_UNSPEC};
    connect(s[0], &un, sizeof un);
    who("first disconnected", A, s, 2);
    close(s[0]);
    close(s[1]);
    s[0] = mk(A, 7100);
    s[1] = mk(W, 7100);
    con(s[1], A, 7101);
    who("specific, any connected", A, s, 2);
    who("specific, any connected", B, s, 2);
    close(s[0]);
    who("connected alone", A, s + 1, 1);
    close(s[1]);
    s[0] = mk(W, 7100);
    s[1] = mk6(7100);
    who("v4 then v6", A, s, 2);
    close(s[0]);
    who("v6 alone", A, s + 1, 1);
    s[0] = mk(W, 7100);
    who("v6 then v4", A, s, 2);
    close(s[1]);
    // Queued before the connect.
    struct sockaddr_in x = ad(A, 7100);
    sendto(c1, "1", 1, 0, (void *)&x, sizeof x);
    sendto(c2, "2", 1, 0, (void *)&x, sizeof x);
    con(s[0], A, 7102);
    char z[4];
    printf("queued, then connected:");
    while (recv(s[0], z, 4, 0) > 0)
        printf(" %c", z[0]);
    puts("");
    con(c1, A, 7100);
    printf("not its peer: send %s", err(send(c1, "1", 1, 0)));
    usleep(10000);
    printf(", again %s\n", err(send(c1, "1", 1, 0)));
    puts("TEST PASS udpwho");
}
