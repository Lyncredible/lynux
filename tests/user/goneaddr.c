#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
// Connecting and sending from a bound address that was taken away.
static int c;
static void addr(const char *a) {
    struct ifreq r = {0};
    struct sockaddr_in *s = (void *)&r.ifr_addr;
    strcpy(r.ifr_name, "lo:1"), s->sin_family = AF_INET, inet_pton(AF_INET, a, &s->sin_addr);
    if (ioctl(c, SIOCSIFADDR, &r)) printf("  address: %s\n", strerror(errno));
}
static char v6[] = "fd00::1";
static struct { struct in6_addr a; unsigned plen; int ifi; } i6;
static void addr6(int on) {
    int s = socket(AF_INET6, SOCK_DGRAM, 0);
    inet_pton(AF_INET6, v6, &i6.a), i6.plen = 128, i6.ifi = 1;
    if (ioctl(s, on ? SIOCSIFADDR : SIOCDIFADDR, &i6)) printf("  address: %s\n", strerror(errno));
    close(s), usleep(50000);
}
static void say(const char *w, long n) { printf("  %s: %ld %s\n", w, n, n < 0 ? strerror(errno) : ""); }
int main(void) {
    char b[100] = {0};
    setvbuf(stdout, 0, _IOLBF, 0), alarm(40);
    unshare(CLONE_NEWNET), c = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    ioctl(c, SIOCSIFFLAGS, &r);
    for (int six = 0; six < 2; six++)
        for (int k = 0; k < 4; k++) {
            printf("case: %s %s\n", six ? "IPv6" : "IPv4", (char *[]){"stream", "stream, nonblocking", "datagram", "datagram, connected before"}[k]);
            v6[6] = '1' + k;
            struct sockaddr_storage s = {0}, f = {0};
            socklen_t n = six ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
            int fam = six ? AF_INET6 : AF_INET, ty = k < 2 ? SOCK_STREAM : SOCK_DGRAM;
            s.ss_family = f.ss_family = fam;
            void *sa = six ? (void *)&((struct sockaddr_in6 *)&s)->sin6_addr : &((struct sockaddr_in *)&s)->sin_addr;
            void *fa = six ? (void *)&((struct sockaddr_in6 *)&f)->sin6_addr : &((struct sockaddr_in *)&f)->sin_addr;
            six ? addr6(1) : addr("10.1.2.3"), inet_pton(fam, six ? "::1" : "127.0.0.1", sa), inet_pton(fam, six ? v6 : "10.1.2.3", fa);
            int l = socket(fam, ty, 0), a = socket(fam, ty | (k == 1 ? SOCK_NONBLOCK : 0), 0);
            bind(l, (void *)&s, n), getsockname(l, (void *)&s, &n);
            if (k < 2) listen(l, 1);
            if (bind(a, (void *)&f, n)) say("bind", -1);
            if (k == 3) say("connect", connect(a, (void *)&s, n));
            six ? addr6(0) : addr("0.0.0.0");
            struct timeval tv = {1, 0};
            setsockopt(a, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
            if (k == 2) say("sendto", sendto(a, b, 5, 0, (void *)&s, n));
            if (k != 3) {
                struct timespec t, u;
                clock_gettime(CLOCK_MONOTONIC, &t), say("connect", connect(a, (void *)&s, n)), clock_gettime(CLOCK_MONOTONIC, &u);
                printf("  took %s\n", u.tv_sec - t.tv_sec + (u.tv_nsec - t.tv_nsec) / 1e9 > 0.5 ? "long" : "no time");
            }
            if (k >= 2) say("send", send(a, b, 5, 0)), say("again", send(a, b, 5, 0));
            if (k >= 2) usleep(50000), say("got", recv(l, b, 100, MSG_DONTWAIT));
            struct pollfd p = {a, POLLIN | POLLOUT};
            int e = -1;
            socklen_t el = 4;
            poll(&p, 1, 100), getsockopt(a, SOL_SOCKET, SO_ERROR, &e, &el), printf("  events %x, error %d\n", p.revents, e);
            struct sockaddr_storage g = {0};
            socklen_t gl = sizeof g;
            getsockname(a, (void *)&g, &gl), inet_ntop(fam, six ? (void *)&((struct sockaddr_in6 *)&g)->sin6_addr : &((struct sockaddr_in *)&g)->sin_addr, b, 100), printf("  name %s\n", b), memset(b, 0, 100);
            if (k < 2) {
                six ? addr6(1) : addr("10.1.2.3"), usleep(1500000), p.revents = 0, poll(&p, 1, 0), printf("  back: events %x\n", p.revents);
                say("connect", connect(a, (void *)&s, n));
                six ? addr6(0) : addr("0.0.0.0");
            }
            close(a), close(l);
        }
    puts("TEST PASS goneaddr");
}
