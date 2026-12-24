// Socket ioctls: FIONREAD (SIOCINQ), SIOCOUTQ, SIOCATMARK, the owner
// (FIOSETOWN, SIOCSPGRP, ...), and ones a socket refuses.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/sockios.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static void q(const char *what, int fd, unsigned long cmd) {
    int v = -7;
    long r = ioctl(fd, cmd, &v);
    if (r < 0)
        printf("%s: -1 %s (%d)\n", what, strerrorname_np(errno), v);
    else
        printf("%s: %ld (%d)\n", what, r, v);
}
static void all(const char *what, int fd) {
    char b[64];
    struct { const char *n; unsigned long c; } t[] = {
        {"inq", FIONREAD}, {"outq", SIOCOUTQ}, {"outqnsd", SIOCOUTQNSD}, {"atmark", SIOCATMARK},
    };
    for (int i = 0; i < 4; i++) {
        snprintf(b, sizeof b, "%s %s", what, t[i].n);
        q(b, fd, t[i].c);
    }
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    printf("start\n");
    int sv[2];
    char b[64];
    int types[] = {SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET};
    const char *names[] = {"stream", "dgram", "seqpacket"};
    for (int i = 0; i < 3; i++) {
        socketpair(AF_UNIX, types[i], 0, sv);
        all(names[i], sv[0]);
        write(sv[1], "12345", 5);
        write(sv[1], "678", 3);
        q("  two writes", sv[0], FIONREAD);
        q("  sender outq", sv[1], SIOCOUTQ);
        read(sv[0], b, 2);
        q("  read 2", sv[0], FIONREAD);
        q("  sender outq after", sv[1], SIOCOUTQ);
        close(sv[1]);
        fcntl(sv[0], F_SETFL, O_NONBLOCK);
        read(sv[0], b, 64);
        read(sv[0], b, 64);
        q("  closed", sv[0], FIONREAD);
        close(sv[0]);
    }
    struct sockaddr_un u = {.sun_family = AF_UNIX, .sun_path = "\0sioctl"};
    int x = socket(AF_UNIX, SOCK_STREAM, 0);
    q("unix unconnected", x, FIONREAD);
    bind(x, (void *)&u, sizeof u);
    listen(x, 1);
    all("unix listen", x);

    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(4570)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int l = socket(AF_INET, SOCK_STREAM, 0), t = socket(AF_INET, SOCK_STREAM, 0);
    all("tcp new", l);
    bind(l, (void *)&a, sizeof a);
    listen(l, 1);
    all("tcp listen", l);
    connect(t, (void *)&a, sizeof a);
    int s = accept(l, 0, 0);
    all("tcp conn", s);
    write(t, "hello world", 11);
    usleep(50000);
    all("tcp data", s);
    all("tcp sender", t);
    read(s, b, 4);
    q("tcp read 4", s, FIONREAD);
    shutdown(t, SHUT_WR);
    usleep(50000);
    q("tcp fin", s, FIONREAD);
    read(s, b, 64);
    q("tcp eof", s, FIONREAD);
    close(t);
    int g = socket(AF_INET, SOCK_DGRAM, 0), h = socket(AF_INET, SOCK_DGRAM, 0);
    bind(g, (void *)&a, sizeof a);
    all("udp", g);
    sendto(h, "abc", 3, 0, (void *)&a, sizeof a);
    sendto(h, "defgh", 5, 0, (void *)&a, sizeof a);
    usleep(20000);
    all("udp data", g);
    read(g, b, 64);
    q("udp second", g, FIONREAD);
    int ra = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    all("raw", ra);
    int nl = socket(AF_NETLINK, SOCK_RAW, 0);
    all("netlink", nl);
    int pk = socket(AF_PACKET, SOCK_RAW, 0);
    all("packet", pk);

    // Owners.
    int me = getpid(), v = me;
    printf("siocspgrp %d\n", ioctl(g, SIOCSPGRP, &v));
    printf("getown %d\n", fcntl(g, F_GETOWN) == me);
    v = -getpgrp();
    printf("fiosetown pgrp %d\n", ioctl(g, FIOSETOWN, &v));
    v = 0;
    printf("fiogetown %d %d\n", ioctl(g, FIOGETOWN, &v), v == -getpgrp());
    v = 0;
    printf("siocgpgrp %d %d\n", ioctl(g, SIOCGPGRP, &v), v == -getpgrp());
    v = 999999;
    q("  ", g, 0x12345678);
    int r = ioctl(g, FIOSETOWN, &v);
    printf("fiosetown bad pid %d %s\n", r, strerrorname_np(errno));
    r = ioctl(g, FIONREAD, 0);
    printf("inq null %d %s\n", r, strerrorname_np(errno));
    r = ioctl(sv[0] = open("/", O_RDONLY), SIOCSPGRP, &v);
    printf("siocspgrp dir %d %s\n", r, strerrorname_np(errno));
    q("tty query", g, TCGETS);
    // The time of the last packet, or now.
    long ts[2] = {0, 0};
    struct { const char *n; int fd; } k[] = {{"udp", g}, {"tcp", s}, {"unix", x}, {"raw", ra}, {"netlink", nl}, {"packet", pk}};
    for (int i = 0; i < 6; i++) {
        r = ioctl(k[i].fd, SIOCGSTAMP_NEW, ts);
        printf("%s siocgstamp %d %s", k[i].n, r, r ? strerrorname_np(errno) : "-");
        ts[0] = 0;
        r = ioctl(k[i].fd, SIOCGSTAMPNS_NEW, ts);
        printf(" ns %d %d", r, ts[0] > 0);
        r = ioctl(k[i].fd, SIOCGSTAMP_OLD, ts);
        printf(" old %d", r);
        r = ioctl(k[i].fd, SIOCGSTAMPNS_OLD, ts);
        printf(" %d\n", r);
    }
    r = ioctl(g, SIOCGSTAMP_NEW, 0);
    printf("siocgstamp null %d %s\n", r, strerrorname_np(errno));

    // FIOASYNC sets O_ASYNC where the file supports it.
    int pp[2];
    pipe(pp);
    int file = open("/tmp/ioc", O_RDWR | O_CREAT, 0600);
    struct { const char *n; int fd; } f[] = {{"udp", g}, {"unix", x}, {"pipe", pp[0]}, {"file", file}, {"dir", sv[0]}};
    for (int i = 0; i < 5; i++) {
        v = 0;
        r = ioctl(f[i].fd, FIOASYNC, &v);
        printf("%s fioasync 0: %d", f[i].n, r);
        v = 1;
        r = ioctl(f[i].fd, FIOASYNC, &v);
        printf(" 1: %d %s flag %d", r, r ? strerrorname_np(errno) : "-", !!(fcntl(f[i].fd, F_GETFL) & O_ASYNC));
        v = 0;
        r = ioctl(f[i].fd, FIOASYNC, &v);
        printf(" off: %d flag %d\n", r, !!(fcntl(f[i].fd, F_GETFL) & O_ASYNC));
    }
    r = ioctl(g, FIOASYNC, 0);
    printf("fioasync null %d %s\n", r, strerrorname_np(errno));

    // Unsent data the peer has not read, by message size.
    int sz[] = {1, 192, 193, 320, 384, 385, 704, 705, 1000, 1728, 1729, 4000, 20000, 60000};
    static char big[60000];
    for (int j = 0; j < 2; j++)
        for (int i = 0; i < 14; i++) {
            socketpair(AF_UNIX, types[j], 0, sv);
            write(sv[1], big, sz[i]);
            snprintf(b, sizeof b, "unix %s %d outq", names[j], sz[i]);
            q(b, sv[1], SIOCOUTQ);
            close(sv[0]);
            close(sv[1]);
        }
    printf("TEST PASS sockioctl\n");
    return 0;
}
