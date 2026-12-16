// Linux socket timeouts, including the time64 option numbers on x86-64.
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (errno %d)\n", __LINE__, #c, errno); exit(1); } } while (0)
#define ERR(c, e) CHECK((c) == -1 && errno == (e))

static void check_time(int fd, int opt, long sec, long us) {
    struct timeval t = {-1, -1};
    socklen_t n = sizeof t;
    CHECK(getsockopt(fd, SOL_SOCKET, opt, &t, &n) == 0);
    CHECK(n == sizeof t && t.tv_sec == sec && t.tv_usec == us);
}

static void set_time(int fd, int opt, long sec, long us) {
    struct timeval t = {sec, us};
    CHECK(setsockopt(fd, SOL_SOCKET, opt, &t, sizeof t) == 0);
}

static void options(int fd) {
    CHECK(fd >= 0);
    check_time(fd, SO_RCVTIMEO, 0, 0);
    check_time(fd, SO_SNDTIMEO, 0, 0);
    set_time(fd, SO_RCVTIMEO, 1, 1);
    check_time(fd, SO_RCVTIMEO_NEW, 1, 1000);
    set_time(fd, SO_SNDTIMEO_NEW, 2, 999999);
    check_time(fd, SO_SNDTIMEO, 3, 0);
    struct timeval t = {2, 1000000};
    ERR(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof t), EDOM);
    t.tv_usec = -1;
    ERR(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO_NEW, &t, sizeof t), EDOM);
    ERR(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof t - 1), EINVAL);
    ERR(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, NULL, sizeof t), EFAULT);
    check_time(fd, SO_RCVTIMEO, 1, 1000);
    set_time(fd, SO_RCVTIMEO_NEW, 1L << 35, 1234);
    check_time(fd, SO_RCVTIMEO, 1L << 35, 2000);
    set_time(fd, SO_RCVTIMEO, LONG_MAX, 0);
    check_time(fd, SO_RCVTIMEO, 0, 0);
    set_time(fd, SO_SNDTIMEO, 0, 0);
    check_time(fd, SO_SNDTIMEO_NEW, 0, 0);
    close(fd);
}

static void caught(int sig) { (void)sig; }

static long ms(void) {
    struct timespec t;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    options(socket(AF_INET, SOCK_DGRAM, 0));
    options(socket(AF_INET6, SOCK_STREAM, 0));
    options(socket(AF_UNIX, SOCK_STREAM, 0));
    options(socket(AF_NETLINK, SOCK_RAW, 0));
    options(socket(AF_PACKET, SOCK_DGRAM, 0));
    options(socket(AF_INET, SOCK_RAW, IPPROTO_ICMP));
    puts("timeouts ok");

    int p[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, p) == 0);
    char b[2];
    set_time(p[0], SO_RCVTIMEO, -1, 5000);
    check_time(p[0], SO_RCVTIMEO, 0, 0);
    ERR(recv(p[0], b, sizeof b, 0), EAGAIN);
    set_time(p[0], SO_RCVTIMEO_NEW, 0, 20000);
    CHECK(write(p[1], "u", 1) == 1);
    CHECK(recv(p[0], b, sizeof b, MSG_WAITALL) == 1 && b[0] == 'u');
    struct sigaction sa = {.sa_handler = caught, .sa_flags = SA_RESTART};
    CHECK(sigaction(SIGALRM, &sa, NULL) == 0);
    set_time(p[0], SO_RCVTIMEO, 1, 0);
    ualarm(20000, 0);
    ERR(recv(p[0], b, sizeof b, 0), EINTR);
    // Fill the stream before a timed send. No upper timing bound on a busy VM.
    char block[4096] = {0};
    while (send(p[0], block, sizeof block, MSG_DONTWAIT) > 0) {}
    CHECK(errno == EAGAIN);
    set_time(p[0], SO_SNDTIMEO_NEW, 0, 20000);
    long start = ms();
    ERR(send(p[0], "x", 1, 0), EAGAIN);
    CHECK(ms() - start >= 15);
    close(p[0]);
    close(p[1]);
    puts("timed recv ok");

    int l = socket(AF_INET, SOCK_STREAM, 0);
    struct ifreq ifr = {.ifr_name = "lo"};
    CHECK(ioctl(l, SIOCGIFFLAGS, &ifr) == 0);
    ifr.ifr_flags |= IFF_UP;
    CHECK(ioctl(l, SIOCSIFFLAGS, &ifr) == 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    CHECK(bind(l, (void *)&a, sizeof a) == 0);
    CHECK(listen(l, 1) == 0);
    socklen_t n = sizeof a;
    CHECK(getsockname(l, (void *)&a, &n) == 0);
    set_time(l, SO_RCVTIMEO, 0, 20000);
    set_time(l, SO_SNDTIMEO, 0, 50000);
    start = ms();
    ERR(accept(l, NULL, NULL), EAGAIN);
    CHECK(ms() - start >= 15);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(connect(c, (void *)&a, sizeof a) == 0);
    int s = accept(l, NULL, NULL);
    CHECK(s >= 0);
    check_time(s, SO_RCVTIMEO_NEW, 0, 20000);
    check_time(s, SO_SNDTIMEO_NEW, 0, 50000);
    ERR(recv(s, b, sizeof b, 0), EAGAIN);
    CHECK(write(c, "t", 1) == 1);
    CHECK(recv(s, b, sizeof b, MSG_WAITALL) == 1 && b[0] == 't');
    close(c);
    close(s);
    close(l);
    puts("TEST PASS socktimeo");
    return 0;
}
