#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <unistd.h>
int main(void) {
    setvbuf(stdout, 0, _IOFBF, 1 << 16);
    printf("start\n");
    struct { const char *n; int d, t, p; } s[] = {
        {"tcp", AF_INET, SOCK_STREAM, 0}, {"udp", AF_INET, SOCK_DGRAM, 0}, {"raw", AF_INET, SOCK_RAW, 1},
        {"tcp6", AF_INET6, SOCK_STREAM, 0}, {"udp6", AF_INET6, SOCK_DGRAM, 0}, {"raw6", AF_INET6, SOCK_RAW, 58},
        {"unix", AF_UNIX, SOCK_STREAM, 0}, {"unixd", AF_UNIX, SOCK_DGRAM, 0},
        {"netlink", AF_NETLINK, SOCK_RAW, 0}, {"packet", AF_PACKET, SOCK_RAW, 0}};
    int lv[] = {0, 1, 6, 17, 41, 255, 263, 270, 58};
    for (int i = 0; i < 10; i++) {
        int fd = socket(s[i].d, s[i].t, s[i].p);
        for (int l = 0; l < 9; l++)
            for (int n = 0; n < 100; n++) {
                unsigned char b[256];
                memset(b, 0xee, sizeof b);
                socklen_t len = sizeof b;
                int r = getsockopt(fd, lv[l], n, b, &len);
                if (r < 0 && errno == ENOPROTOOPT) continue;
                printf("opt %s %d %d: ", s[i].n, lv[l], n);
                if (r < 0) printf("%s\n", strerrorname_np(errno));
                else {
                    printf("len %u", len);
                    for (unsigned k = 0; k < len && k < 8; k++) printf(" %02x", b[k]);
                    printf("\n");
                }
            }
        close(fd);
    }
    int pp[2]; pipe(pp);
    int f = open("/tmp/sweepf", O_RDWR | O_CREAT, 0600);
    write(f, "hello", 5);
    sigset_t ss; sigemptyset(&ss); sigaddset(&ss, SIGUSR1);
    struct { const char *n; int fd; } d[] = {
        {"file", f}, {"dir", open("/tmp", O_RDONLY)}, {"pipe", pp[0]}, {"null", open("/dev/null", O_RDWR)},
        {"zero", open("/dev/zero", O_RDWR)}, {"urandom", open("/dev/urandom", O_RDWR)}, {"tty", open("/dev/ttyS0", O_RDWR | O_NOCTTY)},
        {"ptmx", open("/dev/ptmx", O_RDWR | O_NOCTTY)}, {"epoll", epoll_create1(0)}, {"eventfd", eventfd(0, 0)},
        {"timerfd", timerfd_create(1, 0)}, {"signalfd", signalfd(-1, &ss, 0)}, {"inotify", inotify_init()},
        {"memfd", memfd_create("x", 0)}, {"opath", open("/tmp", O_PATH)}};
    unsigned long c[] = {
        0x1, 0x2, 0x125d, 0x1260, 0x1268, 0x5401, 0x5405, 0x5409 + 0x100000, 0x540f, 0x5411, 0x5413, 0x5415, 0x5419, 0x541b, 0x5420 + 0x100000, 0x5424, 0x5428 + 0x100000,
        0x5429, 0x5438 + 0x100000, 0x5450, 0x5451, 0x5460, 0x80045430, 0x80045432, 0x80045438, 0x80045439, 0x80045440, 0x80045200, 0x80086601, 0x801c581f,
        0xc020660b, 0x80047601, 0x80111500, 0x80811501, 0xffffffff, 0};
    for (int i = 0; i < 15; i++)
        for (unsigned j = 0; j < sizeof c / sizeof *c; j++) {
            unsigned char b[512];
            memset(b, 0, sizeof b);
            int r = ioctl(d[i].fd, c[j], b);
            if (r < 0 && errno == ENOTTY) continue;
            printf("ioctl %s %lx: ", d[i].n, c[j]);
            if (r < 0) printf("%s\n", strerrorname_np(errno));
            else printf("%d %02x %02x %02x %02x\n", r, b[0], b[1], b[2], b[3]);
        }
    fflush(stdout);
    printf("TEST PASS sweep\n");
    return 0;
}
