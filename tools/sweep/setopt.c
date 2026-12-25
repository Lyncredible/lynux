#define _GNU_SOURCE
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
int main(void) {
    static char obuf[1 << 18];
    setvbuf(stdout, obuf, _IOFBF, sizeof obuf);
    printf("start\n");
    struct { const char *n; int d, t, p; } s[] = {
        {"tcp", AF_INET, SOCK_STREAM, 0}, {"udp", AF_INET, SOCK_DGRAM, 0}, {"raw", AF_INET, SOCK_RAW, 1},
        {"tcp6", AF_INET6, SOCK_STREAM, 0}, {"udp6", AF_INET6, SOCK_DGRAM, 0},
        {"unix", AF_UNIX, SOCK_STREAM, 0}, {"netlink", AF_NETLINK, SOCK_RAW, 0}, {"packet", AF_PACKET, SOCK_RAW, 0}};
    int lv[] = {0, 1, 6, 17, 41, 255, 263, 270};
    for (int i = 0; i < 8; i++)
        for (int l = 0; l < 8; l++)
            for (int n = 0; n < 90; n++) {
                int fd = socket(s[i].d, s[i].t, s[i].p);
                int one = 1;
                int r = setsockopt(fd, lv[l], n, &one, 4);
                int e = errno;
                if (r < 0 && e == ENOPROTOOPT) { close(fd); continue; }
                unsigned char b[64];
                memset(b, 0, 64);
                socklen_t len = 64;
                printf("set %s %d %d: %s", s[i].n, lv[l], n, r < 0 ? strerrorname_np(e) : "ok");
                if (r == 0) {
                    r = getsockopt(fd, lv[l], n, b, &len);
                    if (r < 0) printf(" get %s", strerrorname_np(errno));
                    else printf(" get %u:%02x%02x%02x%02x", len, b[0], b[1], b[2], b[3]);
                }
                printf("\n");
                close(fd);
            }
    printf("TEST PASS setsweep\n");
    return 0;
}
