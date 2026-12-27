// Broadcast, group and other IPv4 sends with only lo: which route or device they need.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <sched.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <sys/socket.h>
static int e(long r) { return r < 0 ? -errno : (int)r; }
int main() {
    // No interface but lo.
    unshare(CLONE_NEWNET);
    int c = socket(AF_INET, SOCK_DGRAM, 0), one = 1;
    struct ifreq q = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
    for (int up = 0; up < 2; up++) {
        if (up) ioctl(c, SIOCSIFFLAGS, &q);
        printf("case: lo %s\n", up ? "up" : "down");
        for (int k = 0; k < 18; k++) {
            int raw = k % 2, s = raw ? socket(AF_INET, SOCK_RAW, 253) : socket(AF_INET, SOCK_DGRAM, 0);
            struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(9)}, b = {.sin_family = AF_INET};
            static const char *to[] = {"255.255.255.255", "10.1.2.3", "224.1.2.3"};
            inet_pton(AF_INET, to[k / 2 % 3], &a.sin_addr);
            inet_pton(AF_INET, "127.0.0.1", &b.sin_addr);
            int r = 0;
            if (k >= 6 && k < 12) r = e(bind(s, (void *)&b, sizeof b));
            if (k >= 12) r = e(setsockopt(s, 1, SO_BINDTODEVICE, "lo", 3));
            printf("  %s %s %s: %d", raw ? "raw" : "udp", to[k / 2 % 3], k < 6 ? "" : k < 12 ? "bound" : "device", r);
            printf(" %d", e(sendto(s, "x", 1, 0, (void *)&a, sizeof a)));
            setsockopt(s, 1, SO_BROADCAST, &one, 4);
            printf(" allowed %d", e(sendto(s, "x", 1, 0, (void *)&a, sizeof a)));
            printf(" connect %d\n", e(connect(s, (void *)&a, sizeof a)));
            close(s);
        }
    }
    puts("TEST PASS noroute");
}
