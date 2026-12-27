// Every TCP option's reads and writes on closed, listening and connected sockets.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
static int e(long r) { return r < 0 ? -errno : (int)r; }
static void get(int s, int o, int n) {
    unsigned char b[600];
    memset(b, 0xee, sizeof b);
    socklen_t l = n;
    int r = e(getsockopt(s, 6, o, b, &l));
    if (r < 0) { printf(" %d", r); return; }
    printf(" %u:", l);
    // TCP_INFO and the like: only the length.
    if (l > 16) { printf("-"); return; }
    for (unsigned i = 0; i < l; i++) printf("%02x", b[i]);
}
int main() {
    unshare(CLONE_NEWNET);
    setvbuf(stdout, 0, _IONBF, 0);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    struct ifreq q = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
    ioctl(c, SIOCSIFFLAGS, &q), close(c);
    static const char *kind[] = {"closed", "listening", "connected", "accepted"};
    for (int k = 0; k < 4; k++) {
        printf("case: %s\n", kind[k]);
        for (int o = 0; o < 50; o++) {
            // Repair mode has its own rules.
            if (o == 19) continue;
            int l = socket(AF_INET, SOCK_STREAM, 0), s = l, x = -1, a = -1;
            struct sockaddr_in at = {.sin_family = AF_INET, .sin_addr = {htonl(0x7f000001)}};
            socklen_t n = sizeof at;
            if (k) {
                bind(l, (void *)&at, n), listen(l, 5), getsockname(l, (void *)&at, &n);
                if (k > 1) {
                    x = socket(AF_INET, SOCK_STREAM, 0);
                    connect(x, (void *)&at, n), a = accept(l, 0, 0);
                    s = k == 2 ? x : a;
                }
            }
            printf("  %d get", o);
            static const int len[] = {0, 1, 3, 4, 8, 600};
            // Not here: a clock, segment sizes and window scales, a zero-copy receive.
            for (int i = 0; i < 6; i++) o == 35 || o == 24 || o == 2 && k > 1 || o == 11 && len[i] > 4 ? 0 : get(s, o, len[i]);
            printf(" set");
            static const int val[] = {0, 1, 2, 5, 1000, 70000, -1};
            for (int i = 0; i < 7; i++) {
                printf(" %d", e(setsockopt(s, 6, o, &val[i], 4)));
                if (o != 11 && o != 24 && !(o == 2 && k > 1)) get(s, o, 4);
            }
            printf(" short %d", e(setsockopt(s, 6, o, val, 3)));
            printf(" none %d", e(setsockopt(s, 6, o, 0, 4)));
            printf(" name %d", e(setsockopt(s, 6, o, "tls", 4)));
            printf(" key %d\n", e(setsockopt(s, 6, o, "0123456789abcdef", 16)));
            close(l), x < 0 ? 0 : close(x), a < 0 ? 0 : close(a);
        }
    }
    puts("TEST PASS tcpsweep");
}
