// Every IP, IPv6 and UDP option's reads and writes on each kind of socket.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
static int e(long r) { return r < 0 ? -errno : (int)r; }
// Lines are too many to compare: a checksum for each kind of socket, or
// all of them if there is an argument.
static int all;
static unsigned long sum;
static void out(const char *f, ...) {
    char b[300];
    va_list a;
    va_start(a, f), vsnprintf(b, sizeof b, f, a), va_end(a);
    if (all) fputs(b, stdout);
    for (char *p = b; *p; p++) sum = (sum ^ (unsigned char)*p) * 0x100000001b3;
}
static void get(int s, int level, int o, int n) {
    unsigned char b[600];
    memset(b, 0, sizeof b);
    socklen_t l = n;
    int r = e(getsockopt(s, level, o, b, &l));
    if (r < 0) { out(" %d", r); return; }
    out(" %u:", l);
    if (l > 32) { out("-"); return; }
    for (unsigned i = 0; i < l; i++) out("%02x", b[i]);
}
int main(int argc, char **argv) {
    all = argc > 1;
    unshare(CLONE_NEWNET);
    setvbuf(stdout, 0, _IOFBF, 1 << 16);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    struct ifreq q = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
    ioctl(c, SIOCSIFFLAGS, &q), close(c);
    static const struct { const char *name; int dom, type, proto, level; } kind[] = {
        {"tcp4 ip", 2, 1, 0, 0}, {"udp4 ip", 2, 2, 0, 0}, {"raw4 ip", 2, 3, 253, 0}, {"tcp6 ip", 10, 1, 0, 0}, {"udp6 ip", 10, 2, 0, 0}, {"raw6 ip", 10, 3, 253, 0},
        {"tcp6 ip6", 10, 1, 0, 41}, {"udp6 ip6", 10, 2, 0, 41}, {"raw6 ip6", 10, 3, 253, 41}, {"tcp4 ip6", 2, 1, 0, 41}, {"udp4 ip6", 2, 2, 0, 41},
        {"udp4 udp", 2, 2, 0, 17}, {"udp6 udp", 10, 2, 0, 17}, {"tcp4 udp", 2, 1, 0, 17}, {"raw4 udp", 2, 3, 253, 17}, {"udp4 tcp", 2, 2, 0, 6}, {"raw4 tcp", 2, 3, 253, 6}, {"raw4 raw", 2, 3, 253, 255}, {"icmp4 raw", 2, 3, 1, 255}, {"icmp6 icmp6", 10, 3, 58, 58}, {"raw6 raw", 10, 3, 253, 255},
    };
    for (int k = 0; k < sizeof kind / sizeof *kind; k++)
        for (int on = 0; on < 2; on++) {
            // Connected, UDP and raw sockets alone.
            if (on && kind[k].type == 1) continue;
            printf("case: %s%s\n", kind[k].name, on ? " connected" : ""), sum = 0xcbf29ce484222325;
            for (int o = 0; o < 110; o++) {
                int s = socket(kind[k].dom, kind[k].type, kind[k].proto);
                struct sockaddr_in a4 = {.sin_family = 2, .sin_port = htons(9), .sin_addr = {htonl(0x7f000001)}};
                struct sockaddr_in6 a6 = {.sin6_family = 10, .sin6_port = htons(kind[k].type == 3 ? 0 : 9), .sin6_addr = IN6ADDR_LOOPBACK_INIT};
                if (on && connect(s, kind[k].dom == 2 ? (void *)&a4 : (void *)&a6, kind[k].dom == 2 ? sizeof a4 : sizeof a6)) out("  ?%d", errno);
                out("  %d get", o);
                static const int len[] = {0, 1, 3, 4, 8, 600};
                for (int i = 0; i < 6; i++) on && o == 52 ? 0 : get(s, kind[k].level, o, len[i]);
                out(" set");
                static const int val[] = {0, 1, 2, 5, 64, 255, 256, 1000, 70000, -1, -2};
                for (int i = 0; i < 11; i++) {
                    out(" %d", e(setsockopt(s, kind[k].level, o, &val[i], 4)));
                    if (!(on && o == 52)) get(s, kind[k].level, o, 4);
                }
                out(" empty %d", e(setsockopt(s, kind[k].level, o, val, 0)));
                out(" byte %d", e(setsockopt(s, kind[k].level, o, &val[1], 1)));
                if (!(on && o == 52)) get(s, kind[k].level, o, 4);
                out(" short %d", e(setsockopt(s, kind[k].level, o, val, 3)));
                out(" none %d", e(setsockopt(s, kind[k].level, o, 0, 4)));
                out(" none0 %d", e(setsockopt(s, kind[k].level, o, 0, 0)));
                out(" long %d\n", e(setsockopt(s, kind[k].level, o, "0123456789abcdef", 16)));
                close(s);
            }
            printf("  %016lx\n", sum);
        }
    puts("TEST PASS ipsweep");
}
