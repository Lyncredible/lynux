// Raw sockets that bring their own IP header: odd ones must not hurt.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }
int main(void) {
    int c = socket(AF_INET, SOCK_DGRAM, 0), eth = if_nametoindex("eth0");
    struct ifreq e = {.ifr_name = "lo"};
    ioctl(c, SIOCGIFFLAGS, &e), e.ifr_flags |= IFF_UP, ioctl(c, SIOCSIFFLAGS, &e);
    strcpy(e.ifr_name, "eth0");
    struct sockaddr_in in = {.sin_family = AF_INET, .sin_addr = {inet_addr("10.0.2.15")}};
    memcpy(&e.ifr_addr, &in, sizeof in), ioctl(c, SIOCSIFADDR, &e);
    in.sin_addr.s_addr = inet_addr("255.255.255.0");
    memcpy(&e.ifr_netmask, &in, sizeof in), ioctl(c, SIOCSIFNETMASK, &e);
    ioctl(c, SIOCGIFFLAGS, &e), e.ifr_flags |= IFF_UP, ioctl(c, SIOCSIFFLAGS, &e);
    sleep(2);
    int s = socket(AF_INET, SOCK_RAW, IPPROTO_RAW), on = 1;
    setsockopt(s, SOL_SOCKET, SO_BROADCAST, &on, sizeof on);
    const char *to[] = {"127.0.0.1", "10.0.2.15", "10.0.2.2"};
    const char *in4[] = {"0.0.0.0", "255.255.255.255", "10.0.2.255", "224.0.0.1", "240.0.0.1", "127.0.0.1", "10.0.2.2"};
    const char *from[] = {"10.0.2.15", "0.0.0.0", "255.255.255.255", "224.0.0.1"};
    puts("IPv4");
    for (int t = 0; t < 3; t++)
        for (int d = 0; d < 7; d++)
            for (int f = 0; f < 4; f++) {
                unsigned char b[28] = {0x45, 0, 0, 28, 0, 1, 0, 0, 64, 200};
                inet_pton(AF_INET, from[f], b + 12), inet_pton(AF_INET, in4[d], b + 16);
                struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr = {inet_addr(to[t])}};
                printf("  to %s, header %s > %s:", to[t], from[f], in4[d]);
                printf(" %s", err(sendto(s, b, 28, 0, (void *)&a, sizeof a)));
                puts("");
            }
    puts("IPv6");
    s = socket(AF_INET6, SOCK_RAW, IPPROTO_RAW);
    const char *in6[] = {"::", "::1", "ff02::1", "fe80::2", "::ffff:10.0.2.2"};
    const char *from6[] = {"::1", "::", "ff02::1"};
    for (int t = 0; t < 2; t++)
        for (int d = 0; d < 5; d++)
            for (int f = 0; f < 3; f++) {
                unsigned char b[48] = {0x60, 0, 0, 0, 0, 8, 200, 64};
                inet_pton(AF_INET6, from6[f], b + 8), inet_pton(AF_INET6, in6[d], b + 24);
                struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_scope_id = t ? eth : 0};
                inet_pton(AF_INET6, t ? "ff02::1" : "::1", &a.sin6_addr);
                printf("  to %s, header %s > %s:", t ? "ff02::1" : "::1", from6[f], in6[d]);
                printf(" %s", err(sendto(s, b, 48, 0, (void *)&a, sizeof a)));
                puts("");
            }
    // Lengths and versions that aren't so.
    puts("odd");
    unsigned char h4[][4] = {{0x45, 0, 0, 0}, {0x45, 0, 0xff, 0xff}, {0x4f, 0, 0, 28}, {0x44, 0, 0, 28}, {0x40, 0, 0, 28}, {0x65, 0, 0, 28}, {0, 0, 0, 0}};
    s = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    for (int i = 0; i < 7; i++)
        for (int n = 0; n <= 28; n += 7) {
            unsigned char b[28] = {[8] = 64, 200, [12] = 10, 0, 2, 15, 10, 0, 2, 2};
            memcpy(b, h4[i], 4);
            struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr = {inet_addr("10.0.2.2")}};
            printf("  %02x length %d, %d sent: %s", b[0], b[2] << 8 | b[3], n, err(sendto(s, b, n, 0, (void *)&a, sizeof a)));
            puts("");
        }
    sleep(1);
    puts("TEST PASS rawhdr");
}
