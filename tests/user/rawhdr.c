// Raw sockets that bring their own IP header: where it goes, who hears it.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }
static int p, lo, h[2];
static void wire(void) {
    static unsigned char b[70000];
    struct sockaddr_ll l;
    socklen_t n = sizeof l;
    int got;
    usleep(30000);
    while ((got = recvfrom(p, b, sizeof b, 0, (void *)&l, &n)) > 0) {
        char x[50];
        if (l.sll_pkttype != PACKET_OUTGOING || b[12] == 8 && b[13] == 6 || b[12] == 0x86 && (b[20] == 58 || b[20] == 0) || b[12] == 8 && b[23] == 1)
            continue;
        inet_ntop(b[12] == 8 ? AF_INET : AF_INET6, b + (b[12] == 8 ? 30 : 38), x, sizeof x);
        printf(", %s to %s", l.sll_ifindex == lo ? "lo" : "eth0", x);
        if (l.sll_ifindex != lo)
            printf(" at %02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5]);
        if (b[12] == 8)
            printf(" [tos %d id %s ttl %d]", b[15], b[18] ? "some" : b[19] == 1 ? "1" : b[19] == 8 ? "8" : "some", b[22]);
    }
    for (int k = 0; k < 2; k++)
        while ((got = recv(h[k], b, sizeof b, 0)) > 0)
            printf(", heard %d", got);
    puts("");
}
int main(void) {
    int c = socket(AF_INET, SOCK_DGRAM, 0), eth = if_nametoindex("eth0");
    lo = if_nametoindex("lo");
    struct ifreq e = {.ifr_name = "lo"};
    ioctl(c, SIOCGIFFLAGS, &e), e.ifr_flags |= IFF_UP, ioctl(c, SIOCSIFFLAGS, &e);
    strcpy(e.ifr_name, "eth0");
    struct sockaddr_in in = {.sin_family = AF_INET, .sin_addr = {inet_addr("10.0.2.15")}};
    memcpy(&e.ifr_addr, &in, sizeof in), ioctl(c, SIOCSIFADDR, &e);
    in.sin_addr.s_addr = inet_addr("255.255.255.0");
    memcpy(&e.ifr_netmask, &in, sizeof in), ioctl(c, SIOCSIFNETMASK, &e);
    ioctl(c, SIOCGIFFLAGS, &e), e.ifr_flags |= IFF_UP, ioctl(c, SIOCSIFFLAGS, &e);
    sleep(2);
    p = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK, htons(ETH_P_ALL));
    h[0] = socket(AF_INET, SOCK_RAW | SOCK_NONBLOCK, 200), h[1] = socket(AF_INET6, SOCK_RAW | SOCK_NONBLOCK, 200);
    int s = socket(AF_INET, SOCK_RAW, IPPROTO_RAW), on = 1;
    setsockopt(s, SOL_SOCKET, SO_BROADCAST, &on, sizeof on);
    const char *to[] = {"127.0.0.1", "10.0.2.15", "10.0.2.2", "10.0.2.255", "224.0.0.1"};
    const char *in4[] = {"0.0.0.0", "255.255.255.255", "10.0.2.255", "224.0.0.1", "240.0.0.1", "127.0.0.1", "10.0.2.2"};
    const char *from[] = {"10.0.2.15", "0.0.0.0", "255.255.255.255", "224.0.0.1"};
    struct ip_mreqn mr = {.imr_ifindex = eth};
    setsockopt(s, 0, IP_MULTICAST_IF, &mr, sizeof mr);
    puts("IPv4");
    for (int t = 0; t < 5; t++)
        for (int d = 0; d < 7; d++)
            for (int f = 0; f < 4; f++) {
                unsigned char b[28] = {0x45, 4, 0, 28, 0, 1, 0, 0, 9, 200};
                inet_pton(AF_INET, from[f], b + 12), inet_pton(AF_INET, in4[d], b + 16);
                struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr = {inet_addr(to[t])}};
                printf("  to %s, header %s > %s:", to[t], from[f], in4[d]);
                printf(" %s", err(sendto(s, b, 28, 0, (void *)&a, sizeof a)));
                wire();
            }
    puts("IPv6");
    s = socket(AF_INET6, SOCK_RAW, IPPROTO_RAW);
    const char *to6[] = {"::1", "ff02::1", "fe80::2"}, *in6[] = {"::", "::1", "ff02::1", "fe80::2", "::ffff:10.0.2.2"};
    const char *from6[] = {"::1", "::", "ff02::1"};
    for (int t = 0; t < 3; t++)
        for (int d = 0; d < 5; d++)
            for (int f = 0; f < 3; f++) {
                unsigned char b[48] = {0x60, 0, 0, 0, 0, 8, 200, 64};
                inet_pton(AF_INET6, from6[f], b + 8), inet_pton(AF_INET6, in6[d], b + 24);
                struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_scope_id = t ? eth : 0};
                inet_pton(AF_INET6, to6[t], &a.sin6_addr);
                printf("  to %s, header %s > %s:", to6[t], from6[f], in6[d]);
                printf(" %s", err(sendto(s, b, 48, 0, (void *)&a, sizeof a)));
                wire();
            }
    // The other family's version.
    for (int t = 0; t < 4; t++) {
        unsigned char b[48] = {t & 1 ? 0x45 : 0x65, 0, 0, 48, 0, 8, 200, 64, 9, 200, [12] = 10, 0, 2, 15, 10, 0, 2, 2};
        if (t & 1) {
            struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_scope_id = t > 1 ? eth : 0};
            inet_pton(AF_INET6, t > 1 ? "fe80::2" : "::1", &a.sin6_addr);
            printf("  version 4 to %s: %s", t > 1 ? "fe80::2" : "::1", err(sendto(s, b, 48, 0, (void *)&a, sizeof a)));
        } else {
            struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr = {inet_addr(t > 1 ? "10.0.2.2" : "127.0.0.1")}};
            int q = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
            printf("  version 6 to %s: %s", t > 1 ? "10.0.2.2" : "127.0.0.1", err(sendto(q, b, 48, 0, (void *)&a, sizeof a))), close(q);
        }
        wire();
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
            wire();
        }
    puts("bound receivers");
    struct {
        struct in6_addr a;
        unsigned len;
        int dev;
    } add = {.len = 64, .dev = eth};
    int n6 = socket(AF_INET6, SOCK_DGRAM, 0);
    inet_pton(AF_INET6, "fd00::15", &add.a);
    printf("  address: %s\n", err(ioctl(n6, SIOCSIFADDR, &add)));
    sleep(3); // it is checked for duplicates
    struct ip_mreqn by = {.imr_ifindex = eth};
    setsockopt(s, 0, IP_MULTICAST_IF, &by, sizeof by);
    int dv[2][3];
    for (int f = 0; f < 2; f++)
        for (int k = 0; k < 3; k++) {
            int one = 1, r = dv[f][k] = socket(f ? AF_INET6 : AF_INET, SOCK_RAW | SOCK_NONBLOCK, 200);
            if (k < 2)
                setsockopt(r, SOL_SOCKET, SO_BINDTODEVICE, k ? "eth0" : "lo", k ? 5 : 3);
            setsockopt(r, f ? IPPROTO_IPV6 : 0, f ? IPV6_RECVPKTINFO : IP_PKTINFO, &one, sizeof one);
        }
    int o6 = socket(AF_INET6, SOCK_RAW, IPPROTO_RAW);
    const char *ends[] = {"10.0.2.15", "127.0.0.1", "127.5.5.5", "10.0.2.255", "224.0.0.1", "::1", "fd00::15", "ff02::1"};
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 8; j++) {
            int f = i > 4;
            if (f != (j > 4))
                continue;
            unsigned char p[60] = {0}, *at = p + (f ? 8 : 12);
            struct sockaddr_in a = {.sin_family = AF_INET};
            struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_scope_id = i == 7 ? eth : 0};
            if (f)
                p[0] = 0x60, p[5] = 8, p[6] = 200, p[7] = 1, inet_pton(AF_INET6, ends[i], &a6.sin6_addr), inet_pton(AF_INET6, "fd00::15", at), inet_pton(AF_INET6, ends[j], at + 16);
            else
                p[0] = 0x45, p[8] = 1, p[9] = 200, inet_aton(ends[i], &a.sin_addr), inet_aton("10.0.2.15", (void *)at), inet_aton(ends[j], (void *)(at + 4));
            int yes = 1;
            setsockopt(s, SOL_SOCKET, SO_BROADCAST, &yes, sizeof yes);
            printf("  to %s, header %s:", ends[i], ends[j]);
            printf(" %s", err(sendto(f ? o6 : s, p, f ? 48 : 28, 0, f ? (void *)&a6 : (void *)&a, f ? sizeof a6 : sizeof a)));
            usleep(20000);
            for (int k = 0; k < 3; k++) {
                char b[100], cb[200];
                struct iovec v = {b, sizeof b};
                struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb};
                if (recvmsg(dv[f][k], &m, 0) < 0)
                    continue;
                struct cmsghdr *h = CMSG_FIRSTHDR(&m);
                unsigned ix = !h ? 0 : f ? ((struct in6_pktinfo *)CMSG_DATA(h))->ipi6_ifindex : ((struct in_pktinfo *)CMSG_DATA(h))->ipi_ifindex;
                printf(", %s by %s", k == 2 ? "any" : k ? "eth0's" : "lo's", ix == 1 ? "lo" : ix == eth ? "eth0" : "?");
            }
            puts("");
        }
    wire();
    puts("odd options");
    for (int i = 0; i < 12; i++) {
        unsigned char p[48] = {0x60, [5] = 8, [7] = 64, [40] = 59, [42] = i & 1 ? 0xc0 : 0x80, 4};
        const char *src[] = {"::", "ff02::1", "::1"}, *dst[] = {"ff02::1", "::"};
        struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_addr = in6addr_loopback};
        inet_pton(AF_INET6, src[i / 4], p + 8), inet_pton(AF_INET6, dst[i / 2 % 2], p + 24);
        printf("  option %x, %s > %s: %s\n", p[42], src[i / 4], dst[i / 2 % 2], err(sendto(o6, p, 48, 0, (void *)&a6, sizeof a6)));
        usleep(20000);
    }
    puts("sizes");
    int sizes[] = {1500, 1501, 65535, 65536}, s6 = socket(AF_INET6, SOCK_RAW, IPPROTO_RAW), room = 1 << 20;
    for (int k = 0; k < 2; k++)
        setsockopt(h[k], SOL_SOCKET, SO_RCVBUF, &room, sizeof room);
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, &room, sizeof room), setsockopt(s6, SOL_SOCKET, SO_SNDBUF, &room, sizeof room);
    static unsigned char big[70000];
    for (int i = 0; i < 4; i++)
        for (int t = 0; t < 4; t++) {
            struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr = {inet_addr(t ? "10.0.2.2" : "10.0.2.15")}};
            struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_scope_id = t == 3 ? eth : 0};
            inet_pton(AF_INET6, t == 3 ? "fe80::2" : "::1", &a6.sin6_addr);
            memset(big, 0, 60);
            if (t < 2)
                big[0] = 0x45, big[8] = 9, big[9] = 200, memcpy(big + 12, &in.sin_addr, 4), memcpy(big + 16, &a.sin_addr, 4), big[12] = 10, big[13] = 0, big[14] = 2, big[15] = 15;
            else
                big[0] = 0x60, big[4] = (sizes[i] - 40) >> 8, big[5] = sizes[i] - 40, big[6] = 200, big[7] = 9, big[23] = 1, memcpy(big + 24, &a6.sin6_addr, 16);
            printf("  %d by %s:", sizes[i], t & 1 ? "eth0" : "lo");
            printf(" %s", err(sendto(t < 2 ? s : s6, big, sizes[i], 0, t < 2 ? (void *)&a : (void *)&a6, t < 2 ? sizeof a : sizeof a6)));
            wire();
        }
    puts("TEST PASS rawhdr");
}
