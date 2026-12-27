// UDP_SEGMENT and UDP_GRO: every part, groups, broadcast, checksums, queries.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
static char big[70000], in[70000];
static int e(long r) { return r < 0 ? -errno : (int)r; }
static int set(int s, int l, int o, int v) { return e(setsockopt(s, l, o, &v, 4)); }
static struct sockaddr_storage to;
static socklen_t tolen;
// How many datagrams came, whether they have what was sent, and sizes told.
static void rd(int r) {
    int k = 0, at = 0, bad = 0, first = -1, last = -1, told = -1, max = 0;
    while (poll(&(struct pollfd){r, POLLIN}, 1, 50) > 0) {
        char c[200];
        struct iovec v = {in, 70000};
        struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c};
        int n = recvmsg(r, &m, 0);
        if (n < 0) { printf(" err %d", errno); break; }
        bad += !!memcmp(in, big + at, n), at += n, k++, last = n, max = n > max ? n : max;
        if (first < 0) first = n;
        for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) printf(" (%d/%d)", h->cmsg_level, h->cmsg_type), told = h->cmsg_level == 17 ? *(int *)CMSG_DATA(h) : told;
    }
    printf(" %d datagrams, %d bytes, first %d, last %d, wrong %d, told %d\n", k, at, first, last, bad, told);
}
static void where(int f, const char *a, int port) {
    memset(&to, 0, sizeof to);
    if (f) ((struct sockaddr_in6 *)&to)->sin6_family = AF_INET6, ((struct sockaddr_in6 *)&to)->sin6_port = port, inet_pton(AF_INET6, a, &((struct sockaddr_in6 *)&to)->sin6_addr);
    else ((struct sockaddr_in *)&to)->sin_family = AF_INET, ((struct sockaddr_in *)&to)->sin_port = port, inet_pton(AF_INET, a, &((struct sockaddr_in *)&to)->sin_addr);
}
int main() {
    unshare(CLONE_NEWNET), setvbuf(stdout, 0, _IONBF, 0);
    struct ifreq q = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING | IFF_MULTICAST};
    for (int i = 0; i < sizeof big; i++) big[i] = i * 7 + i / 256;
    for (int f = 0; f < 2; f++) {
        int dom = f ? AF_INET6 : AF_INET, r = socket(dom, SOCK_DGRAM, 0), s = socket(dom, SOCK_DGRAM, 0), n;
        if (!f) ioctl(r, SIOCSIFFLAGS, &q), usleep(50000);
        tolen = f ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
        where(f, f ? "::" : "0.0.0.0", htons(4000)), bind(r, (void *)&to, tolen), set(r, 1, SO_RCVBUFFORCE, 8 << 20);
        const char *one = f ? "::1" : "127.0.0.1", *grp = f ? "ff01::77" : "224.1.2.3";
        for (int gro = 0; gro < 2; gro++) {
            printf("case: IPv%d, %s\n", f ? 6 : 4, gro ? "together" : "apart"), set(r, 17, 104, gro), where(f, one, htons(4000));
            static const int by[][2] = {{128, 1}, {6400, 50}, {12800, 100}, {65000, 508}, {65000, 1400}, {65507, 1472}, {60000, 30000}, {300, 301}, {300, 300}};
            for (int i = 0; i < 9; i++) set(s, 17, 103, by[i][1]), printf("  %d by %d: %d,", by[i][0], by[i][1], e(sendto(s, big, by[i][0], 0, (void *)&to, tolen))), rd(r);
            set(s, 17, 103, 100);
            for (int i = 0; i < 3; i++) set(r, f ? 41 : 0, (int[]){f ? 49 : 8, f ? 51 : 12, f ? 66 : 13}[i], 1);
            printf("  with others: %d,", e(sendto(s, big, 250, 0, (void *)&to, tolen))), rd(r);
            for (int i = 0; i < 3; i++) set(r, f ? 41 : 0, (int[]){f ? 49 : 8, f ? 51 : 12, f ? 66 : 13}[i], 0);
            sendto(s, big, 250, 0, (void *)&to, tolen), sendto(s, big, 40, 0, (void *)&to, tolen), usleep(20000), ioctl(r, FIONREAD, &n), printf("  ready %d", n);
            printf(", peek %d", e(recv(r, in, 1000, MSG_PEEK))), printf(", peek %d", e(recv(r, in, 120, MSG_PEEK | MSG_TRUNC)));
            set(r, 1, SO_PEEK_OFF, 0);
            for (int i = 0; i < 4; i++) printf(", on %d", e(recv(r, in, 90, MSG_PEEK | MSG_DONTWAIT)));
            set(r, 1, SO_PEEK_OFF, -1), printf(", rest"), rd(r);
            if (f) {
                struct ipv6_mreq m = {.ipv6mr_interface = 1};
                inet_pton(AF_INET6, grp, &m.ipv6mr_multiaddr), setsockopt(r, 41, IPV6_ADD_MEMBERSHIP, &m, sizeof m), set(s, 41, IPV6_MULTICAST_IF, 1);
            } else {
                struct ip_mreqn m = {.imr_ifindex = 1};
                inet_pton(AF_INET, grp, &m.imr_multiaddr), setsockopt(r, 0, IP_ADD_MEMBERSHIP, &m, sizeof m), setsockopt(s, 0, IP_MULTICAST_IF, &m, sizeof m);
            }
            where(f, grp, htons(4000));
            printf("  a group: %d,", e(sendto(s, big, 250, 0, (void *)&to, tolen))), rd(r);
            printf("  a group, too many: %d,", e(sendto(s, big, 12801, 0, (void *)&to, tolen))), rd(r);
            set(s, 17, 103, 1400), printf("  a group, all: %d,", e(sendto(s, big, 65507, 0, (void *)&to, tolen))), rd(r);
            where(f, one, htons(4000));
            for (int n = 65470; n < 65500; n += n == 65475 ? 16 : 1) printf("  %d: %d,", n, e(sendto(s, big, n, 0, (void *)&to, tolen))), rd(r);
            set(s, 17, 103, 100);
            if (!f) where(f, "127.255.255.255", htons(4000)), set(s, 1, SO_BROADCAST, 1), printf("  broadcast: %d,", e(sendto(s, big, 250, 0, (void *)&to, tolen))), rd(r);
        }
        where(f, one, htons(4000)), set(s, 1, SO_NO_CHECK, 1), printf("  SO_NO_CHECK: %d,", e(sendto(s, big, 250, 0, (void *)&to, tolen))), rd(r);
        printf("  small: %d,", e(sendto(s, big, 50, 0, (void *)&to, tolen))), rd(r);
        set(s, 1, SO_NO_CHECK, 0);
        char c[64] = {0};
        struct iovec v = {big, 250};
        struct msghdr m = {&to, tolen, &v, 1, c, CMSG_SPACE(2)};
        struct cmsghdr *h = CMSG_FIRSTHDR(&m);
        h->cmsg_len = CMSG_LEN(2), h->cmsg_level = 17;
        for (int t = 100; t < 106; t++) h->cmsg_type = t, c[16] = 60, printf("  message %d: %d,", t, e(sendmsg(s, &m, 0))), rd(r);
        close(r), close(s);
    }
    int r = socket(AF_INET6, SOCK_DGRAM, 0), s = socket(AF_INET6, SOCK_DGRAM, 0);
    tolen = sizeof(struct sockaddr_in6), where(1, "::", htons(4001)), bind(r, (void *)&to, tolen), set(r, 17, 104, 1), set(s, 17, 103, 100), where(1, "::ffff:127.0.0.1", htons(4001));
    printf("case: mapped\n  250: %d,", e(sendto(s, big, 250, 0, (void *)&to, tolen))), rd(r);
    set(s, 17, 101, 1), printf("  UDP_NO_CHECK6_TX: %d,", e(sendto(s, big, 250, 0, (void *)&to, tolen))), rd(r);
    puts("TEST PASS gsomore");
}
