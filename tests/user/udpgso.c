// UDP_SEGMENT: one send makes several datagrams; UDP_GRO: one receive takes several.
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
static int set(int s, int o, int v) { return e(setsockopt(s, 17, o, &v, 4)); }
static struct sockaddr_storage to;
static socklen_t tolen;
static int snd(int s, int n, int gso, int flags, int ctl) {
    struct iovec v = {big, n};
    char c[64] = {0};
    struct msghdr m = {&to, tolen, &v, 1};
    if (gso >= 0) {
        m.msg_control = c, m.msg_controllen = CMSG_SPACE(ctl);
        struct cmsghdr *h = CMSG_FIRSTHDR(&m);
        h->cmsg_level = 17, h->cmsg_type = 103, h->cmsg_len = CMSG_LEN(ctl);
        *(unsigned short *)CMSG_DATA(h) = gso;
    }
    return e(sendmsg(s, &m, flags));
}
static void rd(int r, int room) {
    for (int k = 0; k < 200; k++) {
        struct pollfd p = {r, POLLIN};
        if (poll(&p, 1, 40) < 1) break;
        char c[100];
        struct iovec v = {in, room};
        struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c};
        int n = recvmsg(r, &m, 0);
        if (n < 0) { printf(" err %d", errno); continue; }
        if (k > 6) { if (k == 7) printf(" ..."); continue; }
        printf(" [%d%s", n, m.msg_flags & MSG_TRUNC ? " cut" : "");
        for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) printf(" %d/%d len %d: %d", h->cmsg_level, h->cmsg_type, (int)h->cmsg_len, *(int *)CMSG_DATA(h));
        printf("]");
    }
    puts("");
}
int main() {
    unshare(CLONE_NEWNET);
    struct ifreq q = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
    for (int i = 0; i < sizeof big; i++) big[i] = i;
    for (int f = 0; f < 2; f++) {
        int a, b;
        int dom = f ? AF_INET6 : AF_INET, r = socket(dom, SOCK_DGRAM, 0), s = socket(dom, SOCK_DGRAM, 0);
        if (!f) ioctl(r, SIOCSIFFLAGS, &q), usleep(50000);
        memset(&to, 0, sizeof to), to.ss_family = dom, tolen = f ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
        if (f) ((struct sockaddr_in6 *)&to)->sin6_addr = in6addr_loopback;
        else ((struct sockaddr_in *)&to)->sin_addr.s_addr = htonl(0x7f000001);
        bind(r, (void *)&to, tolen), getsockname(r, (void *)&to, &tolen);
        int buf = 4 << 20;
        setsockopt(r, 1, SO_RCVBUFFORCE, &buf, 4);
        printf("case: %s, by the option\n", f ? "IPv6" : "IPv4");
        printf("  set %d\n", set(s, 103, 100));
        static const int len[] = {0, 1, 99, 100, 101, 250, 300, 6400, 12800, 12801, 65000};
        for (int i = 0; i < 11; i++) printf("  %d: %d", len[i], snd(s, len[i], -1, 0, 0)), rd(r, 65536);
        a = snd(s, 150, -1, MSG_MORE, 0), b = snd(s, 100, -1, 0, 0), printf("  more: %d %d", a, b), rd(r, 65536);
        printf("  set %d", set(s, 103, 20000)), printf(" 50000: %d", snd(s, 50000, -1, 0, 0)), rd(r, 65536);
        printf("  set %d", set(s, 103, 65535)), printf(" 60000: %d", snd(s, 60000, -1, 0, 0)), rd(r, 65536);
        static const int by[][2] = {{128, 1}, {129, 1}, {1000, 7}, {65507, 1000}, {65507, 512}, {60000, 1472}, {60000, 1473}};
        for (int i = 0; i < 7; i++) set(s, 103, by[i][1]), printf("  %d by %d: %d", by[i][0], by[i][1], snd(s, by[i][0], -1, 0, 0)), rd(r, 65536);
        set(s, 103, 0);
        printf("case: %s, by a control message\n", f ? "IPv6" : "IPv4");
        printf("  250 by 100: %d", snd(s, 250, 100, 0, 2)), rd(r, 65536);
        printf("  250 by 0: %d", snd(s, 250, 0, 0, 2)), rd(r, 65536);
        printf("  an int: %d", snd(s, 250, 100, 0, 4)), rd(r, 65536);
        printf("  a byte: %d", snd(s, 250, 100, 0, 1)), rd(r, 65536);
        set(s, 103, 100), printf("  0 over the option: %d", snd(s, 250, 0, 0, 2)), rd(r, 65536), set(s, 103, 0);
        a = snd(s, 150, 100, MSG_MORE, 2), b = snd(s, 100, 30, 0, 2), printf("  more: %d %d", a, b), rd(r, 65536);
        int one = 1, two = 2;
        setsockopt(s, f ? 41 : 0, f ? 23 : 10, &two, 4);
        printf("  don't fragment, 3000 by 1000: %d", snd(s, 3000, 1000, 0, 2)), rd(r, 65536);
        printf("case: %s, received together\n", f ? "IPv6" : "IPv4");
        printf("  set %d\n", set(r, 104, 1));
        printf("  250 by 100: %d", snd(s, 250, 100, 0, 2)), rd(r, 65536);
        printf("  300 by 100: %d", snd(s, 300, 100, 0, 2)), rd(r, 65536);
        printf("  100 by 100: %d", snd(s, 100, 100, 0, 2)), rd(r, 65536);
        printf("  50: %d", snd(s, 50, -1, 0, 0)), rd(r, 65536);
        printf("  little room: %d", snd(s, 250, 100, 0, 2)), rd(r, 120);
        a = snd(s, 250, 100, 0, 2), b = snd(s, 200, 100, 0, 2), printf("  two sends: %d %d", a, b), rd(r, 65536);
        a = snd(s, 100, -1, 0, 0), b = snd(s, 100, -1, 0, 0), printf("  single ones: %d %d", a, b), rd(r, 65536);
        snd(s, 250, 100, 0, 2), set(r, 104, 0), printf("  off before reading:"), rd(r, 65536);
        connect(s, (void *)&to, tolen), set(s, 103, 100);
        printf("  write: %d", e(write(s, big, 250))), rd(r, 65536);
        set(s, 101, 1), printf("  no checksum: %d", snd(s, 250, -1, 0, 0)), rd(r, 65536), set(s, 101, 0);
        close(r), a = snd(s, 250, -1, 0, 0), b = snd(s, 250, -1, 0, 0), printf("  nobody there: %d %d\n", a, b);
        close(s);
    }
    puts("TEST PASS udpgso");
}
