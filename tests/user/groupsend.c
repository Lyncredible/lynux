// Sources of datagrams to groups and 255.255.255.255: given, bound, connected or picked.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
static int c;
static void set(int what, const char *a) {
    struct ifreq r = {0};
    struct sockaddr_in *s = (void *)&r.ifr_addr;
    strcpy(r.ifr_name, "lo:1"), s->sin_family = AF_INET, inet_pton(AF_INET, a, &s->sin_addr);
    if (ioctl(c, what, &r)) printf("  set %s: %s\n", a, strerror(errno));
}
static void on(int y) {
    if (!y) return set(SIOCSIFADDR, "0.0.0.0");
    set(SIOCSIFADDR, "10.1.2.3"), set(SIOCSIFNETMASK, "255.255.255.0"), set(SIOCSIFBRDADDR, "10.1.2.255");
}
static void say(const char *w, long n) { printf("  %s: %ld %s\n", w, n, n < 0 ? strerror(errno) : ""); }
static struct sockaddr_in at(const char *a, int port) { struct sockaddr_in s = {.sin_family = AF_INET, .sin_port = htons(port)}; inet_pton(AF_INET, a, &s.sin_addr); return s; }
static long with(int s, const char *to, int ifi, const char *src) {
    struct sockaddr_in d = at(to, 7000);
    char b[CMSG_SPACE(sizeof(struct in_pktinfo))] = {0};
    struct msghdr m = {.msg_name = &d, .msg_namelen = sizeof d, .msg_iov = &(struct iovec){"hello", 5}, .msg_iovlen = 1, .msg_control = b, .msg_controllen = sizeof b};
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = IPPROTO_IP, h->cmsg_type = IP_PKTINFO, h->cmsg_len = CMSG_LEN(sizeof(struct in_pktinfo));
    struct in_pktinfo *p = (void *)CMSG_DATA(h);
    p->ipi_ifindex = ifi, inet_pton(AF_INET, src, &p->ipi_spec_dst);
    return sendmsg(s, &m, 0);
}
static void got(int l) {
    char b[100];
    struct sockaddr_in f = {0};
    socklen_t n = sizeof f;
    int k = 0;
    for (usleep(30000); recvfrom(l, b, 100, MSG_DONTWAIT, (void *)&f, &n) > 0; k++) printf("  arrived from %s\n", inet_ntoa(f.sin_addr));
    if (!k) puts("  nothing arrived");
}
static void pingers(void) { FILE *f = fopen("/proc/sys/net/ipv4/ping_group_range", "w"); if (f) fputs("0 100", f), fclose(f); }
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0), alarm(40);
    unshare(CLONE_NEWNET), pingers(), c = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_MULTICAST};
    ioctl(c, SIOCSIFFLAGS, &r);
    int yes = 1, l = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in any = at("0.0.0.0", 7000);
    struct ip_mreqn m = {.imr_ifindex = 1};
    inet_pton(AF_INET, "224.1.1.1", &m.imr_multiaddr), setsockopt(l, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m);
    bind(l, (void *)&any, sizeof any), say("rcvbuf", setsockopt(l, SOL_SOCKET, SO_BROADCAST, &yes, 4));
    struct { const char *bind; int gone, mcif, conn; } t[] = {{"10.1.2.3", 1, 1}, {"10.1.2.3", 1, 0}, {0, 0, 0}, {0, 0, 1}, {0, 1, 1}, {0, 1, 0}, {"127.0.0.1", 0, 0}, {0, 1, 1, 1}, {0, 0, 1, 1}, {0, 1, 0, 1}, {"127.0.0.1", 1, 0, 1}};
    for (int k = 0; k < sizeof t / sizeof *t; k++) {
        printf("case: bound to %s%s%s%s\n", t[k].bind ?: "none", t[k].gone ? ", address gone" : "", t[k].mcif ? ", IP_MULTICAST_IF" : "", t[k].conn ? ", connected to a group" : "");
        on(1);
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in f = at(t[k].bind ?: "0.0.0.0", 0), d = at("224.1.1.1", 7000);
        socklen_t n = sizeof f;
        setsockopt(s, SOL_SOCKET, SO_BROADCAST, &yes, 4);
        if (t[k].mcif) setsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, &(struct ip_mreqn){.imr_ifindex = 1}, sizeof(struct ip_mreqn));
        if (t[k].bind) bind(s, (void *)&f, sizeof f);
        if (t[k].gone) on(0);
        if (t[k].conn) {
            say("connect", connect(s, (void *)&d, sizeof d)), getsockname(s, (void *)&f, &n), printf("  name %s\n", inet_ntoa(f.sin_addr));
            say("send", send(s, "hello", 5, 0)), got(l);
        }
        say("224.1.1.1", sendto(s, "hello", 5, 0, (void *)&d, sizeof d)), got(l);
        d = at("127.0.0.1", 7000), say("127.0.0.1", sendto(s, "hello", 5, 0, (void *)&d, sizeof d)), got(l);
        const char *to[] = {"224.1.1.1", "255.255.255.255"};
        for (int i = 0; i < 2; i++)
            for (int by = 0; by < 2; by++) {
                char w[60];
                sprintf(w, "%s from 127.0.0.1%s", to[i], by ? " by lo" : ""), say(w, with(s, to[i], by, "127.0.0.1")), got(l);
                sprintf(w, "%s from 10.1.2.3%s", to[i], by ? " by lo" : ""), say(w, with(s, to[i], by, "10.1.2.3")), got(l);
                sprintf(w, "%s from any%s", to[i], by ? " by lo" : ""), say(w, with(s, to[i], by, "0.0.0.0")), got(l);
            }
        close(s);
    }
    int one = 1;
    for (int raw = 0; raw < 3; raw++)
        for (int gone = 0; gone < 2; gone++) {
            printf("case: a %s socket%s\n", (char *[]){"ping", "raw", "raw, own header"}[raw], gone ? ", address gone" : "");
            on(1);
            unsigned char h[28] = {0x45, 0, 0, 28, 0, 0, 0, 0, 1, 200, 0, 0, 9, 9, 9, 9, 224, 1, 1, 1}, e[8] = {8};
            int s = socket(AF_INET, raw ? SOCK_RAW : SOCK_DGRAM, raw ? 200 : IPPROTO_ICMP), r = socket(AF_INET, SOCK_RAW, raw ? 200 : IPPROTO_ICMP);
            if (raw == 2) setsockopt(s, IPPROTO_IP, IP_HDRINCL, &one, 4);
            setsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, &(struct ip_mreqn){.imr_ifindex = 1}, sizeof(struct ip_mreqn));
            if (gone) on(0);
            const char *to[] = {"224.1.1.1", "127.0.0.1"}, *src[] = {0, "10.1.2.3", "127.0.0.1", "9.9.9.9"};
            for (int i = 0; i < 2; i++)
                for (int j = 0; j < 4; j++) {
                    struct sockaddr_in d = at(to[i], 0);
                    char b[CMSG_SPACE(sizeof(struct in_pktinfo))] = {0}, w[60];
                    void *data = raw == 2 ? h : e;
                    memcpy(h + 16, &d.sin_addr, 4), memset(h + 12, 0, 4);
                    struct msghdr m = {.msg_name = &d, .msg_namelen = sizeof d, .msg_iov = &(struct iovec){data, raw == 2 ? 28 : 8}, .msg_iovlen = 1, .msg_control = src[j] ? b : 0, .msg_controllen = src[j] ? sizeof b : 0};
                    struct cmsghdr *c = (void *)b;
                    c->cmsg_type = IP_PKTINFO, c->cmsg_len = CMSG_LEN(sizeof(struct in_pktinfo));
                    if (src[j]) inet_pton(AF_INET, src[j], &((struct in_pktinfo *)CMSG_DATA(c))->ipi_spec_dst);
                    sprintf(w, "%s from %s", to[i], src[j] ?: "any"), say(w, sendmsg(s, &m, 0)), usleep(20000);
                    unsigned char g[200];
                    int k = 0;
                    while (recv(r, g, 200, MSG_DONTWAIT) > 0) if (raw || g[20] == 8) k++, printf("  arrived from %d.%d.%d.%d\n", g[12], g[13], g[14], g[15]);
                    if (!k) puts("  nothing arrived");
                }
            close(s), close(r);
        }
    puts("TEST PASS groupsend");
}
