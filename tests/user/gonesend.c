// Datagrams from a bound address that was taken away: to groups, broadcast addresses, and with an interface given.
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
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0), alarm(40);
    unshare(CLONE_NEWNET), c = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_MULTICAST};
    ioctl(c, SIOCSIFFLAGS, &r);
    int yes = 1, l = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in any = at("0.0.0.0", 7000);
    struct ip_mreqn m = {.imr_ifindex = 1};
    inet_pton(AF_INET, "224.1.1.1", &m.imr_multiaddr), setsockopt(l, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m);
    bind(l, (void *)&any, sizeof any), say("rcvbuf", setsockopt(l, SOL_SOCKET, SO_BROADCAST, &yes, 4));
    for (int k = 0; k < 4; k++)
        for (int gone = 0; gone < 2; gone++) {
            const char *from[] = {"10.1.2.3", "10.1.2.255", "0.0.0.0", "10.1.2.3"};
            printf("case: bound to %s%s%s\n", from[k], k == 3 ? " and lo" : "", gone ? ", address gone" : "");
            on(1);
            int s = socket(AF_INET, SOCK_DGRAM, 0);
            struct sockaddr_in f = at(from[k], 0), d;
            setsockopt(s, SOL_SOCKET, SO_BROADCAST, &yes, 4), setsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, &(struct ip_mreqn){.imr_ifindex = 1}, sizeof(struct ip_mreqn));
            if (k == 3) setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, "lo", 3);
            if (bind(s, (void *)&f, sizeof f)) say("bind", -1);
            if (gone) on(0);
            const char *to[] = {"224.1.1.1", "255.255.255.255", "10.1.2.255", "127.255.255.255", "127.0.0.1"};
            for (int i = 0; i < 5; i++) d = at(to[i], 7000), say(to[i], sendto(s, "hello", 5, 0, (void *)&d, sizeof d)), got(l);
            say("127.0.0.1 by lo", with(s, "127.0.0.1", 1, "0.0.0.0")), got(l);
            say("127.0.0.1 from 10.1.2.3", with(s, "127.0.0.1", 0, "10.1.2.3")), got(l);
            say("127.0.0.1 from 10.1.2.3 by lo", with(s, "127.0.0.1", 1, "10.1.2.3")), got(l);
            say("224.1.1.1 from 10.1.2.3 by lo", with(s, "224.1.1.1", 1, "10.1.2.3")), got(l);
            int mtu = -1;
            socklen_t n = 4;
            on(1), d = at("127.0.0.1", 7000), say("connect", connect(s, (void *)&d, sizeof d));
            if (gone) on(0);
            say("mtu", getsockopt(s, IPPROTO_IP, IP_MTU, &mtu, &n)), printf("  %d\n", mtu);
            say("send", send(s, "hello", 5, 0)), got(l), close(s);
        }
    for (int gone = 0; gone < 2; gone++)
        for (int raw = 0; raw < 2; raw++) {
            printf("case: a raw socket%s%s\n", raw ? " of IPPROTO_RAW, no header" : "", gone ? ", address gone" : "");
            on(1);
            int s = socket(AF_INET, SOCK_RAW, raw ? IPPROTO_RAW : 200), no = 0;
            struct sockaddr_in f = at("10.1.2.3", 0), d = at("127.0.0.1", 0);
            setsockopt(s, IPPROTO_IP, IP_HDRINCL, &no, 4), bind(s, (void *)&f, sizeof f);
            if (gone) on(0);
            say("send", sendto(s, "hello", 5, 0, (void *)&d, sizeof d)), close(s);
        }
    puts("TEST PASS gonesend");
}
