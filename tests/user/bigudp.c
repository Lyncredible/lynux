// UDP datagrams up to the IPv4/IPv6 limits over loopback (MTU 65536).
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
static char buf[70000], rbuf[70000];
static int pk = -1;
// Frames lo carried since the last call (each frame is seen going out
// and coming in: count the incoming ones).
static int frames(void) {
    int n = 0;
    struct sockaddr_ll from;
    socklen_t fl = sizeof from;
    while (recvfrom(pk, rbuf, sizeof rbuf, MSG_DONTWAIT | MSG_TRUNC, (void *)&from, &fl) >= 0) {
        n += from.sll_pkttype != PACKET_OUTGOING;
        fl = sizeof from;
    }
    return n;
}
static void one(int v6, int len) {
    int fam = v6 ? AF_INET6 : AF_INET;
    int r = socket(fam, SOCK_DGRAM, 0), s = socket(fam, SOCK_DGRAM, 0);
    struct sockaddr_storage a = {0};
    socklen_t al;
    if (v6) {
        struct sockaddr_in6 *x = (void *)&a; x->sin6_family = AF_INET6; x->sin6_addr = in6addr_loopback; x->sin6_port = htons(45000); al = sizeof *x;
    } else {
        struct sockaddr_in *x = (void *)&a; x->sin_family = AF_INET; x->sin_addr.s_addr = htonl(INADDR_LOOPBACK); x->sin_port = htons(45000); al = sizeof *x;
    }
    bind(r, (void *)&a, al);
    for (int i = 0; i < len; i++) buf[i] = i * 7;
    if (pk >= 0)
        frames();
    long n = sendto(s, buf, len, 0, (void *)&a, al);
    int e = errno;
    struct pollfd p = {r, POLLIN, 0};
    int pr = poll(&p, 1, 500);
    long m = pr > 0 ? recv(r, rbuf, sizeof rbuf, MSG_DONTWAIT) : -1;
    int same = m == len && memcmp(buf, rbuf, len) == 0;
    int fr = pk >= 0 ? frames() : -1;
    printf("%s %d: send %ld%s%s recv %ld same %d frames %d\n", v6 ? "v6" : "v4", len, n, n < 0 ? " " : "",
           n < 0 ? strerrorname_np(e) : "", m, same, fr);
    close(r); close(s);
}
int main() {
    setvbuf(stdout, 0, _IONBF, 0);
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    ioctl(s, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    ioctl(s, SIOCSIFFLAGS, &ifr);
    ioctl(s, SIOCGIFMTU, &ifr);
    printf("lo mtu %d\n", ifr.ifr_mtu);
    pk = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_ALL));
    struct sockaddr_ll ll = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL), .sll_ifindex = 1};
    bind(pk, (void *)&ll, sizeof ll);
    int big = 1 << 22;
    setsockopt(pk, SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
    int lens[] = {1400, 1473, 3000, 16000, 65507, 65508};
    for (int i = 0; i < 6; i++)
        one(0, lens[i]);
    // IPv6 counts only the payload. Above the loopback MTU, expect fragments.
    int lens6[] = {1400, 1473, 3000, 16000, 65487, 65488, 65489, 65526, 65527, 65528};
    for (size_t i = 0; i < sizeof lens6 / sizeof *lens6; i++)
        one(1, lens6[i]);
    printf("TEST PASS bigudp\n");
}
