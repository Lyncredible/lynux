// Raw IP socket edges, as Linux: MSG_OOB, IPPROTO_RAW receiving,
// ICMP6_FILTER lengths, sin6_port as the protocol, IPv6 IPPROTO_RAW
// (header included) and the MTU limit for IP_HDRINCL.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static void show(const char *what, long r) {
    if (r < 0)
        printf("%s: -1 %s\n", what, strerrorname_np(errno));
    else
        printf("%s: %ld\n", what, r);
}
static void lo(int up, int mtu) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r = {0};
    strcpy(r.ifr_name, "lo");
    ioctl(s, SIOCGIFFLAGS, &r);
    if (up)
        r.ifr_flags |= IFF_UP;
    ioctl(s, SIOCSIFFLAGS, &r);
    if (mtu) {
        r.ifr_mtu = mtu;
        show("set lo mtu", ioctl(s, SIOCSIFMTU, &r));
    }
    close(s);
}
// An IPv4 header for 127.0.0.1, protocol `p`, `len` bytes in all.
static int ip4(unsigned char *b, int p, int len) {
    memset(b, 0, len);
    b[0] = 0x45;
    b[8] = 64;
    b[9] = p;
    b[12] = 127, b[15] = 1;
    b[16] = 127, b[19] = 1;
    return len;
}

int main(void) {
    printf("first\n");
    lo(1, 0);
    struct sockaddr_in a4 = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    char buf[4096];

    int i4 = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    int i6 = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    unsigned char ping[8] = {8, 0, 0xf7, 0xff, 0, 0, 0, 0};
    show("v4 send oob", sendto(i4, ping, 8, MSG_OOB, (void *)&a4, sizeof a4));
    show("v4 recv oob", recv(i4, buf, sizeof buf, MSG_OOB | MSG_DONTWAIT));
    unsigned char ping6[8] = {128, 0, 0, 0, 0, 0, 0, 0};
    show("v6 send oob", sendto(i6, ping6, 8, MSG_OOB, (void *)&a6, sizeof a6));
    show("v6 recv oob", recv(i6, buf, sizeof buf, MSG_OOB | MSG_DONTWAIT));

    // ICMP6_FILTER: short sets are partial copies; gets clamp.
    struct icmp6_filter f;
    memset(&f, 0xff, sizeof f);
    show("filter6 set full", setsockopt(i6, IPPROTO_ICMPV6, ICMP6_FILTER, &f, sizeof f));
    unsigned z[2] = {0, 0};
    show("filter6 set 8", setsockopt(i6, IPPROTO_ICMPV6, ICMP6_FILTER, z, 8));
    show("filter6 set 0", setsockopt(i6, IPPROTO_ICMPV6, ICMP6_FILTER, z, 0));
    show("filter6 set 40", setsockopt(i6, IPPROTO_ICMPV6, ICMP6_FILTER, buf, 40));
    memset(&f, 0xff, sizeof f);
    setsockopt(i6, IPPROTO_ICMPV6, ICMP6_FILTER, &f, sizeof f);
    setsockopt(i6, IPPROTO_ICMPV6, ICMP6_FILTER, z, 8);
    unsigned got[10];
    memset(got, 0xaa, sizeof got);
    socklen_t l = sizeof got;
    show("filter6 get", getsockopt(i6, IPPROTO_ICMPV6, ICMP6_FILTER, got, &l));
    printf("filter6 len %u words %08x %08x %08x %08x %08x\n", l, got[0], got[1], got[2], got[7], got[8]);
    l = 4;
    show("filter6 get 4", getsockopt(i6, IPPROTO_ICMPV6, ICMP6_FILTER, got, &l));
    printf("filter6 len %u\n", l);
    // Allow all again.
    memset(&f, 0, sizeof f);
    setsockopt(i6, IPPROTO_ICMPV6, ICMP6_FILTER, &f, sizeof f);

    // sin6_port as the protocol.
    int u6 = socket(AF_INET6, SOCK_RAW, 253);
    struct sockaddr_in6 p6 = a6;
    p6.sin6_port = htons(253);
    show("v6 port=proto", sendto(u6, "x", 1, 0, (void *)&p6, sizeof p6));
    p6.sin6_port = htons(254);
    show("v6 port other", sendto(u6, "x", 1, 0, (void *)&p6, sizeof p6));
    p6.sin6_port = htons(300);
    show("v6 port 300", sendto(u6, "x", 1, 0, (void *)&p6, sizeof p6));
    int r6 = socket(AF_INET6, SOCK_RAW, 254);
    p6.sin6_port = htons(254);

    // IPv6 IPPROTO_RAW: the caller's IPv6 header.
    int raw6 = socket(AF_INET6, SOCK_RAW, IPPROTO_RAW);
    int on = 0;
    l = sizeof on;
    show("v6 raw hdrincl get", getsockopt(raw6, IPPROTO_IPV6, 36 /* IPV6_HDRINCL */, &on, &l));
    printf("v6 raw hdrincl %d\n", on);
    unsigned char h6[44] = {0x60, 0, 0, 0, 0, 4, 254, 64};
    memcpy(h6 + 8, &in6addr_loopback, 16);
    memcpy(h6 + 24, &in6addr_loopback, 16);
    memcpy(h6 + 40, "abcd", 4);
    p6.sin6_port = 0;
    show("v6 raw send", sendto(raw6, h6, sizeof h6, 0, (void *)&p6, sizeof p6));
    show("v6 raw short", sendto(raw6, h6, 20, 0, (void *)&p6, sizeof p6));
    usleep(50000);
    long n = recv(r6, buf, sizeof buf, MSG_DONTWAIT);
    printf("proto 254 got %ld %.*s\n", n, n > 0 ? (int)n : 0, buf);
    p6.sin6_port = htons(254);
    show("v6 raw port 254", sendto(raw6, h6, sizeof h6, 0, (void *)&p6, sizeof p6));
    usleep(50000);
    n = recv(r6, buf, sizeof buf, MSG_DONTWAIT);
    printf("proto 254 got %ld %.*s\n", n, n > 0 ? (int)n : 0, buf);

    // IPPROTO_RAW (v4) receives protocol-255 packets.
    int raw4 = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    unsigned char pk[24];
    ip4(pk, 255, 24);
    memcpy(pk + 20, "p255", 4);
    show("v4 send proto 255", sendto(raw4, pk, 24, 0, (void *)&a4, sizeof a4));
    usleep(50000);
    n = recv(raw4, buf, sizeof buf, MSG_DONTWAIT);
    printf("raw4 recv %ld proto %d payload %.4s\n", n, n > 20 ? (unsigned char)buf[9] : -1, n > 20 ? buf + 20 : "");

    // IP_HDRINCL past the device MTU.
    lo(1, 1000);
    static unsigned char big[2000];
    ip4(big, 253, sizeof big);
    show("hdrincl 2000 mtu 1000", sendto(raw4, big, sizeof big, 0, (void *)&a4, sizeof a4));
    show("hdrincl 1000 mtu 1000", sendto(raw4, big, 1000, 0, (void *)&a4, sizeof a4));
    show("hdrincl 1001 mtu 1000", sendto(raw4, big, 1001, 0, (void *)&a4, sizeof a4));
    int p253 = socket(AF_INET, SOCK_RAW, 253);
    show("no hdrincl 2000 mtu 1000", sendto(p253, big, 2000, 0, (void *)&a4, sizeof a4));
    lo(1, 65536);
    printf("TEST PASS rawnits\n");
    return 0;
}
