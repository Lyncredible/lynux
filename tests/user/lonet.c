// All of 127/8 is local, as Linux's lo route: bind, connect and talk
// over TCP and UDP from and to any 127.x.y.z.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static struct sockaddr_in at(const char *ip, int port) {
    struct sockaddr_in a = {AF_INET, htons(port)};
    inet_pton(AF_INET, ip, &a.sin_addr);
    return a;
}
static const char *en(int r) { return r < 0 ? strerrorname_np(errno) : "ok"; }

static void udp(const char *srv, const char *cli) {
    int r = socket(AF_INET, SOCK_DGRAM, 0), s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = at(srv, 46000), b = at(cli ? cli : "0.0.0.0", 0);
    int br = bind(r, (void *)&a, sizeof a);
    int bc = cli ? bind(s, (void *)&b, sizeof b) : 0;
    int n = sendto(s, "hi", 2, 0, (void *)&a, sizeof a);
    struct pollfd p = {r, POLLIN, 0};
    char buf[8] = {0};
    struct sockaddr_in from = {0};
    socklen_t fl = sizeof from;
    int m = poll(&p, 1, 500) > 0 ? recvfrom(r, buf, sizeof buf, 0, (void *)&from, &fl) : -1;
    char f[32] = "-";
    if (m > 0)
        inet_ntop(AF_INET, &from.sin_addr, f, sizeof f);
    printf("udp %s <- %s: bind %s/%s send %d recv %d from %s\n", srv, cli ? cli : "any", en(br), en(bc), n, m, f);
    close(r);
    close(s);
}

static void tcp(const char *srv, const char *dst) {
    int l = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = at(srv, 46001), d = at(dst, 46001);
    int br = bind(l, (void *)&a, sizeof a);
    listen(l, 1);
    int cr = connect(c, (void *)&d, sizeof d);
    char peer[32] = "-", local[32] = "-";
    if (cr == 0) {
        int s = accept(l, NULL, NULL);
        struct sockaddr_in x;
        socklen_t xl = sizeof x;
        getsockname(c, (void *)&x, &xl);
        inet_ntop(AF_INET, &x.sin_addr, local, sizeof local);
        xl = sizeof x;
        getpeername(c, (void *)&x, &xl);
        inet_ntop(AF_INET, &x.sin_addr, peer, sizeof peer);
        // The connection outlives its listener (and its hold on 127.x).
        close(l);
        l = -1;
        write(c, "x", 1);
        char ch = 0;
        read(s, &ch, 1);
        printf("tcp listen %s connect %s: bind %s connect ok local %s peer %s data %c\n", srv, dst, en(br), local, peer, ch);
        close(s);
    } else {
        printf("tcp listen %s connect %s: bind %s connect %s\n", srv, dst, en(br), strerrorname_np(errno));
    }
    close(c);
    if (l >= 0)
        close(l);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    ioctl(s, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    ioctl(s, SIOCSIFFLAGS, &ifr);
    udp("127.0.0.2", NULL);
    udp("127.0.0.2", "127.0.0.3");
    udp("127.1.2.3", "127.0.0.1");
    udp("127.0.0.1", "127.255.255.254");
    tcp("127.0.0.2", "127.0.0.2");
    tcp("0.0.0.0", "127.4.5.6");
    tcp("127.0.0.1", "127.0.0.2");
    int x = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in bad = at("128.0.0.1", 0);
    printf("bind 128.0.0.1: %s\n", en(bind(x, (void *)&bad, sizeof bad)));
    // Many addresses at once: 40 receivers, each sent one datagram.
    {
        int fds[40], got = 0, bound = 0;
        for (int i = 0; i < 40; i++) {
            char a[32];
            snprintf(a, sizeof a, "127.0.%d.%d", 10 + i / 8, 1 + i % 8);
            fds[i] = socket(AF_INET, SOCK_DGRAM, 0);
            struct sockaddr_in sa = at(a, 7000);
            bound += bind(fds[i], (void *)&sa, sizeof sa) == 0;
        }
        int tx = socket(AF_INET, SOCK_DGRAM, 0);
        for (int i = 0; i < 40; i++) {
            char a[32];
            snprintf(a, sizeof a, "127.0.%d.%d", 10 + i / 8, 1 + i % 8);
            struct sockaddr_in sa = at(a, 7000);
            sendto(tx, "y", 1, 0, (void *)&sa, sizeof sa);
        }
        for (int i = 0; i < 40; i++) {
            struct pollfd pf = {fds[i], POLLIN, 0};
            char c;
            if (poll(&pf, 1, 1000) == 1 && recv(fds[i], &c, 1, 0) == 1)
                got++;
            close(fds[i]);
        }
        close(tx);
        printf("40 addresses: bound %d received %d\n", bound, got);
    }
    // Raw ICMP echo to 127.0.0.2: the reply comes from it.
    {
        int r = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
        struct sockaddr_in to = at("127.0.0.2", 0);
        unsigned char m[16] = {ICMP_ECHO, 0, 0, 0, 0x12, 0x34, 0, 1, 'p', 'i', 'n', 'g', 0, 0, 0, 0};
        unsigned sum = 0;
        for (int i = 0; i < 16; i += 2)
            sum += m[i] << 8 | m[i + 1];
        while (sum >> 16)
            sum = (sum & 0xffff) + (sum >> 16);
        sum = ~sum & 0xffff;
        m[2] = sum >> 8;
        m[3] = sum;
        sendto(r, m, sizeof m, 0, (void *)&to, sizeof to);
        int ok = 0;
        char from[32] = "-";
        for (int k = 0; k < 4 && !ok; k++) {
            struct pollfd pf = {r, POLLIN, 0};
            if (poll(&pf, 1, 1000) != 1)
                break;
            unsigned char b[128];
            struct sockaddr_in f;
            socklen_t fl = sizeof f;
            long n = recvfrom(r, b, sizeof b, 0, (void *)&f, &fl);
            int hl = (b[0] & 15) * 4;
            if (n >= hl + 8 && b[hl] == ICMP_ECHOREPLY) {
                ok = 1;
                inet_ntop(AF_INET, &f.sin_addr, from, sizeof from);
            }
        }
        printf("ping 127.0.0.2: %s from %s\n", ok ? "reply" : "none", from);
        close(r);
    }
    printf("TEST PASS lonet\n");
    return 0;
}
