// IP_TOS and IPV6_TCLASS on TCP segments over lo, as a packet socket sees
// them: the ECN bits are masked, an accepted socket inherits the
// listener's (its SYN-ACK too), and a change applies to later segments.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

// The TCP checksum over IPv4 addresses `src`, `dst` (network order).
static unsigned short tcp4sum(const unsigned char *seg, int len, unsigned src, unsigned dst) {
    unsigned long sum = 0;
    const unsigned char *a = (void *)&src, *b = (void *)&dst;
    sum += (a[0] << 8 | a[1]) + (a[2] << 8 | a[3]) + (b[0] << 8 | b[1]) + (b[2] << 8 | b[3]) + 6 + len;
    for (int i = 0; i + 1 < len; i += 2)
        sum += seg[i] << 8 | seg[i + 1];
    if (len & 1)
        sum += seg[len - 1] << 8;
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return ~sum;
}

#define OOW_SEQ 0x12345678u

// An out-of-window ACK from the client's port to the server, sent with the
// client's TOS (0x28): the server answers it at once with an ACK.
static void inject4(int cport, int sport) {
    int r = socket(AF_INET, SOCK_RAW, IPPROTO_TCP), tos = 0x28;
    setsockopt(r, IPPROTO_IP, IP_TOS, &tos, sizeof tos);
    unsigned char seg[20] = {cport >> 8, cport, sport >> 8, sport};
    for (int i = 0; i < 4; i++)
        seg[4 + i] = (unsigned char)(OOW_SEQ >> (24 - 8 * i));
    seg[12] = 5 << 4;
    seg[13] = 0x10; // ACK
    seg[14] = 0x10; // window
    unsigned lo = htonl(INADDR_LOOPBACK);
    unsigned short c = tcp4sum(seg, 20, lo, lo);
    seg[16] = c >> 8, seg[17] = c;
    struct sockaddr_in d = {.sin_family = AF_INET, .sin_addr.s_addr = lo};
    if (sendto(r, seg, 20, 0, (void *)&d, sizeof d) != 20)
        printf("inject: errno %d\n", errno);
    close(r);
}

// Per side: the TOS of its SYN, then each change.
struct side {
    char log[256];
    int last, syn;
};

static void note(struct side *s, int tos, int syn) {
    if (syn)
        s->syn = tos;
    if (tos != s->last) {
        snprintf(s->log + strlen(s->log), sizeof s->log - strlen(s->log), " %#x", tos);
        s->last = tos;
    }
}

// A listener of family `lfam` (wildcard when `any`) with IP_TOS 0x48
// (and IPV6_TCLASS 0x60 when AF_INET6), a client of family `fam` with
// 0x29 in its family's option.
static void run(int fam, int lfam, int any, const char *tag) {
    int v6 = fam == AF_INET6;
    int level = v6 ? IPPROTO_IPV6 : IPPROTO_IP, name = v6 ? IPV6_TCLASS : IP_TOS;
    static int next = 43000;
    int port = next++;
    int cap = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_ALL));
    struct sockaddr_ll ll = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL), .sll_ifindex = 1};
    bind(cap, (void *)&ll, sizeof ll);
    struct sockaddr_storage a = {0};
    socklen_t al;
    if (v6) {
        struct sockaddr_in6 *p = (void *)&a;
        p->sin6_family = AF_INET6;
        p->sin6_port = htons(port);
        p->sin6_addr = in6addr_loopback;
        al = sizeof *p;
    } else {
        struct sockaddr_in *p = (void *)&a;
        p->sin_family = AF_INET;
        p->sin_port = htons(port);
        p->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        al = sizeof *p;
    }
    int l = socket(lfam, SOCK_STREAM, 0), one = 1, v = 0x48;
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    setsockopt(l, IPPROTO_IP, IP_TOS, &v, sizeof v);
    if (lfam == AF_INET6) {
        v = 0x60;
        setsockopt(l, IPPROTO_IPV6, IPV6_TCLASS, &v, sizeof v);
    }
    struct sockaddr_storage la = a;
    socklen_t lal = al;
    if (any && lfam == AF_INET6) {
        struct sockaddr_in6 w = {.sin6_family = AF_INET6, .sin6_port = htons(port), .sin6_addr = in6addr_any};
        memcpy(&la, &w, sizeof w);
        lal = sizeof w;
    }
    if (bind(l, (void *)&la, lal) || listen(l, 1))
        printf("%s listener: errno %d\n", tag, errno);
    int s = socket(fam, SOCK_STREAM, 0);
    v = 0x29; // ECN bits: TCP's own
    setsockopt(s, level, name, &v, sizeof v);
    socklen_t vl = sizeof v;
    getsockopt(s, level, name, &v, &vl);
    printf("%s client set 0x29 reads %#x\n", tag, v);
    connect(s, (void *)&a, al);
    int t = accept(l, 0, 0);
    vl = sizeof v;
    getsockopt(t, IPPROTO_IP, IP_TOS, &v, &vl);
    printf("%s accepted IP_TOS %#x", tag, v);
    if (lfam == AF_INET6) {
        vl = sizeof v;
        getsockopt(t, IPPROTO_IPV6, IPV6_TCLASS, &v, &vl);
        printf(" IPV6_TCLASS %#x", v);
    }
    printf("\n");
    char b[16];
    write(s, "hi", 2);
    read(t, b, 2);
    write(t, "yo", 2);
    read(s, b, 2);
    // The accepted socket's own family's option for its peer.
    v = 0x88;
    setsockopt(t, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_TCLASS : IP_TOS, &v, sizeof v);
    write(t, "z", 1);
    read(s, b, 1);
    if (!v6) {
        struct sockaddr_in me;
        socklen_t ml = sizeof me;
        getsockname(s, (void *)&me, &ml);
        inject4(ntohs(me.sin_port), port);
        usleep(100000);
    }
    close(s);
    close(t);
    close(l);
    usleep(200000);
    struct side cl = {.last = -1, .syn = -1}, sv = {.last = -1, .syn = -1};
    int injected = 0, reply = -1;
    unsigned char p[2048];
    struct sockaddr_ll from;
    socklen_t fl;
    struct pollfd pf = {cap, POLLIN};
    while (poll(&pf, 1, 300) > 0) {
        fl = sizeof from;
        int n = recvfrom(cap, p, sizeof p, 0, (void *)&from, &fl);
        if (from.sll_pkttype == PACKET_OUTGOING)
            continue;
        int tos, th;
        if (!v6 && ntohs(from.sll_protocol) == ETH_P_IP && n >= 40 && p[9] == 6) {
            tos = p[1];
            th = (p[0] & 15) * 4;
        } else if (v6 && ntohs(from.sll_protocol) == ETH_P_IPV6 && n >= 60 && p[6] == 6) {
            tos = (p[0] & 15) << 4 | p[1] >> 4;
            th = 40;
        } else
            continue;
        int sport = p[th] << 8 | p[th + 1], dport = p[th + 2] << 8 | p[th + 3];
        if (sport != port && dport != port)
            continue;
        unsigned seq = (unsigned)p[th + 4] << 24 | p[th + 5] << 16 | p[th + 6] << 8 | p[th + 7];
        if (dport == port && seq == OOW_SEQ)
            injected = 1;
        else if (sport == port && injected && reply < 0)
            reply = tos;
        note(sport == port ? &sv : &cl, tos, p[th + 13] & 2);
    }
    close(cap);
    printf("%s client SYN %#x, segments:%s\n", tag, cl.syn, cl.log);
    printf("%s server SYN-ACK %#x, segments:%s\n", tag, sv.syn, sv.log);
    if (!v6)
        printf("%s reply to an out-of-window segment: %#x\n", tag, reply);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    ioctl(c, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    ioctl(c, SIOCSIFFLAGS, &ifr);
    run(AF_INET, AF_INET, 0, "v4");
    run(AF_INET6, AF_INET6, 0, "v6");
    // An IPv4 client of a dual-stack wildcard listener: IP_TOS applies.
    run(AF_INET, AF_INET6, 1, "v4 to v6 any");
    run(AF_INET6, AF_INET6, 1, "v6 to v6 any");
    printf("TEST PASS tcptos\n");
    return 0;
}
