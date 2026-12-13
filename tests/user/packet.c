// AF_PACKET sockets on lo: creation, bind, getsockname, capture of both
// directions, SOCK_DGRAM, sending raw and cooked frames, filters,
// PACKET_AUXDATA, PACKET_STATISTICS, privilege.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static void lo_up(void) {
    struct ifreq ifr = {0};
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    strcpy(ifr.ifr_name, "lo");
    ioctl(s, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    ioctl(s, SIOCSIFFLAGS, &ifr);
    close(s);
}
static void res(const char *what, long r) {
    printf("%s: %ld %s\n", what, r, r < 0 ? strerrorname_np(errno) : "");
}
static const char *pt(int t) {
    static const char *n[] = {"HOST", "BROADCAST", "MULTICAST", "OTHERHOST", "OUTGOING"};
    return t < 5 ? n[t] : "?";
}
static unsigned short csum(const void *p, int n) {
    const unsigned char *b = p;
    unsigned s = 0;
    for (int i = 0; i + 1 < n; i += 2)
        s += b[i] << 8 | b[i + 1];
    if (n & 1)
        s += b[n - 1] << 8;
    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);
    return ~s;
}
// One frame from `s`, described.
static void settle(int s) {
    struct pollfd p = {s, POLLIN, 0};
    poll(&p, 1, 300);
}
static int show(int s, const char *what) {
    unsigned char b[2048];
    settle(s);
    struct sockaddr_ll a;
    socklen_t al = sizeof a;
    memset(&a, 0xee, sizeof a);
    int n = recvfrom(s, b, sizeof b, MSG_DONTWAIT, (void *)&a, &al);
    if (n < 0) {
        printf("%s: none %s\n", what, strerrorname_np(errno));
        return n;
    }
    printf("%s: len %d namelen %u family %d proto %04x ifindex %d hatype %d pkttype %s halen %d addr %02x%02x%02x%02x%02x%02x first %02x\n",
           what, n, al, a.sll_family, ntohs(a.sll_protocol), a.sll_ifindex, a.sll_hatype, pt(a.sll_pkttype), a.sll_halen,
           a.sll_addr[0], a.sll_addr[1], a.sll_addr[2], a.sll_addr[3], a.sll_addr[4], a.sll_addr[5], b[0]);
    return n;
}
static void drain(int s) {
    char b[2048];
    settle(s);
    while (recv(s, b, sizeof b, MSG_DONTWAIT) >= 0)
        ;
}

int main(void) {
    printf("first\n");
    lo_up();
    int lo = if_nametoindex("lo");
    printf("lo index %d\n", lo);
    res("stream", socket(AF_PACKET, SOCK_STREAM, htons(ETH_P_ALL)));
    res("seqpacket", socket(AF_PACKET, SOCK_SEQPACKET, 0));
    int raw = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    res("raw", raw >= 0 ? 0 : -1);
    struct sockaddr_ll a = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL), .sll_ifindex = lo};
    res("bind short", bind(raw, (void *)&a, 8));
    struct sockaddr_ll bad = a;
    bad.sll_ifindex = 999;
    res("bind no dev", bind(raw, (void *)&bad, sizeof bad));
    bad = a;
    bad.sll_family = AF_INET;
    res("bind family", bind(raw, (void *)&bad, sizeof bad));
    res("bind lo", bind(raw, (void *)&a, sizeof a));
    struct sockaddr_ll g;
    socklen_t gl = sizeof g;
    memset(&g, 0xee, sizeof g);
    getsockname(raw, (void *)&g, &gl);
    printf("name: len %u family %d proto %04x ifindex %d hatype %d pkttype %d halen %d addr %02x%02x%02x%02x%02x%02x\n", gl, g.sll_family,
           ntohs(g.sll_protocol), g.sll_ifindex, g.sll_hatype, g.sll_pkttype, g.sll_halen, g.sll_addr[0], g.sll_addr[1], g.sll_addr[2],
           g.sll_addr[3], g.sll_addr[4], g.sll_addr[5]);
    int dg = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP));
    struct sockaddr_ll ad = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_IP), .sll_ifindex = lo};
    res("bind dgram", bind(dg, (void *)&ad, sizeof ad));
    int unbound = socket(AF_PACKET, SOCK_DGRAM, 0);

    // UDP over lo: seen leaving and arriving.
    drain(raw);
    drain(dg);
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    bind(u, (void *)&to, sizeof to);
    socklen_t tl = sizeof to;
    getsockname(u, (void *)&to, &tl);
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    sendto(c, "payload", 7, 0, (void *)&to, sizeof to);
    show(raw, "raw 1");
    show(raw, "raw 2");
    show(raw, "raw 3");
    show(dg, "dgram 1");
    show(dg, "dgram 2");
    show(unbound, "proto 0");
    char ub[64];
    settle(u);
    printf("udp got %zd\n", recv(u, ub, sizeof ub, MSG_DONTWAIT));

    // MSG_TRUNC and short buffers.
    sendto(c, "payload", 7, 0, (void *)&to, sizeof to);
    unsigned char tb[10];
    int n = recv(raw, tb, sizeof tb, MSG_DONTWAIT | MSG_TRUNC);
    printf("trunc: %d\n", n);
    n = recv(raw, tb, sizeof tb, MSG_DONTWAIT);
    printf("short: %d\n", n);
    drain(raw);
    drain(dg);
    recv(u, ub, sizeof ub, MSG_DONTWAIT);

    // A raw frame sent on lo reaches the UDP socket.
    unsigned char f[64] = {0};
    memset(f, 0, 12);
    f[12] = 0x08;
    unsigned char *ip = f + 14;
    ip[0] = 0x45;
    ip[3] = 20 + 8 + 4;
    ip[6] = 0x40;
    ip[8] = 64;
    ip[9] = 17;
    memcpy(ip + 12, &(in_addr_t){htonl(INADDR_LOOPBACK)}, 4);
    memcpy(ip + 16, &(in_addr_t){htonl(INADDR_LOOPBACK)}, 4);
    unsigned short ck = csum(ip, 20);
    ip[10] = ck >> 8;
    ip[11] = ck;
    unsigned char *ud = ip + 20;
    ud[0] = 0x30;
    ud[1] = 0x39;
    memcpy(ud + 2, &to.sin_port, 2);
    ud[5] = 12;
    memcpy(ud + 8, "rawf", 4);
    struct sockaddr_ll sa = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_IP), .sll_ifindex = lo, .sll_halen = 6};
    res("send raw", sendto(raw, f, 14 + 32, 0, (void *)&sa, sizeof sa));
    memset(ub, 0, sizeof ub);
    settle(u);
    n = recv(u, ub, sizeof ub, MSG_DONTWAIT);
    printf("udp from raw frame: %d %.4s\n", n, ub);
    show(raw, "raw sent 1");
    show(raw, "raw sent 2");
    drain(dg);
    // Cooked: the kernel builds the link header.
    res("send dgram", sendto(dg, ip, 32, 0, (void *)&sa, sizeof sa));
    memset(ub, 0, sizeof ub);
    settle(u);
    n = recv(u, ub, sizeof ub, MSG_DONTWAIT);
    printf("udp from dgram: %d %.4s\n", n, ub);
    drain(raw);
    drain(dg);
    res("send no addr unbound", sendto(unbound, ip, 32, 0, NULL, 0));
    struct sockaddr_ll nodev = sa;
    nodev.sll_ifindex = 999;
    res("send bad dev", sendto(raw, f, 46, 0, (void *)&nodev, sizeof nodev));
    res("send short addr", sendto(raw, f, 46, 0, (void *)&sa, 8));
    res("send runt", sendto(raw, f, 10, 0, (void *)&sa, sizeof sa));
    static unsigned char big[70000];
    res("send big", sendto(raw, big, 1600, 0, (void *)&sa, sizeof sa));
    recv(u, ub, sizeof ub, MSG_DONTWAIT);
    drain(raw);
    drain(dg);

    // IPv6 over lo is not martian: a raw frame reaches the UDP socket.
    {
        int u6 = socket(AF_INET6, SOCK_DGRAM, 0);
        struct sockaddr_in6 t6 = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
        bind(u6, (void *)&t6, sizeof t6);
        socklen_t l6 = sizeof t6;
        getsockname(u6, (void *)&t6, &l6);
        unsigned char g[14 + 40 + 12] = {0};
        g[12] = 0x86;
        g[13] = 0xdd;
        unsigned char *h = g + 14;
        h[0] = 0x60;
        h[5] = 12;
        h[6] = 17;
        h[7] = 64;
        h[23] = 1;
        h[39] = 1;
        unsigned char *q = h + 40;
        q[0] = 0x30;
        q[1] = 0x39;
        memcpy(q + 2, &t6.sin6_port, 2);
        q[5] = 12;
        memcpy(q + 8, "six!", 4);
        // Pseudo-header checksum.
        unsigned char ph[40 + 12] = {0};
        memcpy(ph, h + 8, 32);
        ph[35] = 12;
        ph[39] = 17;
        memcpy(ph + 40, q, 12);
        unsigned short k = csum(ph, sizeof ph);
        q[6] = k >> 8;
        q[7] = k;
        struct sockaddr_ll s6 = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_IPV6), .sll_ifindex = lo, .sll_halen = 6};
        res("send raw v6", sendto(raw, g, sizeof g, 0, (void *)&s6, sizeof s6));
        memset(ub, 0, sizeof ub);
        settle(u6);
        n = recv(u6, ub, sizeof ub, MSG_DONTWAIT);
        printf("udp6 from raw frame: %d %.4s\n", n, ub);
        show(raw, "raw v6 1");
        show(raw, "raw v6 2");
        close(u6);
    }

    // Filter: only IPv6.
    struct sock_filter v6[] = {BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_IPV6, 0, 1),
                               BPF_STMT(BPF_RET | BPF_K, 0xffff), BPF_STMT(BPF_RET | BPF_K, 0)};
    struct sock_fprog fp = {4, v6};
    res("filter", setsockopt(raw, SOL_SOCKET, SO_ATTACH_FILTER, &fp, sizeof fp));
    sendto(c, "payload", 7, 0, (void *)&to, sizeof to);
    show(raw, "filtered");
    // Truncating filter.
    struct sock_filter t20[] = {BPF_STMT(BPF_RET | BPF_K, 20)};
    struct sock_fprog ft = {1, t20};
    setsockopt(raw, SOL_SOCKET, SO_ATTACH_FILTER, &ft, sizeof ft);
    sendto(c, "payload", 7, 0, (void *)&to, sizeof to);
    show(raw, "snap 20");
    drain(raw);
    int zero = 0;
    setsockopt(raw, SOL_SOCKET, SO_DETACH_FILTER, &zero, 4);
    recv(u, ub, sizeof ub, MSG_DONTWAIT);
    recv(u, ub, sizeof ub, MSG_DONTWAIT);

    // PACKET_AUXDATA.
    int one = 1;
    res("auxdata", setsockopt(dg, SOL_PACKET, PACKET_AUXDATA, &one, 4));
    sendto(c, "payload", 7, 0, (void *)&to, sizeof to);
    char cb[256];
    unsigned char db[256];
    struct iovec iov = {db, sizeof db};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb};
    settle(dg);
    n = recvmsg(dg, &m, MSG_DONTWAIT);
    printf("aux recv %d\n", n);
    for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) {
        struct tpacket_auxdata *x = (void *)CMSG_DATA(h);
        printf("cmsg level %d type %d len %zu status %x len %u snap %u mac %u net %u\n", h->cmsg_level, h->cmsg_type, h->cmsg_len,
               x->tp_status, x->tp_len, x->tp_snaplen, x->tp_mac, x->tp_net);
    }
    drain(raw);
    recv(u, ub, sizeof ub, MSG_DONTWAIT);

    // Statistics (reset on read).
    struct tpacket_stats st;
    socklen_t sl = sizeof st;
    res("stats", getsockopt(raw, SOL_PACKET, PACKET_STATISTICS, &st, &sl));
    printf("packets>0 %d drops %u len %u\n", st.tp_packets > 0, st.tp_drops, sl);
    sl = sizeof st;
    getsockopt(raw, SOL_PACKET, PACKET_STATISTICS, &st, &sl);
    printf("after reset packets %u\n", st.tp_packets);
    struct packet_mreq mr = {.mr_ifindex = lo, .mr_type = PACKET_MR_PROMISC};
    res("promisc", setsockopt(raw, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof mr));
    res("drop promisc", setsockopt(raw, SOL_PACKET, PACKET_DROP_MEMBERSHIP, &mr, sizeof mr));
    int v = 0;
    socklen_t vl = 4;
    res("get version", getsockopt(raw, SOL_PACKET, PACKET_VERSION, &v, &vl));
    printf("version %d\n", v);
    res("bad level opt", setsockopt(raw, SOL_PACKET, 999, &one, 4));
    int ty;
    socklen_t tyl = 4;
    getsockopt(dg, SOL_SOCKET, SO_TYPE, &ty, &tyl);
    printf("so_type %d\n", ty);
    getsockopt(raw, SOL_SOCKET, SO_PROTOCOL, &ty, &tyl);
    printf("so_protocol %04x\n", ty);
    getsockopt(raw, SOL_SOCKET, SO_DOMAIN, &ty, &tyl);
    printf("so_domain %d\n", ty);

    // Unprivileged: EPERM.
    if (fork() == 0) {
        setuid(1000);
        res("unprivileged", socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)));
        _exit(0);
    }
    wait(NULL);
    printf("TEST PASS packet\n");
    return 0;
}
