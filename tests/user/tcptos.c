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

static void run(int fam) {
    int v6 = fam == AF_INET6;
    int level = v6 ? IPPROTO_IPV6 : IPPROTO_IP, name = v6 ? IPV6_TCLASS : IP_TOS;
    int port = v6 ? 43001 : 43000;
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
    int l = socket(fam, SOCK_STREAM, 0), one = 1, v = 0x60;
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    setsockopt(l, level, name, &v, sizeof v);
    bind(l, (void *)&a, al);
    listen(l, 1);
    int s = socket(fam, SOCK_STREAM, 0);
    v = 0x29; // ECN bits: TCP's own
    setsockopt(s, level, name, &v, sizeof v);
    socklen_t vl = sizeof v;
    getsockopt(s, level, name, &v, &vl);
    printf("%s client set 0x29 reads %#x\n", v6 ? "v6" : "v4", v);
    connect(s, (void *)&a, al);
    int t = accept(l, 0, 0);
    vl = sizeof v;
    getsockopt(t, level, name, &v, &vl);
    printf("%s accepted reads %#x\n", v6 ? "v6" : "v4", v);
    char b[16];
    write(s, "hi", 2);
    read(t, b, 2);
    write(t, "yo", 2);
    read(s, b, 2);
    v = 0x88;
    setsockopt(t, level, name, &v, sizeof v);
    write(t, "z", 1);
    read(s, b, 1);
    close(s);
    close(t);
    close(l);
    usleep(200000);
    struct side cl = {.last = -1, .syn = -1}, sv = {.last = -1, .syn = -1};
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
        note(sport == port ? &sv : &cl, tos, p[th + 13] & 2);
    }
    close(cap);
    printf("%s client SYN %#x, segments:%s\n", v6 ? "v6" : "v4", cl.syn, cl.log);
    printf("%s server SYN-ACK %#x, segments:%s\n", v6 ? "v6" : "v4", sv.syn, sv.log);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    ioctl(c, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    ioctl(c, SIOCSIFFLAGS, &ifr);
    run(AF_INET);
    run(AF_INET6);
    printf("TEST PASS tcptos\n");
    return 0;
}
