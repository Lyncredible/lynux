// IPv4 multicast on UDP sockets: IP_MULTICAST_{TTL,LOOP,ALL,IF}, group
// membership and delivery to every matching socket, on lo (the Linux
// reference has no other interface). It runs in a new network namespace.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <sched.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define PORT 47100

static void show(const char *what, long r) {
    printf("%s: %ld %s\n", what, r, r < 0 ? strerrorname_np(errno) : "");
}

static void lo_up(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    ioctl(s, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    ioctl(s, SIOCSIFFLAGS, &ifr);
    close(s);
}

static int geti(int s, int name) {
    int v = -7;
    socklen_t l = sizeof v;
    if (getsockopt(s, IPPROTO_IP, name, &v, &l))
        return -errno;
    return v;
}

static long seti(int s, int name, int v) {
    return setsockopt(s, IPPROTO_IP, name, &v, sizeof v);
}

static struct sockaddr_in sin4(const char *ip, int port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    inet_pton(AF_INET, ip, &a.sin_addr);
    return a;
}

static long join(int s, int name, const char *group, const char *addr, int ifindex, socklen_t len) {
    struct ip_mreqn m = {.imr_ifindex = ifindex};
    inet_pton(AF_INET, group, &m.imr_multiaddr);
    inet_pton(AF_INET, addr, &m.imr_address);
    return setsockopt(s, IPPROTO_IP, name, &m, len);
}

static int rx(const char *ip, int all) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (!all)
        seti(s, IP_MULTICAST_ALL, 0);
    struct sockaddr_in a = sin4(ip, PORT);
    if (bind(s, (void *)&a, sizeof a))
        printf("bind %s: %s\n", ip, strerrorname_np(errno));
    return s;
}

// What each receiver got, in one line: name=payload or name=-.
static void drain(const char *tag, int *s, const char **names, int n) {
    usleep(100000);
    printf("%s:", tag);
    for (int i = 0; i < n; i++) {
        char buf[64];
        struct sockaddr_in f;
        socklen_t fl = sizeof f;
        long r = recvfrom(s[i], buf, sizeof buf - 1, MSG_DONTWAIT, (void *)&f, &fl);
        if (r < 0) {
            printf(" %s=-", names[i]);
            continue;
        }
        buf[r] = 0;
        printf(" %s=%s@%s", names[i], buf, inet_ntoa(f.sin_addr));
        while (recv(s[i], buf, sizeof buf, MSG_DONTWAIT) > 0)
            printf("+");
    }
    printf("\n");
}

int main(void) {
    // A fresh namespace has only lo, so no default route picks an interface.
    if (unshare(CLONE_NEWNET)) {
        perror("unshare");
        return 1;
    }
    lo_up();
    int u = socket(AF_INET, SOCK_DGRAM, 0), t = socket(AF_INET, SOCK_STREAM, 0);
    printf("defaults: ttl %d loop %d all %d\n", geti(u, IP_MULTICAST_TTL),
           geti(u, IP_MULTICAST_LOOP), geti(u, IP_MULTICAST_ALL));
    struct in_addr ia;
    socklen_t il = sizeof ia;
    getsockopt(u, IPPROTO_IP, IP_MULTICAST_IF, &ia, &il);
    printf("if default: %s len %u\n", inet_ntoa(ia), il);

    show("ttl 300", seti(u, IP_MULTICAST_TTL, 300));
    show("ttl -1", seti(u, IP_MULTICAST_TTL, -1));
    printf("ttl now %d\n", geti(u, IP_MULTICAST_TTL));
    unsigned char c = 7;
    show("ttl byte 7", setsockopt(u, IPPROTO_IP, IP_MULTICAST_TTL, &c, 1));
    printf("ttl now %d\n", geti(u, IP_MULTICAST_TTL));
    show("ttl len 0", setsockopt(u, IPPROTO_IP, IP_MULTICAST_TTL, &c, 0));
    show("loop 5", seti(u, IP_MULTICAST_LOOP, 5));
    printf("loop now %d\n", geti(u, IP_MULTICAST_LOOP));
    show("all 2", seti(u, IP_MULTICAST_ALL, 2));
    show("tcp ttl", seti(t, IP_MULTICAST_TTL, 3));
    show("tcp loop", seti(t, IP_MULTICAST_LOOP, 0));
    show("tcp join", join(t, IP_ADD_MEMBERSHIP, "239.1.2.3", "0.0.0.0", 1, sizeof(struct ip_mreqn)));
    show("tcp if", join(t, IP_MULTICAST_IF, "0.0.0.0", "127.0.0.1", 0, sizeof(struct ip_mreqn)));

    show("join unicast", join(u, IP_ADD_MEMBERSHIP, "10.0.0.1", "0.0.0.0", 1, sizeof(struct ip_mreqn)));
    show("join short", join(u, IP_ADD_MEMBERSHIP, "239.1.2.3", "0.0.0.0", 1, 7));
    show("join no if", join(u, IP_ADD_MEMBERSHIP, "239.1.2.3", "0.0.0.0", 0, sizeof(struct ip_mreqn)));
    show("join bad ifindex", join(u, IP_ADD_MEMBERSHIP, "239.1.2.3", "0.0.0.0", 99, sizeof(struct ip_mreqn)));
    show("join bad addr", join(u, IP_ADD_MEMBERSHIP, "239.1.2.3", "10.9.9.9", 0, sizeof(struct ip_mreq)));
    show("join lo", join(u, IP_ADD_MEMBERSHIP, "239.1.2.3", "0.0.0.0", 1, sizeof(struct ip_mreqn)));
    show("join again by addr", join(u, IP_ADD_MEMBERSHIP, "239.1.2.3", "127.0.0.1", 0, sizeof(struct ip_mreq)));
    show("drop other", join(u, IP_DROP_MEMBERSHIP, "239.9.9.9", "0.0.0.0", 1, sizeof(struct ip_mreqn)));
    int ok = 0;
    long r = 0;
    for (int i = 0; i < 25 && r == 0; i++) {
        char g[32];
        snprintf(g, sizeof g, "239.2.0.%d", i);
        r = join(u, IP_ADD_MEMBERSHIP, g, "127.0.0.1", 0, sizeof(struct ip_mreq));
        ok += r == 0;
    }
    printf("joined %d more, then %s\n", ok, strerrorname_np(errno));
    show("drop lo by addr", join(u, IP_DROP_MEMBERSHIP, "239.1.2.3", "127.0.0.1", 0, sizeof(struct ip_mreq)));
    show("drop again", join(u, IP_DROP_MEMBERSHIP, "239.1.2.3", "0.0.0.0", 1, sizeof(struct ip_mreqn)));
    struct group_req gr = {.gr_interface = 1};
    struct sockaddr_in *gs = (void *)&gr.gr_group;
    *gs = sin4("239.3.3.3", 0);
    show("mcast join group", setsockopt(u, IPPROTO_IP, MCAST_JOIN_GROUP, &gr, sizeof gr));
    show("mcast join group again", setsockopt(u, IPPROTO_IP, MCAST_JOIN_GROUP, &gr, sizeof gr));
    show("mcast leave group", setsockopt(u, IPPROTO_IP, MCAST_LEAVE_GROUP, &gr, sizeof gr));
    show("mcast join short", setsockopt(u, IPPROTO_IP, MCAST_JOIN_GROUP, &gr, 8));
    int v;
    socklen_t vl = sizeof v;
    show("get add membership", getsockopt(u, IPPROTO_IP, IP_ADD_MEMBERSHIP, &v, &vl));

    struct in_addr bad, lo = {htonl(INADDR_LOOPBACK)};
    inet_pton(AF_INET, "10.9.9.9", &bad);
    show("if bad addr", setsockopt(u, IPPROTO_IP, IP_MULTICAST_IF, &bad, sizeof bad));
    show("if lo addr", setsockopt(u, IPPROTO_IP, IP_MULTICAST_IF, &lo, sizeof lo));
    getsockopt(u, IPPROTO_IP, IP_MULTICAST_IF, &ia, &il);
    printf("if now %s\n", inet_ntoa(ia));
    show("if by index", join(u, IP_MULTICAST_IF, "0.0.0.0", "0.0.0.0", 1, sizeof(struct ip_mreqn)));
    getsockopt(u, IPPROTO_IP, IP_MULTICAST_IF, &ia, &il);
    printf("if now %s\n", inet_ntoa(ia));
    close(u);

    // Delivery.
    int s[5];
    const char *names[] = {"A", "B", "C", "D", "E"};
    s[0] = rx("0.0.0.0", 1);       // member
    s[1] = rx("239.1.2.3", 1);     // bound to the group, not a member
    s[2] = rx("0.0.0.0", 0);       // IP_MULTICAST_ALL off, not a member
    s[3] = rx("127.0.0.1", 1);     // bound to a unicast address
    s[4] = rx("0.0.0.0", 1);       // member, connected elsewhere
    show("A join", join(s[0], IP_ADD_MEMBERSHIP, "239.1.2.3", "127.0.0.1", 0, sizeof(struct ip_mreq)));
    show("E join", join(s[4], IP_ADD_MEMBERSHIP, "239.1.2.3", "0.0.0.0", 1, sizeof(struct ip_mreqn)));
    struct sockaddr_in far = sin4("127.0.0.1", 9);
    connect(s[4], (void *)&far, sizeof far);

    int tx = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in g = sin4("239.1.2.3", PORT), g5 = sin4("239.1.2.5", PORT),
                       all = sin4("224.0.0.1", PORT);
    show("send no if", sendto(tx, "m0", 2, 0, (void *)&g, sizeof g));
    drain("no if", s, names, 5);
    setsockopt(tx, IPPROTO_IP, IP_MULTICAST_IF, &lo, sizeof lo);
    show("send", sendto(tx, "m1", 2, 0, (void *)&g, sizeof g));
    drain("group", s, names, 5);
    seti(tx, IP_MULTICAST_LOOP, 0);
    show("send no loop", sendto(tx, "m2", 2, 0, (void *)&g, sizeof g));
    drain("no loop", s, names, 5);
    seti(tx, IP_MULTICAST_LOOP, 1);
    show("send other group", sendto(tx, "m3", 2, 0, (void *)&g5, sizeof g5));
    drain("other group", s, names, 5);
    show("send all-hosts", sendto(tx, "m4", 2, 0, (void *)&all, sizeof all));
    drain("all-hosts", s, names, 5);
    show("connect group", connect(tx, (void *)&g, sizeof g));
    show("send connected", send(tx, "m5", 2, 0));
    drain("connected", s, names, 5);
    // The member on C makes C receive with IP_MULTICAST_ALL off.
    show("C join", join(s[2], IP_ADD_MEMBERSHIP, "239.1.2.3", "0.0.0.0", 1, sizeof(struct ip_mreqn)));
    send(tx, "m6", 2, 0);
    drain("C member", s, names, 5);
    // No member left: the host leaves the group.
    join(s[0], IP_DROP_MEMBERSHIP, "239.1.2.3", "0.0.0.0", 1, sizeof(struct ip_mreqn));
    join(s[2], IP_DROP_MEMBERSHIP, "239.1.2.3", "0.0.0.0", 1, sizeof(struct ip_mreqn));
    close(s[4]);
    send(tx, "m7", 2, 0);
    drain("left", s, names, 4);
    printf("TEST PASS mcast\n");
    return 0;
}
