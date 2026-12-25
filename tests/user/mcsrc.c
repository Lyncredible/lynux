// IPv4 multicast source filters: which sources a membership hears.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }
#define G "239.1.2.3"
static int sock(void) {
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0), on = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    struct sockaddr_in a = {AF_INET, htons(7000)};
    bind(s, (void *)&a, sizeof a);
    return s;
}
static int src(int s, int opt, const char *g, const char *a, const char *i) {
    struct ip_mreq_source m = {{inet_addr(g)}, {inet_addr(i)}, {inet_addr(a)}};
    return setsockopt(s, IPPROTO_IP, opt, &m, sizeof m);
}
static int join(int s, int opt, const char *g) {
    struct ip_mreqn m = {{inet_addr(g)}, {inet_addr("127.0.0.1")}, 0};
    return setsockopt(s, IPPROTO_IP, opt, &m, sizeof m);
}
static int gsrc(int s, int opt, const char *g, const char *a, int ifi) {
    struct group_source_req r;
    memset(&r, 0, sizeof r);
    r.gsr_interface = ifi;
    struct sockaddr_in x = {AF_INET};
    x.sin_addr.s_addr = inet_addr(g);
    memcpy(&r.gsr_group, &x, sizeof x);
    x.sin_addr.s_addr = inet_addr(a);
    memcpy(&r.gsr_source, &x, sizeof x);
    return setsockopt(s, IPPROTO_IP, opt, &r, sizeof r);
}
static void show(int s) {
    char b[256];
    struct ip_msfilter *f = (void *)b;
    memset(b, 0, sizeof b);
    f->imsf_multiaddr.s_addr = inet_addr(G);
    f->imsf_interface.s_addr = inet_addr("127.0.0.1");
    f->imsf_numsrc = 10;
    socklen_t l = IP_MSFILTER_SIZE(10);
    int r = getsockopt(s, IPPROTO_IP, IP_MSFILTER, b, &l);
    printf(" [%s", err(r));
    if (!r) {
        printf(" %s %d len %d:", f->imsf_fmode ? "include" : "exclude", f->imsf_numsrc, l);
        for (unsigned i = 0; i < f->imsf_numsrc && i < 10; i++)
            printf(" %s", inet_ntoa(f->imsf_slist[i]));
    }
    printf("]");
}
static void send3(int c[3], int s) {
    struct sockaddr_in to = {AF_INET, htons(7000)};
    to.sin_addr.s_addr = inet_addr(G);
    for (int i = 0; i < 3; i++) {
        char m = '1' + i;
        sendto(c[i], &m, 1, 0, (void *)&to, sizeof to);
    }
    usleep(20000);
    char z[4];
    printf(" got '");
    while (recv(s, z, 4, 0) > 0)
        putchar(z[0]);
    printf("'");
}
static int msf(int s, int mode, int n, const char *const *a, int len) {
    char b[8192];
    memset(b, 0, sizeof b);
    struct ip_msfilter *f = (void *)b;
    f->imsf_multiaddr.s_addr = inet_addr(G);
    f->imsf_interface.s_addr = inet_addr("127.0.0.1");
    f->imsf_fmode = mode;
    f->imsf_numsrc = n;
    for (int i = 0; i < n && i < 100; i++)
        f->imsf_slist[i].s_addr = a ? inet_addr(a[i]) : htonl(0x7f000001 + i);
    return setsockopt(s, IPPROTO_IP, IP_MSFILTER, b, len >= 0 ? len : (int)IP_MSFILTER_SIZE(n));
}

int main(void) {
    setbuf(stdout, NULL);
    struct ifreq q = {.ifr_name = "lo"};
    int c[3], s;
    for (int i = 0; i < 3; i++) {
        c[i] = socket(AF_INET, SOCK_DGRAM, 0);
        if (!i) {
            ioctl(c[0], SIOCGIFFLAGS, &q);
            q.ifr_flags |= IFF_UP;
            ioctl(c[0], SIOCSIFFLAGS, &q);
        }
        struct sockaddr_in a = {AF_INET};
        a.sin_addr.s_addr = htonl(0x7f000001 + i);
        struct in_addr lo = {htonl(INADDR_LOOPBACK)};
        printf("bind %s if %s\n", err(bind(c[i], (void *)&a, sizeof a)),
               err(setsockopt(c[i], IPPROTO_IP, IP_MULTICAST_IF, &lo, sizeof lo)));
    }
#define A1 "127.0.0.1"
#define A2 "127.0.0.2"
#define A3 "127.0.0.3"
#define LO "127.0.0.1"
#define STEP(name, r) printf("%s: %s", name, err(r)), show(s), send3(c, s), puts("")
    s = sock();
    int none = 0;
    setsockopt(s, IPPROTO_IP, IP_MULTICAST_ALL, &none, sizeof none);
    STEP("nothing", 0);
    STEP("add source 1", src(s, IP_ADD_SOURCE_MEMBERSHIP, G, A1, LO));
    STEP("again", src(s, IP_ADD_SOURCE_MEMBERSHIP, G, A1, LO));
    STEP("add source 3", src(s, IP_ADD_SOURCE_MEMBERSHIP, G, A3, LO));
    STEP("block 1", src(s, IP_BLOCK_SOURCE, G, A1, LO));
    STEP("unblock 1", src(s, IP_UNBLOCK_SOURCE, G, A1, LO));
    STEP("join too", join(s, IP_ADD_MEMBERSHIP, G));
    STEP("drop source 2", src(s, IP_DROP_SOURCE_MEMBERSHIP, G, A2, LO));
    STEP("drop source 1", src(s, IP_DROP_SOURCE_MEMBERSHIP, G, A1, LO));
    STEP("drop source 3", src(s, IP_DROP_SOURCE_MEMBERSHIP, G, A3, LO));
    STEP("drop again", src(s, IP_DROP_SOURCE_MEMBERSHIP, G, A3, LO));
    STEP("join", join(s, IP_ADD_MEMBERSHIP, G));
    STEP("add source on it", src(s, IP_ADD_SOURCE_MEMBERSHIP, G, A1, LO));
    STEP("drop it, now a source", src(s, IP_DROP_SOURCE_MEMBERSHIP, G, A1, LO));
    STEP("join", join(s, IP_ADD_MEMBERSHIP, G));
    STEP("block 2", src(s, IP_BLOCK_SOURCE, G, A2, LO));
    STEP("block 2 again", src(s, IP_BLOCK_SOURCE, G, A2, LO));
    STEP("block 1", src(s, IP_BLOCK_SOURCE, G, A1, LO));
    STEP("add source, blocked", src(s, IP_ADD_SOURCE_MEMBERSHIP, G, A3, LO));
    STEP("unblock 2", src(s, IP_UNBLOCK_SOURCE, G, A2, LO));
    STEP("unblock 2 again", src(s, IP_UNBLOCK_SOURCE, G, A2, LO));
    static const char *const l13[] = {A1, A3}, *const l2[] = {A2};
    STEP("filter include 1 3", msf(s, MCAST_INCLUDE, 2, l13, -1));
    STEP("filter exclude 2", msf(s, MCAST_EXCLUDE, 1, l2, -1));
    STEP("filter exclude none", msf(s, MCAST_EXCLUDE, 0, 0, -1));
    STEP("filter 10", msf(s, MCAST_INCLUDE, 10, 0, -1));
    STEP("filter 11", msf(s, MCAST_INCLUDE, 11, 0, -1));
    STEP("filter mode 2", msf(s, 2, 0, 0, -1));
    STEP("filter short", msf(s, 0, 2, 0, IP_MSFILTER_SIZE(1)));
    STEP("filter shorter", msf(s, 0, 0, 0, IP_MSFILTER_SIZE(0) - 1));
    STEP("filter include none", msf(s, MCAST_INCLUDE, 0, 0, -1));
    STEP("filter not joined", msf(s, MCAST_EXCLUDE, 0, 0, -1));
    close(s);
    s = sock();
    STEP("all: block unjoined", src(s, IP_BLOCK_SOURCE, G, A1, LO));
    STEP("all: join", join(s, IP_ADD_MEMBERSHIP, G));
    STEP("all: block 1", src(s, IP_BLOCK_SOURCE, G, A1, LO));
    STEP("all: leave", join(s, IP_DROP_MEMBERSHIP, G));
    STEP("mcast join source 2", gsrc(s, MCAST_JOIN_SOURCE_GROUP, G, A2, 1));
    STEP("mcast join source 3", gsrc(s, MCAST_JOIN_SOURCE_GROUP, G, A3, 1));
    STEP("mcast leave source 3", gsrc(s, MCAST_LEAVE_SOURCE_GROUP, G, A3, 1));
    STEP("mcast block 2", gsrc(s, MCAST_BLOCK_SOURCE, G, A2, 1));
    STEP("mcast unblock 2", gsrc(s, MCAST_UNBLOCK_SOURCE, G, A2, 1));
    STEP("mcast join no device", gsrc(s, MCAST_JOIN_SOURCE_GROUP, G, A2, 99));
    STEP("leave all", join(s, IP_DROP_MEMBERSHIP, G));
    STEP("not a group", src(s, IP_ADD_SOURCE_MEMBERSHIP, "10.0.0.1", A2, LO));
    STEP("bad interface", src(s, IP_ADD_SOURCE_MEMBERSHIP, G, A2, "9.9.9.9"));
    struct ip_mreq_source m = {{inet_addr(G)}, {inet_addr(LO)}, {inet_addr(A1)}};
    printf("lengths:");
    for (int l = 0; l <= 16; l += 4)
        printf(" %s", err(setsockopt(s, IPPROTO_IP, IP_ADD_SOURCE_MEMBERSHIP, &m, l)));
    printf("\nmany:");
    for (int i = 0; i < 12; i++) {
        char a[32];
        sprintf(a, "10.0.0.%d", i + 1);
        printf(" %s", err(src(s, IP_ADD_SOURCE_MEMBERSHIP, G, a, LO)));
    }
    char b[1024];
    struct group_filter *f = (void *)b;
    memset(b, 0, sizeof b);
    f->gf_interface = 1;
    struct sockaddr_in g = {AF_INET};
    g.sin_addr.s_addr = inet_addr(G);
    memcpy(&f->gf_group, &g, sizeof g);
    static const int nums[] = {0, 1, 3};
    for (int k = 0; k < 3; k++) {
        f->gf_numsrc = nums[k];
        socklen_t l = sizeof b;
        int r = getsockopt(s, IPPROTO_IP, MCAST_MSFILTER, b, &l);
        printf("\nget filter %d: %s mode %d num %d len %d", nums[k], err(r), f->gf_fmode, f->gf_numsrc, l);
    }
    f->gf_numsrc = 1;
    f->gf_fmode = MCAST_INCLUDE;
    g.sin_addr.s_addr = inet_addr(A2);
    memcpy(&f->gf_slist[0], &g, sizeof g);
    printf("\n");
    STEP("mcast filter", setsockopt(s, IPPROTO_IP, MCAST_MSFILTER, b, GROUP_FILTER_SIZE(1)));
    STEP("mcast filter short", setsockopt(s, IPPROTO_IP, MCAST_MSFILTER, b, GROUP_FILTER_SIZE(1) - 1));
    int two = sock();
    src(two, IP_ADD_SOURCE_MEMBERSHIP, G, A2, LO);
    src(two, IP_ADD_SOURCE_MEMBERSHIP, G, A3, LO);
    join(two, IP_ADD_MEMBERSHIP, "239.9.9.9");
    src(two, IP_BLOCK_SOURCE, "239.9.9.9", A1, LO);
    char line[200];
    FILE *mf = fopen("/proc/net/mcfilter", "r");
    while (fgets(line, sizeof line, mf))
        printf("|%s", line);
    fclose(mf);
    int t = socket(AF_INET, SOCK_STREAM, 0);
    printf("tcp: %s", err(src(t, IP_ADD_SOURCE_MEMBERSHIP, G, A1, LO)));
    printf(", %s\n", err(src(t, IP_BLOCK_SOURCE, G, A1, LO)));
    puts("TEST PASS mcsrc");
}
