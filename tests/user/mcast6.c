// IPv6 multicast socket options, as Linux 7.0's ipv6_setsockopt and
// ipv6_sock_mc_join/drop: IPV6_MULTICAST_{HOPS,LOOP,IF,ALL} defaults,
// ranges and errors; IPV6_JOIN/LEAVE_GROUP and MCAST_JOIN/LEAVE_GROUP
// (unicast or v4-mapped group EINVAL, no interface ENODEV, twice
// EADDRINUSE, not joined EADDRNOTAVAIL, ENOMEM past optmem_max); TCP
// sockets; IPv6-level options on an AF_INET socket; the memberships in
// /proc/net/igmp6 (newest group first, with users). It runs in a new
// network namespace with only lo, where Linux has no IPv6 multicast
// route, so sends fail with ENETUNREACH.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define PORT 47200
static void show(const char *w, long r) {
    printf("%s: %ld %s\n", w, r, r < 0 ? strerrorname_np(errno) : "");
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
static int geti(int s, int n) {
    int v = -7;
    socklen_t l = sizeof v;
    if (getsockopt(s, IPPROTO_IPV6, n, &v, &l))
        return -errno;
    return v;
}
static long seti(int s, int n, int v) {
    errno = 0;
    return setsockopt(s, IPPROTO_IPV6, n, &v, sizeof v);
}
static long join(int s, int name, const char *g, int ifi) {
    struct ipv6_mreq m = {.ipv6mr_interface = ifi};
    inet_pton(AF_INET6, g, &m.ipv6mr_multiaddr);
    errno = 0;
    return setsockopt(s, IPPROTO_IPV6, name, &m, sizeof m);
}
static long greq(int s, int name, const char *g, int ifi, int fam) {
    struct group_req r = {.gr_interface = ifi};
    struct sockaddr_in6 *a = (void *)&r.gr_group;
    a->sin6_family = fam;
    inet_pton(AF_INET6, g, &a->sin6_addr);
    errno = 0;
    return setsockopt(s, IPPROTO_IPV6, name, &r, sizeof r);
}
static void igmp6(void) {
    char b[4096];
    FILE *f = fopen("/proc/net/igmp6", "r");
    size_t n = fread(b, 1, sizeof b - 1, f);
    b[n] = 0;
    fclose(f);
    printf("igmp6:\n%s", b);
}
int main(void) {
    if (unshare(CLONE_NEWNET)) {
        perror("unshare");
        return 1;
    }
    lo_up();
    int s = socket(AF_INET6, SOCK_DGRAM, 0);
    printf("defaults: hops %d loop %d if %d all %d\n", geti(s, IPV6_MULTICAST_HOPS), geti(s, IPV6_MULTICAST_LOOP),
           geti(s, IPV6_MULTICAST_IF), geti(s, IPV6_MULTICAST_ALL));
    show("hops 7", seti(s, IPV6_MULTICAST_HOPS, 7));
    show("hops -1", seti(s, IPV6_MULTICAST_HOPS, -1));
    printf("hops %d\n", geti(s, IPV6_MULTICAST_HOPS));
    show("hops 255", seti(s, IPV6_MULTICAST_HOPS, 255));
    show("hops 256", seti(s, IPV6_MULTICAST_HOPS, 256));
    show("hops -2", seti(s, IPV6_MULTICAST_HOPS, -2));
    printf("hops %d\n", geti(s, IPV6_MULTICAST_HOPS));
    show("loop 2", seti(s, IPV6_MULTICAST_LOOP, 2));
    show("loop 0", seti(s, IPV6_MULTICAST_LOOP, 0));
    printf("loop %d\n", geti(s, IPV6_MULTICAST_LOOP));
    char c = 1;
    errno = 0;
    show("loop 1 byte", setsockopt(s, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &c, 1));
    show("if 1", seti(s, IPV6_MULTICAST_IF, 1));
    printf("if %d\n", geti(s, IPV6_MULTICAST_IF));
    show("if 99", seti(s, IPV6_MULTICAST_IF, 99));
    show("if 0", seti(s, IPV6_MULTICAST_IF, 0));
    show("all 2", seti(s, IPV6_MULTICAST_ALL, 2));
    printf("all %d\n", geti(s, IPV6_MULTICAST_ALL));
    show("all 0", seti(s, IPV6_MULTICAST_ALL, 0));
    printf("all %d\n", geti(s, IPV6_MULTICAST_ALL));
    show("join unicast", join(s, IPV6_JOIN_GROUP, "2001:db8::1", 1));
    show("join v4-mapped", join(s, IPV6_JOIN_GROUP, "::ffff:224.1.1.1", 1));
    show("join ff02::1234 if 0", join(s, IPV6_JOIN_GROUP, "ff02::1234", 0));
    show("join ff02::1234 if 99", join(s, IPV6_JOIN_GROUP, "ff02::1234", 99));
    show("join ff02::1234 lo", join(s, IPV6_JOIN_GROUP, "ff02::1234", 1));
    show("join again", join(s, IPV6_JOIN_GROUP, "ff02::1234", 1));
    show("join again if 0", join(s, IPV6_JOIN_GROUP, "ff02::1234", 0));
    show("leave not joined", join(s, IPV6_LEAVE_GROUP, "ff02::5678", 1));
    show("leave unicast", join(s, IPV6_LEAVE_GROUP, "2001:db8::1", 1));
    show("leave ff02::1234 if 0", join(s, IPV6_LEAVE_GROUP, "ff02::1234", 0));
    show("leave again", join(s, IPV6_LEAVE_GROUP, "ff02::1234", 1));
    struct ipv6_mreq mq = {.ipv6mr_interface = 1};
    errno = 0;
    show("join short", setsockopt(s, IPPROTO_IPV6, IPV6_JOIN_GROUP, &mq, 19));
    socklen_t l = sizeof mq;
    errno = 0;
    show("getsockopt JOIN", getsockopt(s, IPPROTO_IPV6, IPV6_JOIN_GROUP, &mq, &l));
    show("MCAST_JOIN_GROUP ff02::42", greq(s, MCAST_JOIN_GROUP, "ff02::42", 1, AF_INET6));
    show("MCAST_JOIN_GROUP AF_INET", greq(s, MCAST_JOIN_GROUP, "ff02::43", 1, AF_INET));
    show("MCAST_LEAVE_GROUP ff02::42", greq(s, MCAST_LEAVE_GROUP, "ff02::42", 1, AF_INET6));
    // Sending: no IPv6 multicast route on a namespace's lo.
    struct sockaddr_in6 d = {.sin6_family = AF_INET6, .sin6_port = htons(PORT)};
    inet_pton(AF_INET6, "ff02::77", &d.sin6_addr);
    errno = 0;
    show("send ff02::77", sendto(s, "x", 1, 0, (void *)&d, sizeof d));
    seti(s, IPV6_MULTICAST_IF, 1);
    errno = 0;
    show("send ff02::77 if lo", sendto(s, "x", 1, 0, (void *)&d, sizeof d));
    close(s);
    // /proc/net/igmp6.
    igmp6();
    int a = socket(AF_INET6, SOCK_DGRAM, 0), b = socket(AF_INET6, SOCK_DGRAM, 0);
    show("a join ff02::1234", join(a, IPV6_JOIN_GROUP, "ff02::1234", 1));
    show("a join ff05::2", join(a, IPV6_JOIN_GROUP, "ff05::2", 1));
    show("b join ff02::1234", join(b, IPV6_JOIN_GROUP, "ff02::1234", 1));
    show("b join ff02::1", join(b, IPV6_JOIN_GROUP, "ff02::1", 1));
    show("b join ff0e::abcd", join(b, IPV6_JOIN_GROUP, "ff0e::abcd", 1));
    igmp6();
    show("a leave ff02::1234", join(a, IPV6_LEAVE_GROUP, "ff02::1234", 1));
    igmp6();
    close(b);
    printf("b closed\n");
    igmp6();
    show("a rejoin ff02::1234", join(a, IPV6_JOIN_GROUP, "ff02::1234", 1));
    igmp6();
    close(a);
    printf("a closed\n");
    igmp6();
    // TCP.
    int t = socket(AF_INET6, SOCK_STREAM, 0);
    show("tcp hops", seti(t, IPV6_MULTICAST_HOPS, 3));
    show("tcp if", seti(t, IPV6_MULTICAST_IF, 1));
    show("tcp loop", seti(t, IPV6_MULTICAST_LOOP, 0));
    show("tcp all", seti(t, IPV6_MULTICAST_ALL, 0));
    show("tcp join", join(t, IPV6_JOIN_GROUP, "ff02::98", 1));
    errno = 0;
    show("tcp join short", setsockopt(t, IPPROTO_IPV6, IPV6_JOIN_GROUP, &mq, 19));
    show("tcp MCAST_JOIN_GROUP", greq(t, MCAST_JOIN_GROUP, "ff02::99", 1, AF_INET6));
    igmp6();
    close(t);
    // IPv6 level on an AF_INET socket.
    int v4 = socket(AF_INET, SOCK_DGRAM, 0);
    show("v4 IPV6_JOIN_GROUP", join(v4, IPV6_JOIN_GROUP, "ff02::98", 1));
    show("v4 IPV6_MULTICAST_HOPS", seti(v4, IPV6_MULTICAST_HOPS, 3));
    show("v4 get IPV6_MULTICAST_HOPS", geti(v4, IPV6_MULTICAST_HOPS) < 0 ? (errno = -geti(v4, IPV6_MULTICAST_HOPS), -1) : 0);
    show("v4 IPV6_V6ONLY", seti(v4, IPV6_V6ONLY, 1));
    close(v4);
    // The membership limit (optmem_max).
    int big = socket(AF_INET6, SOCK_DGRAM, 0), n;
    long r = 0;
    char g[64];
    for (n = 0; n < 5000 && r == 0; n++) {
        sprintf(g, "ff02::1:%x", n);
        r = join(big, IPV6_JOIN_GROUP, g, 1);
    }
    printf("joins until error: %d %s\n", n, r ? strerrorname_np(errno) : "");
    show("at the limit, bad ifindex", join(big, IPV6_JOIN_GROUP, "ff02::2:1", 99));
    close(big);
    printf("TEST PASS mcast6\n");
    return 0;
}
