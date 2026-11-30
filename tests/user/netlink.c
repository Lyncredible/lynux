// NETLINK_ROUTE: port ids, dumps, lookups, errors and acks; getifaddrs and
// if_nameindex; in a new network namespace, lo up and an address added and
// used, then removed; unprivileged changes refused. Runs as root.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <linux/if_packet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                     \
    do {                                                                             \
        if (!(c)) {                                                                  \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno);    \
            fails++;                                                                 \
        }                                                                            \
    } while (0)

static char buf[65536];
static unsigned seq = 100;

static int nl_open(void) {
    int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    struct sockaddr_nl a = {.nl_family = AF_NETLINK};
    if (s < 0 || bind(s, (void *)&a, sizeof a) != 0) return -1;
    return s;
}

struct req {
    struct nlmsghdr h;
    char body[256];
};

static void add_attr(struct req *r, int ty, const void *d, int len) {
    struct rtattr *a = (void *)((char *)r + NLMSG_ALIGN(r->h.nlmsg_len));
    a->rta_type = ty;
    a->rta_len = RTA_LENGTH(len);
    memcpy(RTA_DATA(a), d, len);
    r->h.nlmsg_len = NLMSG_ALIGN(r->h.nlmsg_len) + RTA_ALIGN(a->rta_len);
}

static void start(struct req *r, int ty, int flags, const void *hdr, int len) {
    memset(r, 0, sizeof *r);
    r->h.nlmsg_len = NLMSG_LENGTH(len);
    r->h.nlmsg_type = ty;
    r->h.nlmsg_flags = NLM_F_REQUEST | flags;
    r->h.nlmsg_seq = ++seq;
    memcpy(NLMSG_DATA(&r->h), hdr, len);
}

// Send and collect replies up to NLMSG_DONE or an error/ack; returns the
// error (0: ack or dump done), and the total payload in buf/len.
static int talk(int s, struct req *r, int *len) {
    if (send(s, r, r->h.nlmsg_len, 0) != (int)r->h.nlmsg_len) return -1000;
    int off = 0;
    for (;;) {
        int n = recv(s, buf + off, sizeof buf - off, 0);
        if (n <= 0) return -1001;
        int left = n;
        for (struct nlmsghdr *h = (void *)(buf + off); NLMSG_OK(h, left);
             h = NLMSG_NEXT(h, left)) {
            if (h->nlmsg_seq != r->h.nlmsg_seq) return -1002;
            if (h->nlmsg_type == NLMSG_DONE) {
                *len = (char *)h - buf;
                return 0;
            }
            if (h->nlmsg_type == NLMSG_ERROR) {
                *len = (char *)h - buf;
                return ((struct nlmsgerr *)NLMSG_DATA(h))->error;
            }
        }
        off += n;
        if (!(r->h.nlmsg_flags & NLM_F_DUMP) && !(r->h.nlmsg_flags & NLM_F_ACK)) {
            *len = off;
            return 0;
        }
    }
}

// The link of a RTM_NEWLINK reply: index, flags, name, mtu.
struct link {
    int index;
    unsigned flags, mtu;
    char name[IFNAMSIZ];
};

static int links(int s, struct link *out, int max) {
    struct req r;
    struct ifinfomsg i = {.ifi_family = AF_UNSPEC};
    start(&r, RTM_GETLINK, NLM_F_DUMP, &i, sizeof i);
    int len, n = 0;
    if (talk(s, &r, &len) != 0) return -1;
    for (struct nlmsghdr *h = (void *)buf; NLMSG_OK(h, len) && n < max; h = NLMSG_NEXT(h, len)) {
        if (h->nlmsg_type != RTM_NEWLINK || !(h->nlmsg_flags & NLM_F_MULTI)) return -1;
        struct ifinfomsg *m = NLMSG_DATA(h);
        struct link *l = &out[n++];
        memset(l, 0, sizeof *l);
        l->index = m->ifi_index;
        l->flags = m->ifi_flags;
        int al = IFLA_PAYLOAD(h);
        for (struct rtattr *a = IFLA_RTA(m); RTA_OK(a, al); a = RTA_NEXT(a, al)) {
            if (a->rta_type == IFLA_IFNAME) strncpy(l->name, RTA_DATA(a), IFNAMSIZ - 1);
            if (a->rta_type == IFLA_MTU) l->mtu = *(unsigned *)RTA_DATA(a);
        }
    }
    return n;
}

// Set link `index` up or down; returns the netlink error.
static int set_up(int s, int index, int up) {
    struct req r;
    struct ifinfomsg i = {.ifi_index = index, .ifi_flags = up ? IFF_UP : 0, .ifi_change = IFF_UP};
    start(&r, RTM_NEWLINK, NLM_F_ACK, &i, sizeof i);
    int len;
    return talk(s, &r, &len);
}

static int addr(int s, int ty, int flags, int index, const char *ip, int plen) {
    struct req r;
    struct ifaddrmsg a = {.ifa_family = AF_INET, .ifa_prefixlen = plen, .ifa_index = index};
    start(&r, ty, NLM_F_ACK | flags, &a, sizeof a);
    struct in_addr in;
    inet_pton(AF_INET, ip, &in);
    add_attr(&r, IFA_LOCAL, &in, 4);
    add_attr(&r, IFA_ADDRESS, &in, 4);
    int len;
    return talk(s, &r, &len);
}

static int addr6(int s, int index, const char *ip, int plen) {
    struct req r;
    struct ifaddrmsg a = {.ifa_family = AF_INET6, .ifa_prefixlen = plen, .ifa_index = index};
    start(&r, RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE, &a, sizeof a);
    struct in6_addr in;
    inet_pton(AF_INET6, ip, &in);
    add_attr(&r, IFA_LOCAL, &in, 16);
    add_attr(&r, IFA_ADDRESS, &in, 16);
    int len;
    return talk(s, &r, &len);
}

// Whether getifaddrs lists `name` with family `fam` (and IPv4 `ip` if set).
static int has_ifaddr(const char *name, int fam, const char *ip) {
    struct ifaddrs *l, *p;
    int found = 0;
    if (getifaddrs(&l) != 0) return -1;
    for (p = l; p; p = p->ifa_next) {
        if (strcmp(p->ifa_name, name) || !p->ifa_addr || p->ifa_addr->sa_family != fam) continue;
        if (ip) {
            char b[32];
            inet_ntop(AF_INET, &((struct sockaddr_in *)p->ifa_addr)->sin_addr, b, sizeof b);
            if (strcmp(b, ip)) continue;
        }
        found = 1;
    }
    freeifaddrs(l);
    return found;
}

static int count_ifaddrs(void) {
    struct ifaddrs *l, *p;
    int n = 0;
    if (getifaddrs(&l) != 0) return -1;
    for (p = l; p; p = p->ifa_next) n++;
    freeifaddrs(l);
    return n;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);
    // Port ids: the first socket gets the process id, the next a unique one.
    int s = nl_open();
    CHECK(s >= 0);
    struct sockaddr_nl a;
    socklen_t al = sizeof a;
    CHECK(getsockname(s, (void *)&a, &al) == 0 && al == sizeof a && a.nl_family == AF_NETLINK &&
          a.nl_pid == (unsigned)getpid());
    int s2 = nl_open();
    struct sockaddr_nl a2;
    al = sizeof a2;
    CHECK(s2 >= 0 && getsockname(s2, (void *)&a2, &al) == 0 && a2.nl_pid != a.nl_pid &&
          a2.nl_pid != 0);
    int s3 = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    CHECK(bind(s3, (void *)&a, sizeof a) == -1 && errno == EADDRINUSE);
    close(s3);
    CHECK(socket(AF_NETLINK, SOCK_STREAM, NETLINK_ROUTE) == -1 && errno == ESOCKTNOSUPPORT);
    close(s2);

    // The initial namespace: lo is index 1 (brought up for the reference VM).
    CHECK(set_up(s, 1, 1) == 0);
    struct link ls[8];
    int n = links(s, ls, 8);
    CHECK(n >= 1 && ls[0].index == 1 && strcmp(ls[0].name, "lo") == 0 &&
          (ls[0].flags & (IFF_UP | IFF_LOOPBACK)) == (IFF_UP | IFF_LOOPBACK) &&
          ls[0].mtu == 65536);
    // MSG_PEEK|MSG_TRUNC sizes the next datagram.
    struct req r;
    struct ifinfomsg ii = {.ifi_index = 1};
    start(&r, RTM_GETLINK, 0, &ii, sizeof ii);
    CHECK(send(s, &r, r.h.nlmsg_len, 0) == (int)r.h.nlmsg_len);
    char tiny[16];
    int full = recv(s, tiny, sizeof tiny, MSG_PEEK | MSG_TRUNC);
    CHECK(full > 16);
    CHECK(recv(s, buf, sizeof buf, 0) == full);
    struct nlmsghdr *h = (void *)buf;
    CHECK(h->nlmsg_type == RTM_NEWLINK && h->nlmsg_seq == seq && h->nlmsg_pid == a.nl_pid &&
          !(h->nlmsg_flags & NLM_F_MULTI));
    CHECK(recv(s, buf, sizeof buf, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    // Errors: an unknown device, an unknown message type.
    ii.ifi_index = 999;
    start(&r, RTM_GETLINK, 0, &ii, sizeof ii);
    int len;
    CHECK(talk(s, &r, &len) == -ENODEV);
    start(&r, RTM_GETLINK, NLM_F_ACK, &ii, sizeof ii);
    add_attr(&r, IFLA_IFNAME, "nosuch0", 8);
    ii.ifi_index = 0;
    memcpy(NLMSG_DATA(&r.h), &ii, sizeof ii);
    CHECK(talk(s, &r, &len) == -ENODEV);
    // A control message is only acked.
    start(&r, NLMSG_NOOP, NLM_F_ACK, &ii, sizeof ii);
    CHECK(talk(s, &r, &len) == 0 && len == 0);
    // Addresses and names through libc (netlink underneath).
    CHECK(has_ifaddr("lo", AF_INET, "127.0.0.1") == 1);
    CHECK(has_ifaddr("lo", AF_PACKET, 0) == 1);
    struct if_nameindex *ni = if_nameindex();
    CHECK(ni && ni[0].if_index == 1 && strcmp(ni[0].if_name, "lo") == 0);
    if_freenameindex(ni);

    // A new namespace: lo only, down, no addresses.
    CHECK(unshare(CLONE_NEWNET) == 0);
    int t = nl_open();
    CHECK(t >= 0);
    n = links(t, ls, 8);
    CHECK(n == 1 && ls[0].index == 1 && !(ls[0].flags & IFF_UP));
    CHECK(has_ifaddr("lo", AF_INET, 0) == 0 && has_ifaddr("lo", AF_PACKET, 0) == 1);
    // The old socket still talks to the initial namespace.
    n = links(s, ls, 8);
    CHECK(n >= 1 && (ls[0].flags & IFF_UP));
    CHECK(set_up(t, 1, 1) == 0);
    n = links(t, ls, 8);
    CHECK(n == 1 && (ls[0].flags & IFF_UP));
    CHECK(has_ifaddr("lo", AF_INET, "127.0.0.1") == 1);
    // Invalid addresses are refused and change nothing.
    int n0 = count_ifaddrs();
    CHECK(addr(t, RTM_NEWADDR, NLM_F_CREATE, 1, "10.1.0.1", 33) == -EINVAL);
    CHECK(addr(t, RTM_DELADDR, 0, 1, "127.0.0.1", 33) == -EADDRNOTAVAIL);
    CHECK(addr(t, RTM_DELADDR, 0, 1, "127.0.0.1", 24) == -EADDRNOTAVAIL);
    CHECK(addr6(t, 1, "fd00::1", 129) == -EINVAL);
    CHECK(addr6(t, 1, "ff02::1", 128) == -EADDRNOTAVAIL);
    CHECK(addr6(t, 1, "::", 128) == -EADDRNOTAVAIL);
    CHECK(count_ifaddrs() == n0);
    // IPv4 takes multicast and broadcast addresses, kept across down/up.
    CHECK(addr(t, RTM_NEWADDR, NLM_F_CREATE, 1, "224.0.0.1", 24) == 0);
    CHECK(addr(t, RTM_NEWADDR, NLM_F_CREATE, 1, "255.255.255.255", 32) == 0);
    CHECK(set_up(t, 1, 0) == 0 && set_up(t, 1, 1) == 0);
    CHECK(has_ifaddr("lo", AF_INET, "224.0.0.1") == 1);
    CHECK(addr(t, RTM_DELADDR, 0, 1, "224.0.0.1", 24) == 0);
    CHECK(addr(t, RTM_DELADDR, 0, 1, "255.255.255.255", 32) == 0);
    CHECK(count_ifaddrs() == n0);
    // Add an address and use it; duplicates; remove it.
    CHECK(addr(t, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, 1, "10.9.0.1", 24) == 0);
    CHECK(addr(t, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, 1, "10.9.0.1", 24) == -EEXIST);
    CHECK(addr(t, RTM_NEWADDR, NLM_F_CREATE, 9, "10.9.0.2", 24) == -ENODEV);
    CHECK(has_ifaddr("lo", AF_INET, "10.9.0.1") == 1);
    int ls1 = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_port = htons(7900)};
    inet_pton(AF_INET, "10.9.0.1", &sa.sin_addr);
    CHECK(bind(ls1, (void *)&sa, sizeof sa) == 0 && listen(ls1, 2) == 0);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(connect(c, (void *)&sa, sizeof sa) == 0);
    int ac = accept(ls1, 0, 0);
    CHECK(ac >= 0 && write(c, "x", 1) == 1);
    char ch = 0;
    CHECK(read(ac, &ch, 1) == 1 && ch == 'x');
    close(c);
    close(ac);
    close(ls1);
    CHECK(addr(t, RTM_DELADDR, 0, 1, "10.9.0.1", 24) == 0);
    CHECK(addr(t, RTM_DELADDR, 0, 1, "10.9.0.1", 24) == -EADDRNOTAVAIL);
    CHECK(has_ifaddr("lo", AF_INET, "10.9.0.1") == 0);
    int before = count_ifaddrs();
    // Unprivileged: changes refused, queries allowed.
    pid_t k = fork();
    if (k == 0) {
        if (setuid(65534) != 0) _exit(2);
        int u = nl_open();
        struct link ul[4];
        _exit(u >= 0 && links(u, ul, 4) == 1 && set_up(u, 1, 0) == -EPERM &&
                      addr(u, RTM_NEWADDR, NLM_F_CREATE, 1, "10.9.0.3", 24) == -EPERM
                      // EPERM before the device lookup, as Linux.
                      && addr(u, RTM_NEWADDR, NLM_F_CREATE, 99, "10.9.0.3", 24) == -EPERM
                  ? 0
                  : 1);
    }
    int st;
    CHECK(waitpid(k, &st, 0) == k && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    CHECK(count_ifaddrs() == before);
    // lo down again: it keeps its addresses.
    CHECK(set_up(t, 1, 0) == 0);
    CHECK(has_ifaddr("lo", AF_INET, "127.0.0.1") == 1);
    if (fails == 0) printf("TEST PASS netlink\n");
    return fails != 0;
}
