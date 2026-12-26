// The neighbour table: RTM_NEWNEIGH, DELNEIGH, GETNEIGH, their notifications,
// SIOCSARP, SIOCGARP, SIOCDARP and /proc/net/arp, and what packets do to it.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
static int nl, mon, us;
static char m[1024];
static struct nlmsghdr *h = (void *)m;
static const char *name(int e) { return e ? strerrorname_np(e) : "ok"; }
static void put(int ty, const void *d, int n) {
    struct rtattr *a = (void *)(m + NLMSG_ALIGN(h->nlmsg_len));
    a->rta_type = ty, a->rta_len = RTA_LENGTH(n);
    memcpy(RTA_DATA(a), d, n);
    h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + RTA_ALIGN(a->rta_len);
}
static void *start(int ty, int fl, int len) {
    memset(m, 0, sizeof m);
    h->nlmsg_len = NLMSG_LENGTH(len), h->nlmsg_type = ty, h->nlmsg_flags = NLM_F_REQUEST | fl;
    return NLMSG_DATA(h);
}
static const char *mac(const unsigned char *b, int n) {
    static char s[128];
    char *p = s;
    *p = 0;
    for (int i = 0; i < n; i++)
        p += sprintf(p, "%s%02x", i ? ":" : "", b[i]);
    return s;
}
// Lines to be shown in order: the kernel's is that of a hash.
static char line[64][256];
static int lines;
static int cmp(const void *a, const void *b) { return strcmp(a, b); }
static void sorted(void) {
    qsort(line, lines, sizeof *line, cmp);
    for (int i = 0; i < lines; i++)
        puts(line[i]);
    lines = 0;
}
#define P(...) (at += snprintf(line[lines] + at, sizeof *line - at, __VA_ARGS__))
static void show(struct nlmsghdr *r) {
    int at = 0;
    struct ndmsg *d = NLMSG_DATA(r);
    struct rtattr *a = (void *)((char *)d + NLMSG_ALIGN(sizeof *d));
    int n = r->nlmsg_len - NLMSG_LENGTH(sizeof *d);
    char s[64];
    // The groups' own entries come and go.
    for (struct rtattr *x = a; RTA_OK(x, n); x = RTA_NEXT(x, n))
        if (x->rta_type == NDA_DST && *(unsigned char *)RTA_DATA(x) >= (d->ndm_family == AF_INET ? 224 : 0xff))
            return;
    n = r->nlmsg_len - NLMSG_LENGTH(sizeof *d);
    // Packets of this host to itself make some.
    if (d->ndm_ifindex == 1 && d->ndm_state == NUD_NOARP)
        return;
    P("  %s family %d dev %d state %#x flags %#x type %d msg flags %#x:", r->nlmsg_type == RTM_NEWNEIGH ? "new" : r->nlmsg_type == RTM_DELNEIGH ? "del" : "?", d->ndm_family, d->ndm_ifindex, d->ndm_state, d->ndm_flags, d->ndm_type, r->nlmsg_flags);
    for (; RTA_OK(a, n); a = RTA_NEXT(a, n)) {
        int l = RTA_PAYLOAD(a);
        if (a->rta_type == NDA_DST)
            P(" dst %s", inet_ntop(d->ndm_family, RTA_DATA(a), s, sizeof s));
        else if (a->rta_type == NDA_LLADDR)
            P(" lladdr %s", mac(RTA_DATA(a), l));
        else if (a->rta_type == NDA_CACHEINFO)
            P(" cacheinfo %d", l);
        else
            P(" attr %d len %d %#x", a->rta_type, l, l >= 4 ? *(int *)RTA_DATA(a) : l ? *(unsigned char *)RTA_DATA(a) : 0);
    }
    lines += lines < 63;
}
static int all;
static void heard(void) {
    char b[8192];
    int n;
    usleep(20000);
    while ((n = recv(mon, b, sizeof b, MSG_DONTWAIT)) > 0)
        for (struct nlmsghdr *r = (void *)b; NLMSG_OK(r, n); r = NLMSG_NEXT(r, n))
            show(r), all || !lines ? (void)0 : (printf("  told:"), sorted());
}
static int talk(const char *what) {
    char b[16384];
    int n, e = 0;
    printf("%s", what);
    send(nl, m, h->nlmsg_len, 0);
    int shown = 0;
    for (int done = 0; !done;) {
        struct pollfd p = {nl, POLLIN};
        if (poll(&p, 1, 1000) <= 0 || (n = recv(nl, b, sizeof b, 0)) <= 0) {
            printf(": no answer\n");
            break;
        }
        for (struct nlmsghdr *r = (void *)b; NLMSG_OK(r, n); r = NLMSG_NEXT(r, n)) {
            if (r->nlmsg_type == NLMSG_ERROR || r->nlmsg_type == NLMSG_DONE) {
                e = -*(int *)NLMSG_DATA(r);
                shown = lines;
                if (shown)
                    puts(":"), sorted();
                printf("%s %s", shown ? " " : ":", name(e));
                if (r->nlmsg_flags & NLM_F_ACK_TLVS) {
                    int at = r->nlmsg_type == NLMSG_DONE ? 4 : sizeof(struct nlmsgerr) + (r->nlmsg_flags & NLM_F_CAPPED ? 0 : e ? ((struct nlmsgerr *)NLMSG_DATA(r))->msg.nlmsg_len - sizeof(struct nlmsghdr) : 0);
                    struct rtattr *a = (void *)((char *)NLMSG_DATA(r) + NLMSG_ALIGN(at));
                    int l = r->nlmsg_len - NLMSG_LENGTH(NLMSG_ALIGN(at));
                    for (; RTA_OK(a, l); a = RTA_NEXT(a, l))
                        if (a->rta_type == NLMSGERR_ATTR_MSG)
                            printf(" (%s)", (char *)RTA_DATA(a));
                        else if (a->rta_type == NLMSGERR_ATTR_OFFS)
                            printf(" at %d", *(int *)RTA_DATA(a));
                        else if (a->rta_type == 5) // NLMSGERR_ATTR_MISS_TYPE
                            printf(" (no %d)", *(int *)RTA_DATA(a));
                }
                puts("");
                done = 1;
                break;
            }
            show(r);
        }
    }
    heard();
    return e;
}
static int fam = AF_INET;
static void dst(const char *s) {
    unsigned char b[16];
    inet_pton(fam, s, b);
    put(NDA_DST, b, fam == AF_INET ? 4 : 16);
}
static struct ndmsg *ask(int ty, int fl, const char *to, int dev, int state, int flags, int last) {
    struct ndmsg *d = start(ty, NLM_F_ACK | fl, sizeof *d);
    d->ndm_family = fam, d->ndm_ifindex = dev, d->ndm_state = state, d->ndm_flags = flags;
    if (to)
        dst(to);
    unsigned char ll[6] = {2, 0, 0, 0, 0, last};
    if (last)
        put(NDA_LLADDR, ll, 6);
    return d;
}
static void arp(void) {
    char b[4096];
    int f = open("/proc/net/arp", O_RDONLY), n = read(f, b, sizeof b - 1);
    b[n > 0 ? n : 0] = 0;
    close(f);
    for (char *l = strtok(b, "\n"); l && lines < 63; l = strtok(0, "\n"))
        snprintf(line[lines++], sizeof *line, "  arp: %s", l);
    sorted();
}
static void sarp(unsigned long cmd, const char *to, int last, int flags, const char *dev, int f, int hw) {
    struct arpreq r = {0};
    ((struct sockaddr_in *)&r.arp_pa)->sin_family = f;
    inet_aton(to, &((struct sockaddr_in *)&r.arp_pa)->sin_addr);
    r.arp_ha.sa_family = hw, r.arp_ha.sa_data[0] = 2, r.arp_ha.sa_data[5] = last;
    r.arp_flags = flags;
    ((struct sockaddr_in *)&r.arp_netmask)->sin_addr.s_addr = flags & ATF_NETMASK ? 0xffffffff : 0;
    strcpy(r.arp_dev, dev);
    int e = ioctl(us, cmd, &r) ? errno : 0;
    printf("%s %s flags %#x dev '%s' family %d hw %d: %s", cmd == SIOCSARP ? "SARP" : cmd == SIOCGARP ? "GARP" : "DARP", to, flags, dev, f, hw, name(e));
    if (!e && cmd == SIOCGARP)
        printf(" %s hw %d flags %#x dev '%s'", mac((void *)r.arp_ha.sa_data, 6), r.arp_ha.sa_family, r.arp_flags, r.arp_dev);
    puts("");
    heard();
}
static void sendto_(const char *to) {
    struct sockaddr_storage a = {fam};
    ((struct sockaddr_in *)&a)->sin_port = htons(9);
    inet_pton(fam, to, fam == AF_INET ? (void *)&((struct sockaddr_in *)&a)->sin_addr : (void *)&((struct sockaddr_in6 *)&a)->sin6_addr);
    int s = socket(fam, SOCK_DGRAM, 0), t = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    int e = sendto(s, "x", 1, 0, (void *)&a, fam == AF_INET ? 16 : 28) < 0 ? errno : 0;
    printf("send to %s: %s", to, name(e));
    unsigned char b[2048];
    struct pollfd p = {t, POLLIN};
    while (poll(&p, 1, 200) > 0) {
        struct sockaddr_ll l;
        socklen_t n = sizeof l;
        int k = recvfrom(t, b, sizeof b, 0, (void *)&l, &n), v6 = fam == AF_INET6;
        if (k > 40 && l.sll_pkttype == PACKET_OUTGOING && l.sll_ifindex == 2 && b[12] == (v6 ? 0x86 : 8) && b[13] == (v6 ? 0xdd : 0) && b[v6 ? 20 : 23] == 17) {
            printf(", leaves for %s", mac(b, 6));
            break;
        }
    }
    puts("");
    close(s), close(t);
}
static void set(const char *p, const char *v) {
    FILE *f = fopen(p, "w");
    if (f)
        fputs(v, f), fclose(f);
}
static void addr(const char *a, int len) {
    unsigned char b[16];
    inet_pton(fam, a, b);
    *(struct ifaddrmsg *)start(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE, sizeof(struct ifaddrmsg)) = (struct ifaddrmsg){fam, len, fam == AF_INET6 ? IFA_F_NODAD : 0, 0, 2};
    put(IFA_LOCAL, b, fam == AF_INET ? 4 : 16), put(IFA_ADDRESS, b, fam == AF_INET ? 4 : 16);
    send(nl, m, h->nlmsg_len, 0);
    recv(nl, m, sizeof m, 0);
}
static void dump(const char *what) {
    struct ndmsg *d = start(RTM_GETNEIGH, NLM_F_DUMP, sizeof *d);
    d->ndm_family = fam;
    talk(what);
}
static void flags(int up, int noarp) {
    struct ifreq q = {.ifr_name = "eth0", .ifr_flags = IFF_MULTICAST | (up ? IFF_UP : 0) | (noarp ? IFF_NOARP : 0)};
    printf("eth0 %s%s: ", up ? "up" : "down", noarp ? ", no ARP" : "");
    puts(name(ioctl(us, SIOCSIFFLAGS, &q) ? errno : 0));
    // What it tells of comes in any order.
    all = 1, usleep(100000), heard(), sorted(), all = 0;
}
// One of each kind, with a packet waiting for the last.
static int some(void) {
    int C = NLM_F_CREATE, one = 1;
    const char *v[] = {fam == AF_INET ? "10.0.2.81" : "fec0::81", fam == AF_INET ? "10.0.2.82" : "fec0::82", fam == AF_INET ? "10.0.2.83" : "fec0::83"};
    ask(RTM_NEWNEIGH, C, v[0], 2, NUD_PERMANENT, 0, 1), talk("permanent");
    ask(RTM_NEWNEIGH, C, v[1], 2, NUD_STALE, 0, 2), talk("stale");
    ask(RTM_NEWNEIGH, C, v[0], 2, 0, NTF_PROXY, 0), talk("proxy");
    int s = socket(fam, SOCK_DGRAM, 0);
    setsockopt(s, fam == AF_INET ? SOL_IP : SOL_IPV6, fam == AF_INET ? IP_RECVERR : IPV6_RECVERR, &one, 4);
    struct sockaddr_storage a = {fam};
    ((struct sockaddr_in *)&a)->sin_port = htons(9);
    inet_pton(fam, v[2], fam == AF_INET ? (void *)&((struct sockaddr_in *)&a)->sin_addr : (void *)&((struct sockaddr_in6 *)&a)->sin6_addr);
    if (sendto(s, "x", 1, 0, (void *)&a, fam == AF_INET ? 16 : 28) != 1)
        perror("  sendto");
    return s;
}
static void left(int s) {
    dump("left");
    struct ndmsg *d = start(RTM_GETNEIGH, NLM_F_DUMP, sizeof *d);
    d->ndm_family = fam, d->ndm_flags = NTF_PROXY, talk("proxies left");
    sleep(4);
    int e = 0;
    socklen_t n = sizeof e;
    getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &n);
    printf("the one that waited: %s\n", name(e));
    close(s);
}
// More than there is room for.
static void fill(void) {
    int n = 0, e = 0;
    for (; n < 1100 && !e; n++) {
        char a[32], b[512];
        sprintf(a, "10.0.%d.%d", 3 + n / 200, 1 + n % 200);
        ask(RTM_NEWNEIGH, NLM_F_CREATE, a, 2, NUD_STALE, 0, 1);
        send(nl, m, h->nlmsg_len, 0);
        recv(nl, b, sizeof b, 0);
        e = -*(int *)NLMSG_DATA((struct nlmsghdr *)b);
    }
    printf("full after %d: %s\n", n - 1, name(e));
    ask(RTM_NEWNEIGH, NLM_F_CREATE, "10.0.9.9", 2, NUD_PERMANENT, 0, 1), talk("a permanent one");
}
int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 1024);
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE), mon = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    us = socket(AF_INET, SOCK_DGRAM, 0);
    int one = 1;
    setsockopt(nl, SOL_NETLINK, NETLINK_EXT_ACK, &one, 4);
    set("/proc/sys/net/ipv6/conf/eth0/accept_ra", "0");
    static const char *const dev[] = {"lo", "eth0"};
    for (int i = 0; i < 2; i++) {
        struct ifreq q = {.ifr_flags = 0};
        strcpy(q.ifr_name, dev[i]);
        ioctl(us, SIOCSIFFLAGS, &q);
        q.ifr_flags = IFF_UP | (i ? IFF_MULTICAST : 0);
        ioctl(us, SIOCSIFFLAGS, &q);
    }
    sleep(2);
    struct sockaddr_nl g = {AF_NETLINK, 0, 0, RTMGRP_NEIGH};
    int new = RTM_NEWNEIGH, del = RTM_DELNEIGH, get = RTM_GETNEIGH, C = NLM_F_CREATE, X = NLM_F_EXCL, R = NLM_F_REPLACE;
    for (int v = 0; v < 2; v++) {
        fam = v ? AF_INET6 : AF_INET;
        const char *a = v ? "fec0::50" : "10.0.2.50", *b = v ? "fec0::51" : "10.0.2.51", *c = v ? "fec0::52" : "10.0.2.52", *far = v ? "2001:db8::1" : "198.51.100.1";
        printf("family %d\n", fam);
        addr(v ? "fec0::15" : "10.0.2.15", v ? 64 : 24);
        dump("empty");
        if (!v)
            bind(mon, (void *)&g, sizeof g);
        static const int states[] = {NUD_PERMANENT, NUD_REACHABLE, NUD_STALE, NUD_DELAY, NUD_NOARP, NUD_NONE, NUD_INCOMPLETE, NUD_FAILED, NUD_PROBE, 0x100, 0x82};
        for (int i = 0; i < 11; i++) {
            printf("state %#x\n", states[i]);
            ask(new, C | X, a, 2, states[i], 0, 1), talk("add");
            ask(get, 0, a, 2, 0, 0, 0), talk("get");
            ask(del, 0, a, 2, 0, 0, 0), talk("delete");
            ask(new, C | X, a, 2, states[i], 0, 0), talk("add without address");
            ask(del, 0, a, 2, 0, 0, 0), talk("delete");
        }
        puts("what adding needs");
        ask(new, 0, a, 2, NUD_PERMANENT, 0, 1), talk("no create");
        ask(new, C, a, 2, NUD_PERMANENT, 0, 1), talk("create");
        ask(new, C | X, a, 2, NUD_PERMANENT, 0, 2), talk("again, exclusive");
        ask(new, C, a, 2, NUD_PERMANENT, 0, 2), talk("again, another address");
        ask(new, C, a, 2, NUD_REACHABLE, 0, 0), talk("again, no address");
        ask(new, R, a, 2, NUD_PERMANENT, 0, 3), talk("replace");
        ask(new, C | R, b, 2, NUD_STALE, 0, 4), talk("replace or create");
        ask(new, C, 0, 2, NUD_PERMANENT, 0, 1), talk("no destination");
        ask(new, C, c, 0, NUD_PERMANENT, 0, 1), talk("no device");
        ask(new, C, c, 99, NUD_PERMANENT, 0, 1), talk("unknown device");
        ask(new, C, c, 1, NUD_PERMANENT, 0, 1), talk("on lo");
        ask(new, C, far, 2, NUD_PERMANENT, 0, 1), talk("off the link");
        ask(new, C, c, 2, NUD_PERMANENT, 0, 0), put(NDA_LLADDR, "\2\0\0\0", 4), talk("short address");
        ask(new, C, 0, 2, NUD_PERMANENT, 0, 1), put(NDA_DST, "\12\0", 2), talk("short destination");
        ask(new, C, c, 2, NUD_PERMANENT, NTF_ROUTER, 1), talk("a router");
        ask(new, C, c, 2, NUD_PERMANENT, NTF_EXT_LEARNED, 1), talk("learned elsewhere");
        ask(new, C, c, 2, NUD_PERMANENT, NTF_USE, 1), talk("used");
        ask(new, C, c, 2, NUD_PERMANENT, NTF_SELF, 1), talk("self");
        ask(new, C, c, 2, NUD_PERMANENT, 0, 5), put(NDA_PROTOCOL, "\7", 1), talk("a protocol");
        ask(new, C, c, 2, NUD_PERMANENT, 0, 5), put(NDA_FLAGS_EXT, &one, 4), talk("managed");
        dump("all");
        arp();
        puts("asking");
        ask(get, 0, a, 0, 0, 0, 0), talk("no device");
        ask(get, 0, a, 99, 0, 0, 0), talk("unknown device");
        ask(get, 0, 0, 2, 0, 0, 0), talk("no destination");
        ask(get, 0, far, 1, 0, 0, 0), talk("nobody");
        ask(get, 0, a, 2, NUD_STALE, 0, 0), talk("with a state");
        ask(get, 0, a, 2, 0, 0, 1), talk("with an address");
        struct ndmsg *d = start(get, NLM_F_DUMP, sizeof *d);
        int i1 = 1, i99 = 99;
        d->ndm_family = fam, put(NDA_IFINDEX, &i1, 4), talk("all on lo");
        d = start(get, NLM_F_DUMP, sizeof *d);
        d->ndm_family = fam, put(NDA_IFINDEX, &i99, 4), talk("all on 99");
        puts("proxies");
        ask(new, C, a, 2, 0, NTF_PROXY, 0), talk("add");
        ask(new, C, b, 0, 0, NTF_PROXY, 0), talk("add on any");
        ask(get, 0, a, 2, 0, NTF_PROXY, 0), talk("get");
        d = start(get, NLM_F_DUMP, sizeof *d);
        d->ndm_family = fam, d->ndm_flags = NTF_PROXY, talk("all");
        ask(del, 0, a, 2, 0, NTF_PROXY, 0), talk("delete");
        ask(del, 0, a, 2, 0, NTF_PROXY, 0), talk("delete again");
        ask(del, 0, b, 0, 0, NTF_PROXY, 0), talk("delete on any");
        puts("deleting");
        ask(del, 0, c, 2, 0, 0, 0), talk("the managed one");
        ask(del, 0, a, 0, 0, 0, 0), talk("no device");
        ask(del, 0, a, 99, 0, 0, 0), talk("unknown device");
        ask(del, 0, 0, 2, 0, 0, 0), talk("no destination");
        ask(del, 0, far, 1, 0, 0, 0), talk("nobody");
        ask(del, 0, a, 2, 0, 0, 0), talk("one");
        ask(del, 0, a, 2, 0, 0, 0), talk("again");
        puts("packets");
        sendto_(b);
        ask(get, 0, b, 2, 0, 0, 0), talk("a stale one, used");
        ask(del, 0, b, 2, 0, 0, 0), talk("delete");
        ask(new, C, a, 2, NUD_PERMANENT, 0, 9), talk("a permanent one");
        sendto_(a);
        sendto_(v ? "fec0::2" : "10.0.2.2");
        ask(get, 0, v ? "fec0::2" : "10.0.2.2", 2, 0, 0, 0), talk("one that answers");
        sendto_(v ? "fec0::60" : "10.0.2.60");
        ask(get, 0, v ? "fec0::60" : "10.0.2.60", 2, 0, 0, 0), talk("one that doesn't");
        arp();
        sleep(4);
        ask(get, 0, v ? "fec0::60" : "10.0.2.60", 2, 0, 0, 0), talk("later");
        arp();
        dump("all");
    }
    puts("the link");
    for (int v = 0; v < 2; v++) {
        fam = v ? AF_INET6 : AF_INET;
        flags(0, 0), flags(1, 0), sleep(2);
        addr(v ? "fec0::15" : "10.0.2.15", v ? 64 : 24);
        int s = some();
        flags(0, 0), left(s), flags(1, 0), sleep(2);
        addr(v ? "fec0::15" : "10.0.2.15", v ? 64 : 24);
        s = some();
        flags(1, 1), left(s), flags(1, 0);
    }
    fam = AF_INET;
    int w = some();
    struct ifreq q = {.ifr_name = "eth0"};
    q.ifr_addr.sa_family = AF_INET;
    puts("no address");
    ioctl(us, SIOCSIFADDR, &q);
    all = 1, usleep(100000), heard(), sorted(), all = 0;
    left(w);
    addr("10.0.2.15", 24);
    close(mon), mon = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    fill();
    flags(0, 0), flags(1, 0);
    addr("10.0.2.15", 24);
    bind(mon, (void *)&g, sizeof g);
    puts("ioctls");
    static const int flags[] = {0, ATF_COM, ATF_PERM, ATF_COM | ATF_PERM, ATF_PUBL, ATF_PUBL | ATF_NETMASK, ATF_NETMASK, ATF_DONTPUB, ATF_USETRAILERS, ATF_MAGIC};
    for (int i = 0; i < 10; i++) {
        sarp(SIOCSARP, "10.0.2.70", i + 1, flags[i], "eth0", AF_INET, ARPHRD_ETHER);
        sarp(SIOCGARP, "10.0.2.70", 0, 0, "eth0", AF_INET, 0);
        sarp(SIOCDARP, "10.0.2.70", 0, 0, "eth0", AF_INET, 0);
    }
    sarp(SIOCSARP, "10.0.2.71", 1, ATF_COM, "", AF_INET, ARPHRD_ETHER);
    sarp(SIOCSARP, "198.51.100.1", 1, ATF_COM, "", AF_INET, ARPHRD_ETHER);
    sarp(SIOCSARP, "10.0.2.72", 1, ATF_COM, "none", AF_INET, ARPHRD_ETHER);
    sarp(SIOCSARP, "10.0.2.72", 1, ATF_COM, "lo", AF_INET, ARPHRD_ETHER);
    sarp(SIOCSARP, "10.0.2.72", 1, ATF_COM, "eth0", AF_INET6, ARPHRD_ETHER);
    sarp(SIOCSARP, "10.0.2.72", 1, ATF_COM, "eth0", 0, ARPHRD_ETHER);
    sarp(SIOCSARP, "10.0.2.72", 1, ATF_COM, "eth0", AF_INET, 77);
    sarp(SIOCGARP, "10.0.2.71", 0, 0, "", AF_INET, 0);
    sarp(SIOCGARP, "10.0.2.99", 0, 0, "eth0", AF_INET, 0);
    sarp(SIOCDARP, "10.0.2.99", 0, 0, "eth0", AF_INET, 0);
    sarp(SIOCDARP, "10.0.2.71", 0, 0, "", AF_INET, 0);
    sarp(SIOCDARP, "10.0.2.71", 0, ATF_PUBL, "eth0", AF_INET, 0);
    arp();
    if (setresuid(1000, 1000, 1000))
        return 1;
    sarp(SIOCSARP, "10.0.2.72", 1, ATF_COM, "eth0", AF_INET, ARPHRD_ETHER);
    sarp(SIOCDARP, "10.0.2.70", 0, 0, "eth0", AF_INET, 0);
    sarp(SIOCGARP, "10.0.2.2", 0, 0, "eth0", AF_INET, 0);
    fam = AF_INET;
    ask(new, C, "10.0.2.72", 2, NUD_PERMANENT, 0, 1), talk("add as a user");
    ask(get, 0, "10.0.2.2", 2, 0, 0, 0), talk("get as a user");
    puts("TEST PASS neigh");
}
