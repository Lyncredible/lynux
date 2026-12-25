// What is sent follows the policy rules: which router each socket's packets
// ask for, their source addresses, and what a socket is told.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fib_rules.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
static int nl, tap;
static char m[1024];
static struct nlmsghdr *h = (void *)m;
static const char *name(int e) { return e ? strerrorname_np(e) : "ok"; }
static void put(int ty, const void *d, int n) {
    struct rtattr *a = (void *)(m + NLMSG_ALIGN(h->nlmsg_len));
    a->rta_type = ty, a->rta_len = RTA_LENGTH(n);
    memcpy(RTA_DATA(a), d, n);
    h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + RTA_ALIGN(a->rta_len);
}
static void ip(int ty, int fam, const char *s) {
    unsigned char b[16];
    inet_pton(fam, s, b);
    put(ty, b, fam == AF_INET ? 4 : 16);
}
static void *start(int ty, int fl, int len) {
    memset(m, 0, sizeof m);
    h->nlmsg_len = NLMSG_LENGTH(len), h->nlmsg_type = ty, h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | fl;
    return NLMSG_DATA(h);
}
static int talk(void) {
    char r[4096];
    send(nl, m, h->nlmsg_len, 0);
    recv(nl, r, sizeof r, 0);
    return -((struct nlmsgerr *)NLMSG_DATA((struct nlmsghdr *)r))->error;
}
static void addr(int fam, const char *a, int len) {
    *(struct ifaddrmsg *)start(RTM_NEWADDR, NLM_F_CREATE, sizeof(struct ifaddrmsg)) = (struct ifaddrmsg){fam, len, fam == AF_INET6 ? IFA_F_NODAD : 0, 0, 2};
    ip(IFA_LOCAL, fam, a), ip(IFA_ADDRESS, fam, a);
    talk();
}
static void route(int fam, const char *via, const char *src, int table, int type) {
    int two = 2;
    *(struct rtmsg *)start(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, sizeof(struct rtmsg)) = (struct rtmsg){.rtm_family = fam, .rtm_protocol = RTPROT_BOOT, .rtm_type = type};
    put(RTA_TABLE, &table, 4);
    if (via)
        ip(RTA_GATEWAY, fam, via), put(RTA_OIF, &two, 4);
    if (src)
        ip(RTA_PREFSRC, fam, src);
    int e = talk();
    if (e)
        printf("route %d table %d: %s\n", fam, table, name(e));
}
// At priority 10: by attribute `ty`, or a source address.
static void rule(int fam, int ty, const void *d, int n, int action, int table, const char *from) {
    struct fib_rule_hdr *f = start(RTM_NEWRULE, NLM_F_CREATE, sizeof *f);
    unsigned prio = 10;
    f->family = fam, f->action = action, f->table = table;
    put(FRA_PRIORITY, &prio, 4);
    if (ty == -1)
        f->tos = *(int *)d;
    else if (ty)
        put(ty, d, n);
    if (from)
        ip(FRA_SRC, fam, from), f->src_len = fam == AF_INET ? 32 : 128;
    int e = talk();
    if (e)
        printf("rule: %s\n", name(e));
}
static void norule(int fam) {
    struct fib_rule_hdr *f = start(RTM_DELRULE, 0, sizeof *f);
    unsigned prio = 10;
    f->family = fam;
    put(FRA_PRIORITY, &prio, 4);
    talk();
}
// The router a packet to `to` goes by, and its source. QEMU's 10.0.2.2 and .3
// (fec0::2 and ::3) have hardware addresses that end so.
static void asked(int fam, const void *to) {
    unsigned char b[2048];
    char s[64];
    struct pollfd p = {tap, POLLIN};
    int v6 = fam == AF_INET6, w = v6 ? 16 : 4, at = v6 ? 22 : 26;
    for (int left = 20; left > 0;) {
        if (poll(&p, 1, 10) <= 0) {
            left--;
            continue;
        }
        struct sockaddr_ll a;
        socklen_t l = sizeof a;
        int n = recvfrom(tap, b, sizeof b, MSG_DONTWAIT, (void *)&a, &l);
        if (n < 42 || a.sll_pkttype != PACKET_OUTGOING || a.sll_ifindex != 2)
            continue;
        if (memcmp(b + 12, v6 ? "\x86\xdd" : "\x08\x00", 2) || memcmp(b + at + w, to, w))
            continue;
        printf(" by router %d from %s", b[5], inet_ntop(fam, b + at, s, sizeof s));
        return;
    }
    printf(" not sent");
}
static void flush(void) {
    char b[2048];
    while (recv(tap, b, sizeof b, MSG_DONTWAIT) > 0)
        ;
}
enum { MARK = 1, TOS = 2, USER = 4, BIND = 8, PORT = 16, CON = 32, DEV = 64 };
static void one(int fam, int type, int how) {
    int v6 = fam == AF_INET6, k = 5, e;
    struct sockaddr_storage to = {fam}, me = {fam};
    socklen_t len = v6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
    void *ta = v6 ? (void *)&((struct sockaddr_in6 *)&to)->sin6_addr : (void *)&((struct sockaddr_in *)&to)->sin_addr;
    void *ma = v6 ? (void *)&((struct sockaddr_in6 *)&me)->sin6_addr : (void *)&((struct sockaddr_in *)&me)->sin_addr;
    // Another destination each time: no answer is remembered.
    static int n;
    char t[64];
    snprintf(t, sizeof t, v6 ? "2001:db8::%x" : "198.51.100.%d", ++n % 250 + 1);
    inet_pton(fam, t, ta);
    ((struct sockaddr_in *)&to)->sin_port = htons(80);
    int proto = type == SOCK_RAW ? (v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP) : 0;
    int s = socket(fam, type | SOCK_NONBLOCK, proto);
    printf("  %s%s%s%s%s%s%s%s:", type == SOCK_DGRAM ? "udp" : type == SOCK_STREAM ? "tcp" : "raw", how & MARK ? " mark" : "", how & TOS ? " tos" : "", how & USER ? " user" : "", how & BIND ? " bound" : "", how & PORT ? " port" : "", how & CON ? " connected" : "", how & DEV ? " dev" : "");
    if (how & MARK)
        setsockopt(s, SOL_SOCKET, SO_MARK, &k, 4);
    k = 0x10;
    if (how & TOS)
        setsockopt(s, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_TCLASS : IP_TOS, &k, 4);
    if (how & USER)
        fchown(s, 1000, 0);
    if (how & DEV)
        setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, "eth0", 5);
    if (how & (BIND | PORT)) {
        if (how & BIND)
            inet_pton(fam, v6 ? "fec0::16" : "10.0.2.16", ma);
        if (how & PORT)
            ((struct sockaddr_in *)&me)->sin_port = htons(1000);
        k = 1;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &k, 4);
        if (bind(s, (void *)&me, len))
            printf(" bind %s", name(errno));
    }
    flush();
    // IPv6: an experimental type, as some QEMUs complain about echoes.
    unsigned char b[8] = {v6 ? 200 : 8};
    if (type == SOCK_RAW)
        ((struct sockaddr_in *)&to)->sin_port = 0;
    if (type == SOCK_STREAM || how & CON) {
        e = connect(s, (void *)&to, len) ? errno : 0;
        printf(" connect %s", name(e));
        len = sizeof me;
        if (!getsockname(s, (void *)&me, &len))
            printf(" from %s", inet_ntop(fam, ma, t, sizeof t));
        if (type != SOCK_STREAM)
            printf(" send %s", name(send(s, b, 8, 0) < 0 ? errno : 0));
    } else {
        e = sendto(s, b, 8, 0, (void *)&to, len) < 0 ? errno : 0;
        printf(" send %s", name(e));
    }
    asked(fam, ta);
    puts("");
    close(s);
}
static void all(int fam, const char *what) {
    puts(what);
    static const int how[][2] = {{SOCK_DGRAM, 0}, {SOCK_DGRAM, CON}, {SOCK_DGRAM, MARK}, {SOCK_DGRAM, TOS}, {SOCK_DGRAM, USER}, {SOCK_DGRAM, BIND}, {SOCK_DGRAM, PORT}, {SOCK_DGRAM, DEV}, {SOCK_STREAM, 0}, {SOCK_STREAM, MARK}, {SOCK_STREAM, TOS}, {SOCK_STREAM, USER}, {SOCK_STREAM, BIND}, {SOCK_STREAM, PORT}, {SOCK_RAW, 0}, {SOCK_RAW, MARK}, {SOCK_RAW, BIND}};
    for (unsigned i = 0; i < sizeof how / sizeof *how; i++)
        one(fam, how[i][0], how[i][1]);
}
static void set(const char *p, const char *v) {
    FILE *f = fopen(p, "w");
    if (f)
        fputs(v, f), fclose(f);
}
int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 1024);
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    set("/proc/sys/net/ipv6/conf/eth0/accept_ra", "0");
    static const char *const dev[] = {"lo", "eth0"};
    for (int i = 0; i < 2; i++) {
        struct ifreq q = {.ifr_flags = 0};
        strcpy(q.ifr_name, dev[i]);
        ioctl(s, SIOCSIFFLAGS, &q);
        q.ifr_flags = IFF_UP | (i ? IFF_MULTICAST : 0);
        ioctl(s, SIOCSIFFLAGS, &q);
    }
    sleep(2);
    addr(AF_INET, "10.0.2.15", 24), addr(AF_INET, "10.0.2.16", 24), addr(AF_INET, "10.0.2.17", 24);
    addr(AF_INET6, "fec0::15", 64), addr(AF_INET6, "fec0::16", 64), addr(AF_INET6, "fec0::17", 64);
    tap = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    static const int fams[] = {AF_INET, AF_INET6};
    for (int i = 0; i < 2; i++) {
        int f = fams[i];
        // The routers of QEMU.
        route(f, i ? "fec0::2" : "10.0.2.2", 0, 254, 1);
        route(f, i ? "fec0::3" : "10.0.2.3", 0, 100, 1);
        route(f, i ? "fec0::3" : "10.0.2.3", i ? "fec0::17" : "10.0.2.17", 101, 1);
        route(f, 0, 0, 102, 7);
        printf("family %d\n", f);
        all(f, "no rule");
        unsigned five = 5, sixteen = 16, uid[2] = {1000, 1000};
        unsigned char tcp = 6, udp = 17;
        unsigned short port[2] = {1000, 1000}, dport[2] = {80, 80};
        rule(f, 0, 0, 0, 1, 100, 0), all(f, "all"), norule(f);
        rule(f, 0, 0, 0, 1, 101, 0), all(f, "all, with a source"), norule(f);
        rule(f, FRA_FWMARK, &five, 4, 1, 100, 0), all(f, "by mark"), norule(f);
        rule(f, -1, &sixteen, 4, 1, 100, 0), all(f, "by tos"), norule(f);
        rule(f, FRA_UID_RANGE, uid, 8, 1, 100, 0), all(f, "by user"), norule(f);
        rule(f, 0, 0, 0, 1, 100, i ? "fec0::16" : "10.0.2.16"), all(f, "by source"), norule(f);
        rule(f, 0, 0, 0, 1, 100, i ? "fec0::17" : "10.0.2.15"), all(f, "by the usual source"), norule(f);
        rule(f, FRA_IP_PROTO, &tcp, 1, 1, 100, 0), all(f, "tcp"), norule(f);
        rule(f, FRA_IP_PROTO, &udp, 1, 1, 100, 0), all(f, "udp"), norule(f);
        rule(f, FRA_SPORT_RANGE, port, 4, 1, 100, 0), all(f, "by port"), norule(f);
        rule(f, FRA_DPORT_RANGE, dport, 4, 1, 100, 0), all(f, "by destination port"), norule(f);
        rule(f, FRA_IIFNAME, "lo", 3, 1, 100, 0), all(f, "from here"), norule(f);
        rule(f, FRA_OIFNAME, "eth0", 5, 1, 100, 0), all(f, "by interface"), norule(f);
        rule(f, 0, 0, 0, 1, 102, 0), all(f, "refusing route"), norule(f);
        rule(f, 0, 0, 0, 8, 0, 0), all(f, "prohibited"), norule(f);
        rule(f, FRA_FWMARK, &five, 4, 6, 0, 0), all(f, "blackhole by mark"), norule(f);
    }
    // From a loopback address, out of an interface or not.
    puts("from loopback");
    static const char *const to[] = {"198.51.100.1", "10.0.2.15", "10.0.2.9"};
    for (int i = 0; i < 18; i++) {
        int t = i / 6 == 1 ? SOCK_STREAM : SOCK_DGRAM, c = i / 6 > 0, d = i % 2;
        struct sockaddr_in a = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}}, b = {AF_INET, htons(80)};
        int s = socket(AF_INET, t | SOCK_NONBLOCK, 0);
        inet_aton(to[i % 6 / 2], &b.sin_addr);
        bind(s, (void *)&a, sizeof a);
        if (d)
            setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, "eth0", 5);
        flush();
        int e = (c ? connect(s, (void *)&b, sizeof b) : sendto(s, "x", 1, 0, (void *)&b, sizeof b)) < 0 ? errno : 0;
        printf("  %s to %s%s: %s", t == SOCK_STREAM ? "tcp" : c ? "udp connect" : "udp", to[i % 6 / 2], d ? " dev" : "", name(e));
        asked(AF_INET, &b.sin_addr);
        puts("");
        close(s);
    }
    puts("TEST PASS ruletx");
}
