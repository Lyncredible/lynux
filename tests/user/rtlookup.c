// Route lookups over netlink as for a packet that came in (RTA_IIF), and
// with a mark, ports, protocol, TOS and user.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fib_rules.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
static int nl;
static char m[1024], r[32768];
static struct nlmsghdr *h = (void *)m;
static const char *name(int e) { return e ? strerrorname_np(e) : "ok"; }
static void put(int ty, const void *d, int n) {
    struct rtattr *a = (void *)(m + NLMSG_ALIGN(h->nlmsg_len));
    a->rta_type = ty;
    a->rta_len = RTA_LENGTH(n);
    memcpy(RTA_DATA(a), d, n);
    h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + RTA_ALIGN(a->rta_len);
}
static void sysctl_(const char *p, const char *v) {
    char b[128];
    sprintf(b, "/proc/sys/net/%s", p);
    int f = open(b, O_WRONLY);
    if (f < 0 || write(f, v, strlen(v)) < 0)
        printf("%s: %s\n", p, name(errno));
    close(f);
}
static void begin(int cmd, int fl, int fam) {
    memset(m, 0, sizeof m);
    h->nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
    h->nlmsg_type = cmd;
    h->nlmsg_flags = NLM_F_REQUEST | fl;
    ((struct rtmsg *)NLMSG_DATA(h))->rtm_family = fam;
}
static void ip(int ty, int fam, const char *s) {
    unsigned char b[16];
    inet_pton(fam, s, b);
    put(ty, b, fam == AF_INET ? 4 : 16);
}
static int talk(void) {
    send(nl, m, h->nlmsg_len, 0);
    recv(nl, r, sizeof r, 0);
    struct nlmsghdr *x = (void *)r;
    return x->nlmsg_type == NLMSG_ERROR ? -((struct nlmsgerr *)NLMSG_DATA(x))->error : 0;
}
static void body(struct nlmsghdr *x) {
    struct rtmsg *t = NLMSG_DATA(x);
    printf("%d t%d p%d s%d f%x tos %x /%d /%d", t->rtm_type, t->rtm_table, t->rtm_protocol, t->rtm_scope, t->rtm_flags, t->rtm_tos, t->rtm_src_len, t->rtm_dst_len);
    int n = RTM_PAYLOAD(x);
    for (struct rtattr *a = RTM_RTA(t); RTA_OK(a, n); a = RTA_NEXT(a, n)) {
        char b[64];
        int l = RTA_PAYLOAD(a), y = a->rta_type;
        if (y == RTA_DST || y == RTA_SRC || y == RTA_GATEWAY || y == RTA_PREFSRC)
            printf(" %d:%s", y, inet_ntop(t->rtm_family, RTA_DATA(a), b, sizeof b));
        else if (y == RTA_CACHEINFO)
            printf(" cache:%d", ((struct rta_cacheinfo *)RTA_DATA(a))->rta_error);
        else if (l == 4)
            printf(" %d:%x", y, *(int *)RTA_DATA(a));
        else
            printf(" %d(%d)", y, l);
    }
    puts("");
}
// "dst src iif oif mark tos flags proto sport dport uid"; - for none.
static void get(int fam, const char *dst, const char *src, int iif, int oif, unsigned mark, int tos, unsigned fl, int proto, int sp, int dp, int uid) {
    begin(RTM_GETROUTE, 0, fam);
    struct rtmsg *t = NLMSG_DATA(h);
    int w = fam == AF_INET ? 32 : 128;
    t->rtm_tos = tos;
    t->rtm_flags = fl;
    printf("  %s<%s", dst ? dst : "-", src ? src : "-");
    const struct {
        const char *what;
        unsigned v;
    } o[] = {{"iif", iif}, {"oif", oif}, {"mark", mark}, {"tos", tos}, {"flags", fl}, {"proto", proto}, {"sport", sp}, {"dport", dp}, {"uid", uid}};
    for (int i = 0; i < 9; i++)
        if (o[i].v)
            printf(" %s %x", o[i].what, o[i].v);
    printf(": ");
    if (dst)
        ip(RTA_DST, fam, dst), t->rtm_dst_len = w;
    if (src)
        ip(RTA_SRC, fam, src), t->rtm_src_len = w;
    if (iif)
        put(RTA_IIF, &iif, 4);
    if (oif)
        put(RTA_OIF, &oif, 4);
    if (mark)
        put(RTA_MARK, &mark, 4);
    unsigned char p = proto;
    unsigned short s = htons(sp), d = htons(dp);
    if (proto)
        put(RTA_IP_PROTO, &p, 1);
    if (sp)
        put(RTA_SPORT, &s, 2);
    if (dp)
        put(RTA_DPORT, &d, 2);
    if (uid)
        put(RTA_UID, &uid, 4);
    int e = talk();
    if (e)
        printf("%s\n", name(e));
    else
        body((void *)r);
}
static void rules(int fam) {
    begin(RTM_GETRULE, NLM_F_DUMP, fam);
    send(nl, m, h->nlmsg_len, 0);
    for (;;) {
        int n = recv(nl, r, sizeof r, 0);
        for (struct nlmsghdr *x = (void *)r; NLMSG_OK(x, n); x = NLMSG_NEXT(x, n)) {
            if (x->nlmsg_type == NLMSG_DONE)
                return;
            if (x->nlmsg_type == NLMSG_ERROR) {
                printf("  rules: %s\n", name(-((struct nlmsgerr *)NLMSG_DATA(x))->error));
                return;
            }
            struct fib_rule_hdr *f = NLMSG_DATA(x);
            printf("  rule %d %d %d %d table %d %d %d action %d flags %x:", f->family, f->dst_len, f->src_len, f->tos, f->table, f->res1, f->res2, f->action, f->flags);
            int k = x->nlmsg_len - NLMSG_LENGTH(sizeof *f);
            for (struct rtattr *a = (void *)(f + 1); RTA_OK(a, k); a = RTA_NEXT(a, k))
                printf(RTA_PAYLOAD(a) == 4 ? " %d:%x" : " %d(%d)", a->rta_type, RTA_PAYLOAD(a) == 4 ? *(int *)RTA_DATA(a) : (int)RTA_PAYLOAD(a));
            puts("");
        }
    }
}
static void add(int fam, const char *dst, int len, const char *via, int oif, int type, int tos) {
    begin(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, fam);
    struct rtmsg *t = NLMSG_DATA(h);
    t->rtm_table = RT_TABLE_MAIN;
    t->rtm_protocol = RTPROT_BOOT;
    t->rtm_type = type;
    t->rtm_tos = tos;
    t->rtm_scope = via || type > 1 ? 0 : RT_SCOPE_LINK;
    t->rtm_dst_len = len;
    if (len)
        ip(RTA_DST, fam, dst);
    if (via)
        ip(RTA_GATEWAY, fam, via);
    if (oif)
        put(RTA_OIF, &oif, 4);
    printf("add %s/%d via %s dev %d type %d tos %x: %s\n", dst, len, via ? via : "-", oif, type, tos, name(talk()));
}
static void addr(int fam, int dev, const char *a, int len) {
    begin(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE, fam);
    h->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
    struct ifaddrmsg *i = NLMSG_DATA(h);
    i->ifa_family = fam;
    i->ifa_prefixlen = len;
    i->ifa_index = dev;
    i->ifa_flags = fam == AF_INET6 ? IFA_F_NODAD : 0;
    ip(IFA_LOCAL, fam, a);
    ip(IFA_ADDRESS, fam, a);
    talk(); // Lynux may have it already.
}
static void round_(int fam) {
    int four = fam == AF_INET;
    const char *own = four ? "10.0.2.15" : "fd00::15", *near = four ? "10.0.2.77" : "fd00::77", *far = four ? "8.8.8.8" : "2001:db8::8";
    const char *no = four ? "10.66.1.1" : "fd66::1", *lo = four ? "127.0.0.1" : "::1", *grp = four ? "224.1.1.1" : "ff02::1234";
    const char *other = four ? "10.99.1.1" : "fd99::1";
    const char *to[] = {own, near, far, no, lo, grp, four ? "255.255.255.255" : "fe80::1", four ? "10.0.2.255" : "::", other, four ? "0.0.0.0" : "::ffff:1.2.3.4", 0};
    const char *from[] = {0, near, far, own, lo, no, grp, other};
    for (int i = 0; i < 11; i++)
        for (int k = 0; k < 8; k++)
            get(fam, to[i], from[k], 2, 0, 0, 0, 0, 0, 0, 0, 0);
    for (int i = 0; i < 11; i++) {
        get(fam, to[i], near, 1, 0, 0, 0, 0, 0, 0, 0, 0);
        get(fam, to[i], near, 2, 2, 0, 0, 0, 0, 0, 0, 0);
        get(fam, to[i], near, 2, 1, 0, 0, 0, 0, 0, 0, 0);
        get(fam, to[i], near, 2, 0, 0, 0, RTM_F_LOOKUP_TABLE, 0, 0, 0, 0);
        get(fam, to[i], near, 2, 0, 0, 0, RTM_F_FIB_MATCH, 0, 0, 0, 0);
        get(fam, to[i], near, 9, 0, 0, 0, 0, 0, 0, 0, 0);
    }
}
int main(void) {
    setbuf(stdout, NULL);
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    sysctl_("ipv6/conf/eth0/accept_ra", "0");
    static const char *const dev[] = {"lo", "eth0"};
    for (int i = 0; i < 2; i++) {
        struct ifreq q = {.ifr_flags = 0};
        strcpy(q.ifr_name, dev[i]);
        ioctl(s, SIOCSIFFLAGS, &q);
        q.ifr_flags = IFF_UP | (i ? IFF_MULTICAST : 0);
        ioctl(s, SIOCSIFFLAGS, &q);
    }
    begin(RTM_DELROUTE, NLM_F_ACK, AF_INET); // a default route there may be
    ((struct rtmsg *)NLMSG_DATA(h))->rtm_table = RT_TABLE_MAIN;
    ((struct rtmsg *)NLMSG_DATA(h))->rtm_scope = RT_SCOPE_NOWHERE;
    talk();
    sleep(2);
    addr(AF_INET, 2, "10.0.2.15", 24);
    addr(AF_INET6, 2, "fd00::15", 64);
    add(AF_INET, "0.0.0.0", 0, "10.0.2.2", 2, 1, 0);
    add(AF_INET, "10.66.0.0", 16, 0, 0, 7, 0);
    add(AF_INET, "10.99.0.0", 16, "10.0.2.9", 2, 1, 0);
    add(AF_INET, "10.99.0.0", 16, "10.0.2.10", 2, 1, 0x10);
    add(AF_INET6, "::", 0, "fd00::2", 2, 1, 0);
    add(AF_INET6, "fd66::", 16, 0, 1, 7, 0);
    add(AF_INET6, "fd99::", 16, "fd00::9", 2, 1, 0);
    static const int fams[] = {AF_INET, AF_INET6};
    for (int f = 0; f < 2; f++) {
        printf("rules %d\n", fams[f]);
        rules(fams[f]);
        const char *far = f ? "2001:db8::8" : "8.8.8.8", *other = f ? "fd99::1" : "10.99.1.1", *near = f ? "fd00::77" : "10.0.2.77";
        printf("going out %d\n", fams[f]);
        get(fams[f], far, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0);
        get(fams[f], far, 0, 0, 0, 0, 0, 0, 6, 1000, 80, 0);
        get(fams[f], far, 0, 0, 0, 0, 0, 0, 17, 0, 53, 0);
        get(fams[f], far, 0, 0, 0, 0, 0, 0, f ? 58 : 1, 8, 0, 0);
        get(fams[f], far, 0, 0, 0, 0, 0, 0, 0, 1000, 80, 0);
        get(fams[f], far, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1000);
        static const int tos[] = {4, 0x10, 0x11, 0x1c, 0x40, 0xb8, 0xff};
        for (int k = 0; k < 7; k++)
            get(fams[f], other, 0, 0, 0, 0, tos[k], RTM_F_LOOKUP_TABLE, 0, 0, 0, 0);
        get(fams[f], other, 0, 0, 0, 0, 0x10, RTM_F_FIB_MATCH, 0, 0, 0, 0);
        get(fams[f], other, near, 2, 0, 7, 0x10, 0, 17, 5, 6, 1000);
        printf("coming in %d\n", fams[f]);
        round_(fams[f]);
        sysctl_(f ? "ipv6/conf/all/forwarding" : "ipv4/ip_forward", "1");
        printf("forwarding %d\n", fams[f]);
        if (!f) // The same for IPv6.
            round_(fams[f]);
        get(fams[f], other, near, 2, 0, 7, 0x10, 0, 17, 5, 6, 1000);
        sysctl_(f ? "ipv6/conf/all/forwarding" : "ipv4/ip_forward", "0");
    }
    puts("odd sources");
    rules(0);
    begin(RTM_GETRULE, 0, AF_INET);
    printf("rule get: %s\n", name(talk()));
    static const char *const kn[] = {"", "ipv4/conf/eth0/rp_filter", "ipv4/conf/all/rp_filter", "ipv4/conf/eth0/accept_local", "ipv4/conf/eth0/send_redirects", "ipv4/conf/eth0/forwarding", "ipv4/conf/eth0/bc_forwarding", "ipv4/conf/eth0/route_localnet"};
    static const char *const kv[] = {"", "1", "2", "1", "0", "0", "1", "1"}, *const kz[] = {"", "0", "0", "0", "1", "1", "0", "0"};
    static const char *const src[] = {"10.0.2.255", "10.0.2.77", "10.66.1.1", "10.0.2.15", "8.8.8.8", "255.255.255.255", "0.1.2.3", "127.0.0.2", 0};
    static const char *const dst[] = {"10.0.2.15", "10.0.2.78", "8.8.4.4", "255.255.255.255", "10.0.2.255", "224.0.0.1", "0.1.2.3", "127.0.0.1", "10.67.1.1", "10.68.1.1"};
    sysctl_("ipv4/ip_forward", "1");
    add(AF_INET, "10.67.0.0", 16, 0, 0, 6, 0);
    add(AF_INET, "10.68.0.0", 16, 0, 0, 8, 0);
    for (int k = 0; k < 8; k++) {
        printf("%s %s\n", kn[k], kv[k]);
        if (k)
            sysctl_(kn[k], kv[k]);
        for (int i = 0; i < 10; i++)
            for (int j = 0; j < 9; j++)
                get(AF_INET, dst[i], src[j], k & 1 && j == 1 ? 1 : 2, 0, 0, 0, 0, 0, 0, 0, 0);
        if (k)
            sysctl_(kn[k], kz[k]);
    }
    puts("both, on lo");
    for (int k = 0; k < 3; k++) {
        sysctl_("ipv4/conf/all/accept_local", "1");
        sysctl_("ipv4/conf/all/rp_filter", k == 0 ? "0" : k == 1 ? "1" : "2");
        static const char *const from[] = {"10.0.2.15", "127.0.0.1", "10.0.2.77", "10.0.2.255", "8.8.8.8"};
        for (int i = 0; i < 5; i++)
            for (int d = 1; d < 3; d++) {
                get(AF_INET, "10.0.2.15", from[i], d, 0, 0, 0, 0, 0, 0, 0, 0);
                get(AF_INET, "10.0.2.78", from[i], d, 0, 0, 0, 0, 0, 0, 0, 0);
            }
    }
    puts("no address");
    begin(RTM_DELADDR, NLM_F_ACK, AF_INET);
    h->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
    *(struct ifaddrmsg *)NLMSG_DATA(h) = (struct ifaddrmsg){AF_INET, 24, 0, 0, 2};
    ip(IFA_LOCAL, AF_INET, "10.0.2.15");
    talk();
    add(AF_INET, "10.7.0.0", 16, 0, 1, 1, 0);
    add(AF_INET, "10.8.0.0", 16, 0, 2, 1, 0);
    for (int k = 0; k < 3; k++) {
        sysctl_("ipv4/conf/all/rp_filter", k == 0 ? "0" : k == 1 ? "1" : "2");
        static const char *const from[] = {"10.7.1.1", "10.8.1.1", "10.9.1.1"};
        for (int i = 0; i < 3; i++) {
            get(AF_INET, "255.255.255.255", from[i], 2, 0, 0, 0, 0, 0, 0, 0, 0);
            get(AF_INET, "10.8.1.2", from[i], 2, 0, 0, 0, 0, 0, 0, 0, 0);
            get(AF_INET, "10.8.1.2", from[i], 1, 0, 0, 0, 0, 0, 0, 0, 0);
        }
    }
    puts("down");
    struct ifreq q = {.ifr_flags = 0};
    strcpy(q.ifr_name, "eth0");
    ioctl(s, SIOCSIFFLAGS, &q);
    get(AF_INET, "10.0.2.15", "10.0.2.77", 2, 0, 0, 0, 0, 0, 0, 0, 0);
    get(AF_INET6, "fd00::15", "fd00::77", 2, 0, 0, 0, 0, 0, 0, 0, 0);
    puts("TEST PASS rtlookup");
}
