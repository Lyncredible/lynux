// Policy routing rules over netlink: adding, removing, listing, who is
// told, and lookups by them.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fib_rules.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
// Newer than some headers.
#define FRA_DSCP 25
#define FRA_FLOWLABEL 26
#define FRA_FLOWLABEL_MASK 27
#define FRA_SPORT_MASK 28
#define FRA_DPORT_MASK 29
#define FRA_DSCP_MASK 30
static int nl, ev, more = RTM_F_LOOKUP_TABLE;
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
static void ip(int ty, int fam, const char *s) {
    unsigned char b[16];
    inet_pton(fam, s, b);
    put(ty, b, fam == AF_INET ? 4 : 16);
}
static int talk(void) {
    send(nl, m, h->nlmsg_len, 0);
    recv(nl, r, sizeof r, 0);
    struct nlmsghdr *x = (void *)r;
    if (x->nlmsg_type != NLMSG_ERROR)
        return 0;
    int e = -((struct nlmsgerr *)NLMSG_DATA(x))->error;
    if (x->nlmsg_flags & NLM_F_ACK_TLVS) {
        int off = sizeof(struct nlmsgerr) + (x->nlmsg_flags & NLM_F_CAPPED ? 0 : ((struct nlmsgerr *)NLMSG_DATA(x))->msg.nlmsg_len - NLMSG_HDRLEN);
        struct rtattr *a = (void *)((char *)NLMSG_DATA(x) + off);
        int n = x->nlmsg_len - NLMSG_HDRLEN - off;
        for (; RTA_OK(a, n); a = RTA_NEXT(a, n))
            if (a->rta_type == NLMSGERR_ATTR_MSG)
                printf("[%s] ", (char *)RTA_DATA(a));
            else if (a->rta_type == NLMSGERR_ATTR_OFFS)
                printf("[at %d] ", *(int *)RTA_DATA(a));
    }
    return e;
}
static void rule(struct nlmsghdr *x) {
    struct fib_rule_hdr *f = NLMSG_DATA(x);
    printf("%d /%d /%d tos %x table %d %d %d action %d flags %x:", f->family, f->dst_len, f->src_len, f->tos, f->table, f->res1, f->res2, f->action, f->flags);
    int k = x->nlmsg_len - NLMSG_LENGTH(sizeof *f);
    for (struct rtattr *a = (void *)(f + 1); RTA_OK(a, k); a = RTA_NEXT(a, k)) {
        unsigned char *d = RTA_DATA(a);
        printf(" %d:", a->rta_type);
        for (unsigned i = 0; i < RTA_PAYLOAD(a); i++)
            printf("%02x", d[i]);
    }
    puts("");
}
static void events(void) {
    int n;
    while ((n = recv(ev, r, sizeof r, MSG_DONTWAIT)) > 0)
        for (struct nlmsghdr *x = (void *)r; NLMSG_OK(x, n); x = NLMSG_NEXT(x, n)) {
            printf("    told %d flags %x ", x->nlmsg_type, x->nlmsg_flags);
            rule(x);
        }
}
static void list(int fam) {
    memset(m, 0, sizeof m);
    h->nlmsg_len = NLMSG_LENGTH(sizeof(struct fib_rule_hdr));
    h->nlmsg_type = RTM_GETRULE;
    h->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    ((struct fib_rule_hdr *)NLMSG_DATA(h))->family = fam;
    send(nl, m, h->nlmsg_len, 0);
    printf("list %d\n", fam);
    for (;;) {
        int n = recv(nl, r, sizeof r, 0);
        for (struct nlmsghdr *x = (void *)r; NLMSG_OK(x, n); x = NLMSG_NEXT(x, n)) {
            if (x->nlmsg_type == NLMSG_DONE)
                return;
            if (x->nlmsg_type == NLMSG_ERROR) {
                printf("  %s\n", name(-((struct nlmsgerr *)NLMSG_DATA(x))->error));
                return;
            }
            printf("  ");
            rule(x);
        }
    }
}
// "from A/n to B/n iif D oif D mark X/X prio N table N action N tos N flags X
// proto N ipproto N sport N-N dport N-N uid N-N goto N sup N supg N l3 N"
static int change(int cmd, int fl, int fam, const char *spec) {
    char b[256], *t, *v;
    strcpy(b, spec);
    memset(m, 0, sizeof m);
    struct fib_rule_hdr *f = NLMSG_DATA(h);
    h->nlmsg_len = NLMSG_LENGTH(sizeof *f);
    h->nlmsg_type = cmd;
    h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | fl;
    f->family = fam;
    f->action = cmd == RTM_NEWRULE ? FR_ACT_TO_TBL : 0;
    for (t = strtok(b, " "); t; t = strtok(0, " ")) {
        v = strtok(0, " ");
        unsigned n = strtoul(v, 0, 0), two = strpbrk(v, "/-") ? strtoul(strpbrk(v, "/-") + 1, 0, 0) : n;
        unsigned char c = n;
        struct fib_rule_port_range pr = {n, two};
        struct fib_rule_uid_range ur = {n, two};
        char *sl = strchr(v, '/');
        if (!strcmp(t, "from") || !strcmp(t, "to")) {
            int len = sl ? atoi(sl + 1) : fam == AF_INET ? 32 : 128;
            if (sl)
                *sl = 0;
            ip(*t == 'f' ? FRA_SRC : FRA_DST, fam, v);
            *(*t == 'f' ? &f->src_len : &f->dst_len) = len;
        } else if (!strcmp(t, "iif"))
            put(FRA_IIFNAME, v, strlen(v) + 1);
        else if (!strcmp(t, "oif"))
            put(FRA_OIFNAME, v, strlen(v) + 1);
        else if (!strcmp(t, "mark")) {
            put(FRA_FWMARK, &n, 4);
            if (sl)
                put(FRA_FWMASK, &two, 4);
        } else if (!strcmp(t, "prio"))
            put(FRA_PRIORITY, &n, 4);
        else if (!strcmp(t, "table")) {
            f->table = n < 256 ? n : 0;
            put(FRA_TABLE, &n, 4);
        } else if (!strcmp(t, "tab"))
            f->table = n;
        else if (!strcmp(t, "action"))
            f->action = n;
        else if (!strcmp(t, "tos"))
            f->tos = n;
        else if (!strcmp(t, "flags"))
            f->flags = n;
        else if (!strcmp(t, "slen"))
            f->src_len = n;
        else if (!strcmp(t, "proto"))
            put(FRA_PROTOCOL, &c, 1);
        else if (!strcmp(t, "ipproto"))
            put(FRA_IP_PROTO, &c, 1);
        else if (!strcmp(t, "sport"))
            put(FRA_SPORT_RANGE, &pr, sizeof pr);
        else if (!strcmp(t, "dport"))
            put(FRA_DPORT_RANGE, &pr, sizeof pr);
        else if (!strcmp(t, "uid"))
            put(FRA_UID_RANGE, &ur, sizeof ur);
        else if (!strcmp(t, "goto"))
            put(FRA_GOTO, &n, 4);
        else if (!strcmp(t, "sup"))
            put(FRA_SUPPRESS_PREFIXLEN, &n, 4);
        else if (!strcmp(t, "supg"))
            put(FRA_SUPPRESS_IFGROUP, &n, 4);
        else if (!strcmp(t, "l3"))
            put(FRA_L3MDEV, &c, 1);
        else if (!strcmp(t, "tun")) {
            unsigned long long id = n;
            put(FRA_TUN_ID, &id, 8);
        } else if (!strcmp(t, "dscp"))
            put(FRA_DSCP, &c, 1);
        else if (!strcmp(t, "dscpm"))
            put(FRA_DSCP_MASK, &c, 1);
        else if (!strcmp(t, "sportm") || !strcmp(t, "dportm")) {
            unsigned short w = n;
            put(*t == 's' ? FRA_SPORT_MASK : FRA_DPORT_MASK, &w, 2);
        } else if (!strcmp(t, "label") || !strcmp(t, "labelm")) {
            unsigned w = htonl(n);
            put(t[5] ? FRA_FLOWLABEL_MASK : FRA_FLOWLABEL, &w, 4);
        } else if (!strcmp(t, "flow"))
            put(FRA_FLOW, &n, 4);
        else
            printf("? %s\n", t);
    }
    printf("%s %d %x %s: ", cmd == RTM_NEWRULE ? "add" : "del", fam, fl, spec);
    int e = talk();
    puts(name(e));
    events();
    return e;
}
#define ADD(f, s) change(RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL, f, s)
#define DEL(f, s) change(RTM_DELRULE, 0, f, s)
static void route(int fam, const char *dst, int len, const char *via, int oif, int table, int type) {
    memset(m, 0, sizeof m);
    struct rtmsg *t = NLMSG_DATA(h);
    h->nlmsg_len = NLMSG_LENGTH(sizeof *t);
    h->nlmsg_type = RTM_NEWROUTE;
    h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    *t = (struct rtmsg){.rtm_family = fam, .rtm_dst_len = len, .rtm_protocol = RTPROT_BOOT, .rtm_type = type, .rtm_scope = via || type > 1 ? 0 : RT_SCOPE_LINK};
    put(RTA_TABLE, &table, 4);
    if (len)
        ip(RTA_DST, fam, dst);
    if (via)
        ip(RTA_GATEWAY, fam, via);
    if (oif)
        put(RTA_OIF, &oif, 4);
    printf("route %s/%d via %s dev %d table %d type %d: %s\n", dst, len, via ? via : "-", oif, table, type, name(talk()));
}
static void get(int fam, const char *dst, const char *src, int iif, int oif, unsigned mark, int tos, int proto, int sp, int dp, int uid) {
    memset(m, 0, sizeof m);
    struct rtmsg *t = NLMSG_DATA(h);
    h->nlmsg_len = NLMSG_LENGTH(sizeof *t);
    h->nlmsg_type = RTM_GETROUTE;
    h->nlmsg_flags = NLM_F_REQUEST;
    t->rtm_family = fam, t->rtm_tos = tos, t->rtm_flags = more;
    printf("  %s<%s iif %d oif %d mark %x tos %x proto %d %d>%d uid %d: ", dst, src ? src : "-", iif, oif, mark, tos, proto, sp, dp, uid);
    int w = fam == AF_INET ? 32 : 128;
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
    if (e) {
        puts(name(e));
        return;
    }
    struct nlmsghdr *x = (void *)r;
    t = NLMSG_DATA(x);
    int n = RTM_PAYLOAD(x), table = t->rtm_table;
    printf("type %d", t->rtm_type);
    for (struct rtattr *a = RTM_RTA(t); RTA_OK(a, n); a = RTA_NEXT(a, n)) {
        char b[64];
        if (a->rta_type == RTA_TABLE)
            table = *(int *)RTA_DATA(a);
        if (a->rta_type == RTA_GATEWAY)
            printf(" via %s", inet_ntop(fam, RTA_DATA(a), b, sizeof b));
        if (a->rta_type == RTA_PREFSRC)
            printf(" src %s", inet_ntop(fam, RTA_DATA(a), b, sizeof b));
        if (a->rta_type == RTA_OIF)
            printf(" dev %d", *(int *)RTA_DATA(a));
    }
    printf(" table %d\n", table);
}
static void addr(int fam, int dev, const char *a, int len) {
    memset(m, 0, sizeof m);
    h->nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
    h->nlmsg_type = RTM_NEWADDR;
    h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE;
    *(struct ifaddrmsg *)NLMSG_DATA(h) = (struct ifaddrmsg){fam, len, fam == AF_INET6 ? IFA_F_NODAD : 0, 0, dev};
    ip(IFA_LOCAL, fam, a);
    ip(IFA_ADDRESS, fam, a);
    talk();
}
static void tries(int fam) {
    int f = fam == AF_INET6;
    const char *to = f ? "2001:db8::8" : "8.8.8.8", *own = f ? "fd00::15" : "10.0.2.15", *near = f ? "fd00::77" : "10.0.2.77";
    get(fam, to, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    get(fam, to, own, 0, 0, 0, 0, 0, 0, 0, 0);
    get(fam, to, 0, 0, 2, 0, 0, 0, 0, 0, 0);
    get(fam, to, 0, 0, 0, 5, 0, 0, 0, 0, 0);
    get(fam, to, 0, 0, 0, 0x105, 0, 0, 0, 0, 0);
    get(fam, to, 0, 0, 0, 0, 0x10, 0, 0, 0, 0);
    get(fam, to, 0, 0, 0, 0, 0, 6, 1000, 80, 0);
    get(fam, to, 0, 0, 0, 0, 0, 17, 1000, 80, 0);
    get(fam, to, 0, 0, 0, 0, 0, 6, 1000, 81, 0);
    get(fam, to, 0, 0, 0, 0, 0, 0, 0, 0, 1000);
    get(fam, to, near, 2, 0, 0, 0, 0, 0, 0, 0);
    get(fam, to, near, 2, 0, 5, 0x10, 6, 1000, 80, 0);
    get(fam, own, near, 2, 0, 0, 0, 0, 0, 0, 0);
    get(fam, own, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    get(fam, near, 0, 0, 0, 0, 0, 0, 0, 0, 0);
}
static void set(const char *what, const char *v) {
    char p[128];
    snprintf(p, sizeof p, "/proc/sys/net/%s", what);
    FILE *f = fopen(p, "w");
    if (f)
        fputs(v, f), fclose(f);
}
int main(void) {
    setbuf(stdout, NULL);
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    int one = 1, s = socket(AF_INET, SOCK_DGRAM, 0);
    setsockopt(nl, SOL_NETLINK, NETLINK_EXT_ACK, &one, sizeof one);
    FILE *f = fopen("/proc/sys/net/ipv6/conf/eth0/accept_ra", "w");
    fputs("0", f), fclose(f);
    f = fopen("/proc/sys/net/ipv4/ip_forward", "w");
    fputs("1", f), fclose(f);
    static const char *const dev[] = {"lo", "eth0"};
    for (int i = 0; i < 2; i++) {
        struct ifreq q = {.ifr_flags = 0};
        strcpy(q.ifr_name, dev[i]);
        ioctl(s, SIOCSIFFLAGS, &q);
        q.ifr_flags = IFF_UP | (i ? IFF_MULTICAST : 0);
        ioctl(s, SIOCSIFFLAGS, &q);
    }
    sleep(2);
    addr(AF_INET, 2, "10.0.2.15", 24);
    addr(AF_INET6, 2, "fd00::15", 64);
    ev = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    struct sockaddr_nl g = {.nl_family = AF_NETLINK, .nl_groups = 1 << (RTNLGRP_IPV4_RULE - 1) | 1 << (RTNLGRP_IPV6_RULE - 1)};
    bind(ev, (void *)&g, sizeof g);
    static const int fams[] = {AF_INET, AF_INET6};
    for (int i = 0; i < 2; i++) {
        int a = fams[i];
        route(a, "::", 0, i ? "fd00::2" : "10.0.2.2", 2, 254, 1);
        route(a, "::", 0, i ? "fd00::9" : "10.0.2.9", 2, 100, 1);
        route(a, i ? "2001:db8::" : "8.8.0.0", i ? 32 : 16, i ? "fd00::10" : "10.0.2.10", 2, 1000, 1);
        route(a, "::", 0, 0, 0, 101, 7);
        route(a, "::", 0, 0, 0, 102, 9);
        puts("adding");
        static const char *const bad[] = {"", "table 0", "table 100 action 0", "action 9", "action 2", "action 3", "action 4", "action 5", "action 6 table 100", "action 7 table 100", "action 8 table 100", "goto 5", "goto 5 action 2", "goto 5 action 2 prio 5", "goto 5 action 2 prio 6", "goto 5 action 2 prio 4", "action 2 prio 3", "goto 5 action 2 prio 6 uid 5-4", "goto 5 action 2 prio 6 l3 1 table 9", "goto 5 action 2 prio 6 sport 5-4", "table 100 iif nosuch", "table 100 oif nosuch", "table 100 iif averyveryverylongname", "table 100 iif eth0 oif lo prio 9", "table 100 tos 0x10 prio 10", "table 100 tos 0x11", "table 100 tos 0x40", "table 100 slen 33", "table 100 slen 129", "table 100 slen 8", "table 100 uid 5-4", "table 100 uid 0-4294967295", "table 100 uid 7-9 prio 11", "table 100 sport 5-4", "table 100 sport 0-4", "table 100 sport 5", "table 100 dport 1-65535 prio 12", "table 100 ipproto 0", "table 100 ipproto 200 prio 13", "table 100 mark 5/0xff prio 14", "table 100 mark 5 prio 15", "table 100 mark 0/0xf prio 16", "table 1000 sup 0 prio 17", "table 1000 sup 40 supg 3 prio 18", "table 100 sup 1 action 6", "action 6 sup 1 prio 19", "table 100 l3 1", "l3 1", "l3 2", "l3 1 tab 0 action 1", "table 100 proto 77 prio 20", "table 100 tun 7 prio 21", "table 100 dscp 10 prio 22", "table 100 dscp 64", "table 100 dscp 10 tos 0x10", "table 100 flow 7 prio 23", "table 100 flags 2 prio 25", "table 100 flags 0x10000 prio 26", "tab 100 prio 27", "tab 100 table 101 prio 28", "prio 29", "table 253 prio 30", "table 4000000000 prio 31",
            "table 100 dscp 8 dscpm 56 prio 32", "table 100 dscpm 56 prio 33", "table 100 dscp 9 dscpm 56 prio 33", "table 100 dscp 8 dscpm 64 prio 33", "table 100 sport 16 sportm 0xf0 prio 33", "table 100 dport 17 dportm 0xf0 prio 34", "table 100 sport 16-20 sportm 0xf0 prio 35", "table 100 sportm 0xf0 prio 35", "table 100 dport 16-20 dportm 0xffff prio 35", "table 100 dport 80 prio 36",
            "table 100 label 5 prio 37", "table 100 label 5 labelm 0xff prio 38", "table 100 labelm 0xff prio 39", "table 100 label 0x1ff labelm 0xff prio 39", "table 100 label 0x100000 prio 39", "table 100 label 5 labelm 0x100000 prio 39",
            "iif lo oif eth0 mark 1 sup 1 supg 2 tun 3 uid 4-5 proto 6 ipproto 17 sport 7 dport 8-9 dscp 10 flow 11 table 12 prio 40", 0};
        for (int k = 0; bad[k]; k++)
            ADD(a, bad[k]);
        change(RTM_NEWRULE, 0, a, "table 100 prio 27");
        change(RTM_NEWRULE, NLM_F_EXCL, a, "table 100 prio 27");
        change(RTM_NEWRULE, NLM_F_REPLACE, a, "table 100 prio 27");
        change(RTM_NEWRULE, NLM_F_APPEND, a, "table 100 prio 27");
        ADD(a, i ? "from fd00::15 table 100 prio 27" : "from 10.0.2.15 table 100 prio 27");
        ADD(a, i ? "from fd00::15/64 table 100 prio 27" : "from 10.0.2.15/24 table 100 prio 27");
        ADD(a, i ? "from :: table 100 prio 27" : "from 0.0.0.0 table 100 prio 27");
        ADD(a, i ? "to 2001:db8::8 table 100 prio 27" : "to 8.8.8.8 table 100 prio 27");
        list(a);
        puts("removing");
        static const char *const gone[] = {"prio 9999", "prio 27 table 100", "prio 27 table 7", "prio 27", "table 100 mark 5", "table 100 mark 5/0xff", "goto 5", "action 2", "action 4", "iif eth0", "oif lo", "tos 0x10", "uid 7-9", "uid 7-8", "sup 0", "sup 40", "ipproto 200", "dport 1-65535", "proto 77", "tun 7", "dscp 10", "flow 7", "flags 0x10000", "prio 32766 table 9", "prio 0", "", 0};
        for (int k = 0; gone[k]; k++)
            DEL(a, gone[k]);
        list(a);
        // The rest of them, and those there were first.
        while (!DEL(a, ""))
            ;
        list(a);
        puts("without rules");
        tries(a);
        ADD(a, "table 255 prio 0"); // Another than the first has it now.
        ADD(a, "table 254 prio 32766");
        puts("as before");
        tries(a);
        puts("as they are");
        more = RTM_F_FIB_MATCH;
        tries(a);
        more |= RTM_F_LOOKUP_TABLE;
        tries(a);
        ADD(a, "table 101 mark 5 prio 10");
        ADD(a, "table 100 uid 1000-1000 prio 10");
        tries(a);
        DEL(a, "prio 10");
        DEL(a, "prio 10");
        more = RTM_F_LOOKUP_TABLE;
        static const char *const by[] = {"table 100 prio 10", "table 1000 prio 10", "mark 5 table 100 prio 10", "mark 5/0xff table 100 prio 10", "iif eth0 table 100 prio 10", "iif lo table 100 prio 10", "oif eth0 table 100 prio 10", "tos 0x10 table 100 prio 10", "ipproto 6 table 100 prio 10", "ipproto 17 table 100 prio 10", "ipproto 17 flags 2 table 100 prio 10", "uid 0-0 table 100 prio 10", "sport 1000 table 100 prio 10", "dport 70-80 table 100 prio 10", "uid 1000-1000 table 100 prio 10", "flags 2 mark 5 table 100 prio 10", "action 6 prio 10", "action 7 prio 10", "action 8 prio 10", "action 2 goto 32766 prio 10", "action 2 goto 40000 prio 10", "action 3 prio 10", "table 101 prio 10", "table 102 prio 10", "table 254 sup 0 prio 10", "table 100 prio 40000", "table 77 prio 10", "action 4 prio 10", "action 0 table 100 prio 10", "action 9 prio 10", "action 4 mark 7 prio 10", "tun 7 table 100 prio 10", "l3 1 prio 10", "supg 0 table 100 prio 10", "supg 1 table 100 prio 10", "sup 15 table 1000 prio 10", "sup 32 table 1000 prio 10", "sup 128 table 101 prio 10", "sport 1001 sportm 0xfffe table 100 prio 10", "sport 1000 sportm 0xfffe table 100 prio 10", "dscp 4 table 100 prio 10", "dscp 0 table 100 prio 10", "dscp 4 dscpm 0x3c table 100 prio 10", "flags 2 table 100 prio 10", "action 2 goto 20 prio 10", 0};
        for (int k = 0; by[k]; k++) {
            ADD(a, by[k]);
            tries(a);
            DEL(a, "prio 10");
        }
        static const char *const src[2][6] = {{"from 10.0.2.15 table 100 prio 10", "from 10.0.2.64/26 table 100 prio 10", "to 8.8.0.0/16 table 100 prio 10", "from 10.0.2.64/26 iif eth0 action 8 prio 10", "to 10.0.2.64/26 iif lo action 8 prio 10", "flags 0x10000 from 10.0.2.15 table 100 prio 10"}, {"from fd00::15 table 100 prio 10", "from fd00::70/124 table 100 prio 10", "to 2001:db8::/32 table 100 prio 10", "from fd00::70/124 iif eth0 action 8 prio 10", "flags 0x10000 from fd00::15 table 100 prio 10", "flags 0x10000 from fd00::70/124 table 100 prio 10"}};
        for (int k = 0; k < 6; k++) {
            ADD(a, src[i][k]);
            tries(a);
            DEL(a, "prio 10");
        }
    }
    puts("as answers would go");
    set("ipv4/conf/eth0/rp_filter", "1");
    static const char *const back[] = {"to 10.0.2.64/26 sport 80 action 8 prio 10", "to 10.0.2.64/26 sport 1000 action 8 prio 10", "to 10.0.2.64/26 dport 80 action 8 prio 10", "to 10.0.2.64/26 dport 1000 action 8 prio 10", "to 10.0.2.64/26 ipproto 17 action 8 prio 10", "to 10.0.2.64/26 uid 0-0 action 8 prio 10", "to 10.0.2.64/26 mark 5 action 8 prio 10", "from 10.0.2.15 action 8 prio 10", 0};
    for (int k = 0; back[k]; k++) {
        ADD(AF_INET, back[k]);
        get(AF_INET, "8.8.8.8", "10.0.2.77", 2, 0, 5, 0, 6, 1000, 80, 0);
        get(AF_INET, "10.0.2.15", "10.0.2.77", 2, 0, 0, 0, 0, 0, 0, 0);
        DEL(AF_INET, "prio 10");
    }
    set("ipv4/conf/eth0/rp_filter", "0");
    DEL(AF_INET, "prio 0");
    static const char *const sup[] = {"table 255 sup 7 prio 10", "table 255 sup 8 prio 10", "table 255 sup 31 prio 10", "table 255 sup 32 prio 10", 0};
    for (int k = 0; sup[k]; k++) {
        ADD(AF_INET, sup[k]);
        get(AF_INET, "127.0.0.5", 0, 0, 0, 0, 0, 0, 0, 0, 0);
        get(AF_INET, "127.0.0.1", 0, 0, 0, 0, 0, 0, 0, 0, 0);
        get(AF_INET, "10.0.2.15", 0, 0, 0, 0, 0, 0, 0, 0, 0);
        get(AF_INET, "10.0.2.255", 0, 0, 0, 0, 0, 0, 0, 0, 0);
        DEL(AF_INET, "prio 10");
    }
    ADD(AF_INET, "table 255 prio 0");
    puts("elsewhere");
    ADD(AF_INET, "table 100 flags 1 prio 24"); // FIB_RULE_PERMANENT
    DEL(AF_INET, "prio 24");
    ADD(AF_UNSPEC, "table 100");
    ADD(128, "table 100");
    ADD(17, "table 100");
    list(128);
    list(17);
    h->nlmsg_len = NLMSG_LENGTH(sizeof(struct fib_rule_hdr)), h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    ((struct fib_rule_hdr *)NLMSG_DATA(h))->family = AF_INET;
    printf("  get one: %s\n", name(talk()));
    h->nlmsg_type = RTM_NEWRULE, h->nlmsg_len = NLMSG_LENGTH(8);
    printf("  short: %s\n", name(talk()));
    h->nlmsg_type = RTM_DELRULE, h->nlmsg_len = NLMSG_LENGTH(8);
    printf("  short: %s\n", name(talk()));
    h->nlmsg_len = NLMSG_LENGTH(sizeof(struct fib_rule_hdr)), h->nlmsg_flags |= NLM_F_BULK;
    printf("  all: %s\n", name(talk()));
    if (!fork()) {
        (void)!setuid(1000);
        ADD(AF_INET, "table 100 prio 5");
        list(AF_INET);
        _exit(0);
    }
    wait(NULL);
    if (!fork()) {
        unshare(CLONE_NEWNET);
        nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
        puts("elsewhere still");
        list(AF_UNSPEC);
        _exit(0);
    }
    wait(NULL);
    // A namespace of another user namespace: its own ids, seen from both.
    int up[2], down[2];
    char c;
    (void)!pipe(up), (void)!pipe(down);
    int pid = fork();
    if (!pid) {
        unshare(CLONE_NEWUSER | CLONE_NEWNET);
        (void)!write(up[1], "x", 1);
        (void)!read(down[0], &c, 1);
        nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
        setsockopt(nl, SOL_NETLINK, NETLINK_EXT_ACK, &one, sizeof one);
        puts("elsewhere, as its root");
        ADD(AF_INET, "uid 0-5 table 100 prio 9");
        ADD(AF_INET, "uid 0-50 table 100 prio 9");
        list(AF_INET);
        (void)!write(up[1], "x", 1);
        (void)!read(down[0], &c, 1);
        _exit(0);
    }
    (void)!read(up[0], &c, 1);
    char p[64];
    snprintf(p, sizeof p, "/proc/%d/uid_map", pid);
    f = fopen(p, "w");
    fputs("0 1000 10", f), fclose(f);
    (void)!write(down[1], "x", 1);
    (void)!read(up[0], &c, 1);
    snprintf(p, sizeof p, "/proc/%d/ns/net", pid);
    if (setns(open(p, O_RDONLY), CLONE_NEWNET))
        perror("setns");
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    setsockopt(nl, SOL_NETLINK, NETLINK_EXT_ACK, &one, sizeof one);
    puts("elsewhere, from outside");
    ADD(AF_INET, "uid 5-4 table 100 prio 8");
    DEL(AF_INET, "uid 1000-1005 table 100");
    ADD(AF_INET, "table 100 prio 8");
    list(AF_INET);
    (void)!write(down[1], "x", 1);
    puts("TEST PASS iprule");
}
