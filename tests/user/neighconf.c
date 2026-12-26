// The neighbour tables' settings: /proc/sys/net/*/neigh, RTM_GETNEIGHTBL and
// RTM_SETNEIGHTBL (ip ntable), how they hang together and what they do.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
static int nl;
static char m[2048];
static struct nlmsghdr *h = (void *)m;
static const char *name(int e) { return e ? strerrorname_np(e) : "ok"; }
static const char *fam = "ipv4";
static char *get(const char *dev, const char *key) {
    static char b[4][64];
    static int k;
    char p[128], *r = b[k = (k + 1) % 4];
    snprintf(p, sizeof p, "/proc/sys/net/%s/neigh/%s/%s", fam, dev, key);
    int f = open(p, O_RDONLY), n = read(f, r, 63);
    if (f < 0 || n < 0)
        return strcpy(r, name(errno));
    r[n > 0 ? n - 1 : 0] = 0;
    close(f);
    return r;
}
static int set(const char *dev, const char *key, const char *v) {
    char p[128];
    snprintf(p, sizeof p, "/proc/sys/net/%s/neigh/%s/%s", fam, dev, key);
    int f = open(p, O_WRONLY), e = f < 0 || write(f, v, strlen(v)) < 0 ? errno : 0;
    close(f);
    return e;
}
static const char *const keys[] = {"anycast_delay", "app_solicit", "base_reachable_time", "base_reachable_time_ms", "delay_first_probe_time", "gc_stale_time", "interval_probe_time_ms", "locktime", "mcast_resolicit", "mcast_solicit", "proxy_delay", "proxy_qlen", "retrans_time", "retrans_time_ms", "ucast_solicit", "unres_qlen", "unres_qlen_bytes", "gc_interval", "gc_thresh1", "gc_thresh2", "gc_thresh3"};
#define N (int)(sizeof keys / sizeof *keys)
static char was[3][N][64];
static const char *const devs[] = {"default", "lo", "eth0"};
// What changed since the last call.
static void changed(int quiet) {
    for (int d = 0; d < 3; d++)
        for (int i = 0; i < N; i++) {
            char *v = get(devs[d], keys[i]);
            if (strcmp(v, was[d][i]) && !quiet)
                printf("    %s/%s %s -> %s\n", devs[d], keys[i], was[d][i], v);
            strcpy(was[d][i], v);
        }
}
static void try(const char *dev, const char *key, const char *v) {
    printf("  %s/%s = %s: %s\n", dev, key, v, name(set(dev, key, v)));
    changed(0);
}
static struct rtattr *put(int ty, const void *d, int n) {
    struct rtattr *a = (void *)(m + NLMSG_ALIGN(h->nlmsg_len));
    a->rta_type = ty, a->rta_len = RTA_LENGTH(n);
    if (n)
        memcpy(RTA_DATA(a), d, n);
    h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + RTA_ALIGN(a->rta_len);
    return a;
}
static void start(int ty, int fl, int f) {
    memset(m, 0, sizeof m);
    h->nlmsg_len = NLMSG_LENGTH(sizeof(struct ndtmsg)), h->nlmsg_type = ty, h->nlmsg_flags = NLM_F_REQUEST | fl;
    ((struct ndtmsg *)NLMSG_DATA(h))->ndtm_family = f;
}
static unsigned long long num(struct rtattr *a) {
    unsigned long long v = 0;
    memcpy(&v, RTA_DATA(a), RTA_PAYLOAD(a) < 8 ? RTA_PAYLOAD(a) : 8);
    return v;
}
static void show(struct nlmsghdr *r) {
    struct ndtmsg *d = NLMSG_DATA(r);
    struct rtattr *a = (void *)((char *)d + NLMSG_ALIGN(sizeof *d));
    int n = r->nlmsg_len - NLMSG_LENGTH(sizeof *d);
    printf("  type %d flags %#x family %d:", r->nlmsg_type, r->nlmsg_flags, d->ndtm_family);
    for (; RTA_OK(a, n); a = RTA_NEXT(a, n)) {
        int l = RTA_PAYLOAD(a), ty = a->rta_type & 0x3fff;
        if (ty == NDTA_NAME)
            printf(" name %s", (char *)RTA_DATA(a));
        else if (ty == NDTA_PARMS) {
            printf(" parms%s [", a->rta_type & NLA_F_NESTED ? " nested" : "");
            for (struct rtattr *p = RTA_DATA(a); RTA_OK(p, l); p = RTA_NEXT(p, l))
                if (p->rta_type == NDTPA_REACHABLE_TIME)
                    printf(" %d:(%d)", p->rta_type, (int)RTA_PAYLOAD(p));
                else
                    printf(" %d:%llu(%d)", p->rta_type, num(p), (int)RTA_PAYLOAD(p));
            printf(" ]");
        } else if (l <= 8)
            printf(" %d:%llu(%d)", ty, num(a), l);
        else if (ty == NDTA_CONFIG) {
            struct ndt_config *c = RTA_DATA(a);
            printf(" config key %d entry? %d proxy %d", c->ndtc_key_len, c->ndtc_entry_size > 0, c->ndtc_proxy_qlen);
        } else
            printf(" %d:(%d)", ty, l);
    }
    puts("");
}
static void talk(const char *what) {
    char b[32768];
    int n;
    printf("%s:", what);
    send(nl, m, h->nlmsg_len, 0);
    for (int first = 1;;) {
        struct pollfd p = {nl, POLLIN};
        if (poll(&p, 1, 1000) <= 0 || (n = recv(nl, b, sizeof b, 0)) <= 0) {
            puts(" no answer");
            return;
        }
        for (struct nlmsghdr *r = (void *)b; NLMSG_OK(r, n); r = NLMSG_NEXT(r, n)) {
            if (r->nlmsg_type == NLMSG_ERROR || r->nlmsg_type == NLMSG_DONE) {
                printf("%s %s", first ? "" : " ", name(-*(int *)NLMSG_DATA(r)));
                if (r->nlmsg_flags & NLM_F_ACK_TLVS && r->nlmsg_type == NLMSG_ERROR) {
                    struct nlmsgerr *e = NLMSG_DATA(r);
                    int at = sizeof *e + (r->nlmsg_flags & NLM_F_CAPPED ? 0 : e->msg.nlmsg_len - sizeof(struct nlmsghdr));
                    struct rtattr *a = (void *)((char *)e + NLMSG_ALIGN(at));
                    int l = r->nlmsg_len - NLMSG_LENGTH(NLMSG_ALIGN(at));
                    for (; RTA_OK(a, l); a = RTA_NEXT(a, l))
                        if (a->rta_type == NLMSGERR_ATTR_MSG)
                            printf(" (%s)", (char *)RTA_DATA(a));
                }
                puts("");
                return;
            }
            if (first)
                puts("");
            first = 0;
            show(r);
        }
    }
}
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
// How long until a silent neighbour is given up, and how many datagrams wait.
static void silent(const char *to) {
    struct sockaddr_in a = {AF_INET, htons(9)};
    int one = 1, s = socket(AF_INET, SOCK_DGRAM, 0), e = 0, n = 0;
    setsockopt(s, SOL_IP, IP_RECVERR, &one, 4);
    inet_pton(AF_INET, to, &a.sin_addr);
    double t = now();
    for (int i = 0; i < 20; i++)
        sendto(s, "x", 1, 0, (void *)&a, sizeof a);
    struct pollfd p = {s, 0};
    int r = poll(&p, 1, 12000);
    t = now() - t;
    usleep(50000);
    char b[64], c[512];
    struct iovec v = {b, 64};
    struct msghdr q = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c};
    while (recvmsg(s, &q, MSG_ERRQUEUE | MSG_DONTWAIT) >= 0)
        n++, q.msg_controllen = sizeof c;
    socklen_t l = 4;
    getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &l);
    printf("  %s: poll %d after %.0f s, %d told of, %s\n", to, r, t, n, name(e));
    close(s);
}
int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 1024);
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    int one = 1, us = socket(AF_INET, SOCK_DGRAM, 0);
    setsockopt(nl, SOL_NETLINK, NETLINK_EXT_ACK, &one, 4);
    for (int i = 1; i < 3; i++) {
        struct ifreq q = {.ifr_flags = IFF_UP};
        strcpy(q.ifr_name, devs[i]);
        ioctl(us, SIOCSIFFLAGS, &q);
    }
    struct ifreq q = {.ifr_name = "eth0"};
    ((struct sockaddr_in *)&q.ifr_addr)->sin_family = AF_INET;
    inet_pton(AF_INET, "10.0.2.15", &((struct sockaddr_in *)&q.ifr_addr)->sin_addr);
    ioctl(us, SIOCSIFADDR, &q);
    inet_pton(AF_INET, "255.255.255.0", &((struct sockaddr_in *)&q.ifr_addr)->sin_addr);
    ioctl(us, SIOCSIFNETMASK, &q);
    start(RTM_GETNEIGHTBL, NLM_F_DUMP, 0), talk("tables");
    start(RTM_GETNEIGHTBL, NLM_F_DUMP, AF_INET), talk("tables of IPv4");
    start(RTM_GETNEIGHTBL, NLM_F_ACK, AF_INET), talk("one");
    for (int v = 0; v < 2; v++) {
        fam = v ? "ipv6" : "ipv4";
        puts(fam);
        changed(1);
        try("eth0", "base_reachable_time", "40");
        try("eth0", "base_reachable_time_ms", "1500");
        try("eth0", "retrans_time", "50");
        try("eth0", "retrans_time_ms", "750");
        try("eth0", "unres_qlen", "3");
        try("eth0", "unres_qlen_bytes", "10000");
        try("eth0", "locktime", "7");
        try("default", "base_reachable_time", "20");
        try("default", "retrans_time_ms", "2000");
        try("default", "ucast_solicit", "4");
        try("default", "mcast_solicit", "2");
        try("default", "unres_qlen_bytes", "50000");
        try("default", "gc_stale_time", "30");
        try("default", "gc_thresh3", "2000");
        try("lo", "ucast_solicit", "5");
        try("default", "ucast_solicit", "6");
        static const char *const bad[] = {"-1", "0", "2147483647", "2147483648", "x"};
        for (int i = 0; i < N; i++)
            for (int k = 0; k < 5; k++) {
                char old[64];
                strcpy(old, get("default", keys[i]));
                int e = set("default", keys[i], bad[k]);
                printf("  %s = %s: %s, %s\n", keys[i], bad[k], name(e), get("default", keys[i]));
                set("default", keys[i], old);
            }
        changed(0);
    }
    puts("by netlink");
    start(RTM_GETNEIGHTBL, NLM_F_DUMP, AF_INET), talk("tables of IPv4");
    fam = "ipv4", changed(1);
    int two = 2, i2 = 2, i9 = 99;
    unsigned long long ms = 3000;
#define NAME(n) put(NDTA_NAME, n, sizeof n)
    start(RTM_SETNEIGHTBL, NLM_F_ACK, AF_INET), talk("no name");
    start(RTM_SETNEIGHTBL, NLM_F_ACK, AF_INET), NAME("none"), talk("another name");
    start(RTM_SETNEIGHTBL, NLM_F_ACK, 0), NAME("arp_cache"), talk("nothing");
    start(RTM_SETNEIGHTBL, NLM_F_ACK, 0), NAME("arp_cache"), put(NDTA_THRESH1, &two, 4), put(NDTA_GC_INTERVAL, &ms, 8), talk("the table");
    changed(0);
    for (int i = 0; i < 3; i++) {
        start(RTM_SETNEIGHTBL, NLM_F_ACK, AF_INET), NAME("arp_cache");
        struct rtattr *n = put(NDTA_PARMS, 0, 0);
        char *at = (char *)RTA_DATA(n);
        if (i)
            put(NDTPA_IFINDEX, i == 1 ? &i2 : &i9, 4);
        put(NDTPA_UCAST_PROBES, &two, 4), put(NDTPA_BASE_REACHABLE_TIME, &ms, 8), put(NDTPA_RETRANS_TIME, &ms, 8), put(NDTPA_QUEUE_LEN, &two, 4);
        n->rta_len = RTA_LENGTH(m + h->nlmsg_len - at);
        talk(i == 0 ? "the default" : i == 1 ? "eth0" : "no such link");
        changed(0);
    }
    puts("what they do");
    fam = "ipv4";
    set("eth0", "unres_qlen_bytes", "212992"), set("eth0", "retrans_time_ms", "1000"), set("eth0", "mcast_solicit", "3"), set("eth0", "ucast_solicit", "3");
    silent("10.0.2.101");
    set("eth0", "mcast_solicit", "1"), silent("10.0.2.102");
    set("eth0", "mcast_solicit", "5"), set("eth0", "retrans_time_ms", "200"), silent("10.0.2.103");
    set("eth0", "unres_qlen_bytes", "4000"), silent("10.0.2.104");
    set("eth0", "unres_qlen_bytes", "0"), silent("10.0.2.105");
    set("eth0", "unres_qlen_bytes", "212992"), set("eth0", "mcast_solicit", "0"), silent("10.0.2.106");
    // Room is made even if the table is full where that begins.
    set("default", "gc_thresh1", "100000"), set("default", "gc_thresh2", "50"), set("default", "gc_thresh3", "50");
    for (int i = 0; i < 80; i++) {
        struct in_addr to = {htonl(0x0a000300 + i)};
        if (i == 79)
            sleep(6);
        start(RTM_NEWNEIGH, NLM_F_ACK | NLM_F_CREATE, 0);
        struct ndmsg *d = NLMSG_DATA(h);
        h->nlmsg_len = NLMSG_LENGTH(sizeof *d);
        d->ndm_family = AF_INET, d->ndm_ifindex = 2, d->ndm_state = NUD_STALE;
        put(NDA_DST, &to, 4), put(NDA_LLADDR, "\2\0\0\0\0\1", 6);
        if (i > 77)
            talk(i == 78 ? "the table is full" : "later");
        else {
            char b[512];
            send(nl, m, h->nlmsg_len, 0), recv(nl, b, sizeof b, 0);
        }
    }
    puts("TEST PASS neighconf");
}
