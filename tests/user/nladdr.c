// IPv4 and IPv6 addresses over netlink: what adding, replacing and deleting
// check and match, labels, peers, scopes, broadcasts and lifetimes.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_addr.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int nl, s;
static struct {
    struct nlmsghdr h;
    struct ifaddrmsg a;
    char b[512];
} q;

static void put(int type, const void *v, int n) {
    struct rtattr *r = (void *)((char *)&q + NLMSG_ALIGN(q.h.nlmsg_len));
    r->rta_type = type;
    r->rta_len = RTA_LENGTH(n);
    memcpy(RTA_DATA(r), v, n);
    q.h.nlmsg_len = NLMSG_ALIGN(q.h.nlmsg_len) + RTA_ALIGN(r->rta_len);
}

// "local|- key value ...": plen, peer, brd, label, scope, dev, life, pref,
// flags, only (IFA_ADDRESS without IFA_LOCAL), metric.
static void op(int ty, int flags, const char *spec) {
    char t[256], *save, *k, *v;
    unsigned char ip[16];
    memset(&q, 0, sizeof q);
    q.h.nlmsg_len = NLMSG_LENGTH(sizeof q.a);
    q.h.nlmsg_type = ty;
    q.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | flags;
    q.a.ifa_index = 1;
    strcpy(t, spec);
    k = strtok_r(t, " ", &save);
    int f = strchr(k, ':') ? AF_INET6 : AF_INET, n = f == AF_INET ? 4 : 16;
    q.a.ifa_family = f;
    q.a.ifa_prefixlen = f == AF_INET ? 24 : 64;
    if (strcmp(k, "-")) {
        inet_pton(f, k, ip);
        put(IFA_LOCAL, ip, n);
    }
    struct ifa_cacheinfo ci = {.ifa_valid = ~0u, .ifa_prefered = ~0u};
    int life = 0;
    while ((k = strtok_r(0, " ", &save)) && (v = strtok_r(0, " ", &save))) {
        unsigned u = strtoul(v, 0, 0);
        if (!strcmp(k, "plen"))
            q.a.ifa_prefixlen = u;
        else if (!strcmp(k, "peer") || !strcmp(k, "only"))
            inet_pton(f, v, ip), put(IFA_ADDRESS, ip, n);
        else if (!strcmp(k, "brd"))
            inet_pton(f, v, ip), put(IFA_BROADCAST, ip, n);
        else if (!strcmp(k, "label"))
            put(IFA_LABEL, v, strlen(v) + 1);
        else if (!strcmp(k, "scope"))
            q.a.ifa_scope = u;
        else if (!strcmp(k, "dev"))
            q.a.ifa_index = u;
        else if (!strcmp(k, "flags"))
            put(IFA_FLAGS, &u, 4);
        else if (!strcmp(k, "metric"))
            put(IFA_RT_PRIORITY, &u, 4);
        else if (!strcmp(k, "proto")) {
            unsigned char c = u;
            put(IFA_PROTO, &c, 1);
        } else if (!strcmp(k, "life"))
            ci.ifa_valid = u, life = 1;
        else if (!strcmp(k, "pref"))
            ci.ifa_prefered = u, life = 1;
    }
    if (life)
        put(IFA_CACHEINFO, &ci, sizeof ci);
    char r[4096];
    send(nl, &q, q.h.nlmsg_len, 0);
    recv(nl, r, sizeof r, 0);
    int e = -((struct nlmsgerr *)NLMSG_DATA((struct nlmsghdr *)r))->error;
    printf("%s %x %s: %s\n", ty == RTM_NEWADDR ? "add" : "del", flags, spec, e ? strerrorname_np(e) : "ok");
}

static void dump(void) {
    struct {
        struct nlmsghdr h;
        struct ifaddrmsg a;
    } d = {{sizeof d, RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP}, {0}};
    char r[16384], x[64];
    send(nl, &d, sizeof d, 0);
    for (;;) {
        int n = recv(nl, r, sizeof r, 0);
        for (struct nlmsghdr *h = (void *)r; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type != RTM_NEWADDR)
                return;
            struct ifaddrmsg *a = NLMSG_DATA(h);
            if (a->ifa_index != 1)
                continue;
            printf("  /%d scope %d flags %x", a->ifa_prefixlen, a->ifa_scope, a->ifa_flags & ~IFA_F_TENTATIVE);
            int l = h->nlmsg_len - NLMSG_LENGTH(sizeof *a);
            for (struct rtattr *t = IFA_RTA(a); RTA_OK(t, l); t = RTA_NEXT(t, l)) {
                unsigned *u = RTA_DATA(t);
                switch (t->rta_type) {
                case IFA_LOCAL:
                case IFA_ADDRESS:
                case IFA_BROADCAST:
                    printf(" %s %s", t->rta_type == IFA_LOCAL ? "local" : t->rta_type == IFA_ADDRESS ? "address" : "brd",
                           inet_ntop(a->ifa_family, u, x, sizeof x));
                    break;
                case IFA_LABEL:
                    printf(" label %s", (char *)u);
                    break;
                case IFA_FLAGS:
                    // Linux may still be looking for duplicates.
                    printf(" f%x", *u & ~IFA_F_TENTATIVE);
                    break;
                case IFA_CACHEINFO:
                    if (u[0] != ~0u || u[1] != ~0u)
                        // To the ten: some may have passed.
                        printf(" pref %d valid %d", (int)(u[0] + 9) / 10, (int)(u[1] + 9) / 10);
                    break;
                default:
                    printf(" [%d: %x]", t->rta_type, RTA_PAYLOAD(t) >= 4 ? *u : *(unsigned char *)u);
                }
            }
            puts("");
        }
    }
}
#define ADD(f, x) op(RTM_NEWADDR, f, x)
#define DEL(x) op(RTM_DELADDR, 0, x)
#define NEW (NLM_F_CREATE | NLM_F_EXCL)
#define REP (NLM_F_CREATE | NLM_F_REPLACE)

int main(void) {
    setbuf(stdout, NULL);
    unshare(CLONE_NEWNET);
    s = socket(AF_INET, SOCK_DGRAM, 0);
    nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    struct ifreq r = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    ioctl(s, SIOCSIFFLAGS, &r);
    puts("checks");
    ADD(NEW, "- plen 24");
    ADD(NEW, "- only 10.0.0.1");
    ADD(NEW, "10.0.0.1 plen 33");
    ADD(NEW, "10.0.0.1 plen 33 dev 99");
    ADD(NEW, "10.0.0.1 dev 99");
    ADD(NEW, "10.0.0.1 label lo:0123456789ab");
    ADD(NEW, "10.0.0.1 label lo:0123456789abc");
    ADD(NEW, "10.0.0.1 label other");
    ADD(NEW, "10.0.0.1 life 0");
    ADD(NEW, "10.0.0.1 life 10 pref 20");
    ADD(NEW, "0.0.0.0");
    ADD(NEW, "224.0.0.1 plen 32");
    ADD(NEW, "255.255.255.255 plen 32");
    dump();
    DEL("10.0.0.9");
    DEL("10.0.0.1 dev 99");
    DEL("224.0.0.1 plen 32");
    DEL("255.255.255.255 plen 32");
    DEL("10.0.0.1 label lo");
    DEL("10.0.0.1 plen 25");
    DEL("10.0.0.1");
    DEL("10.0.0.1");
    puts("same address");
    ADD(0, "10.1.0.1 label lo:a");
    ADD(0, "10.1.0.1");
    ADD(NEW, "10.1.0.1");
    ADD(REP, "10.1.0.1");
    ADD(NLM_F_REPLACE, "10.1.0.1 label lo:b brd 10.1.0.255 scope 254");
    ADD(NEW | NLM_F_REPLACE, "10.1.0.1");
    ADD(NEW, "10.1.0.1 plen 16");
    ADD(NLM_F_REPLACE, "10.1.0.2");
    ADD(NEW, "10.1.0.3 scope 254");
    dump();
    DEL("- plen 24");
    DEL("- plen 16");
    dump();
    DEL("- plen 24 label lo:a");
    dump();
    puts("peers");
    ADD(NEW, "10.2.0.1 plen 32 peer 10.3.0.1");
    ADD(NEW, "10.2.0.1 plen 32 peer 10.3.0.2");
    ADD(NEW, "10.2.0.1 plen 32 peer 10.3.0.2");
    ADD(NEW, "10.2.0.2 plen 24 peer 10.4.0.9");
    ADD(NEW, "10.2.0.3 plen 24 peer 10.4.0.7");
    dump();
    DEL("10.2.0.1 plen 32 peer 10.3.0.9");
    DEL("10.2.0.1 plen 32 peer 10.3.0.2");
    DEL("10.2.0.2 plen 24 peer 10.4.0.1");
    DEL("10.2.0.1 plen 24 peer 10.3.0.1");
    DEL("10.2.0.1 plen 32");
    dump();
    puts("lifetimes");
    ADD(NEW, "10.5.0.1 life 1000 pref 500");
    ADD(NEW, "10.5.0.2 life 1000 pref 0");
    ADD(NEW, "10.5.0.3 pref 700");
    ADD(NEW, "10.5.0.6 pref 0");
    ADD(NEW, "10.5.0.4 flags 0x200");
    ADD(NEW, "10.5.0.5 metric 5 proto 3");
    dump();
    ADD(REP, "10.5.0.1 life 2000 pref 1500");
    ADD(REP, "10.5.0.1");
    ADD(REP, "10.5.0.4 life 3 pref 3");
    ADD(REP, "10.5.0.5 metric 9 proto 4");
    dump();
    ADD(NEW, "10.6.0.1 life 3 pref 3");
    sleep(6);
    puts("later");
    dump();
    DEL("10.5.0.1");
    puts("IPv6");
    ADD(NEW, "fd00::1 plen 129");
    ADD(NEW, "fd00::1 dev 99");
    ADD(NEW, "ff02::5");
    ADD(NEW, "::");
    ADD(NEW, "fd00::1 life 0");
    ADD(NEW, "fd00::1 life 10 pref 20");
    ADD(NEW, "fd00::1 flags 2");
    ADD(NEW, "fd00::1");
    ADD(NEW, "fd00::1 plen 128");
    ADD(REP, "fd00::1");
    ADD(NEW, "fd00::2 plen 128 peer fd00::3");
    ADD(NEW, "fd00::4 life 1000 pref 500 flags 2");
    ADD(NEW, "fd00::5 life 1000 pref 0 flags 2");
    ADD(NEW, "fe80::9 flags 2");
    dump();
    DEL("fd00::1 plen 63");
    DEL("fd00::1 dev 99");
    DEL("fd00::9");
    DEL("fd00::1");
    DEL("fd00::3 plen 128");
    DEL("fd00::2 plen 128");
    dump();
    puts("TEST PASS nladdr");
}
