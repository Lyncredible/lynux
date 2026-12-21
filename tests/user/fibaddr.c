// fib_trie, fib_triestat and /proc/net/route as a secondary address in the
// same subnet comes and goes on lo: it adds only its host route.
#include <arpa/inet.h>
#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int addr(int type, const char *a, int plen) {
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    struct {
        struct nlmsghdr h;
        struct ifaddrmsg m;
        char attrs[64];
    } q = {0};
    q.h.nlmsg_type = type;
    q.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | (type == RTM_NEWADDR ? NLM_F_CREATE | NLM_F_EXCL : 0);
    q.m.ifa_family = AF_INET;
    q.m.ifa_prefixlen = plen;
    q.m.ifa_index = 1;
    struct rtattr *r = (struct rtattr *)q.attrs;
    for (int t = IFA_LOCAL; t <= IFA_ADDRESS + 1; t++) {
        if (t != IFA_LOCAL && t != IFA_ADDRESS)
            continue;
        r->rta_type = t;
        r->rta_len = RTA_LENGTH(4);
        inet_pton(AF_INET, a, RTA_DATA(r));
        r = (struct rtattr *)((char *)r + RTA_ALIGN(r->rta_len));
    }
    q.h.nlmsg_len = (char *)r - (char *)&q;
    send(s, &q, q.h.nlmsg_len, 0);
    char buf[512];
    recv(s, buf, sizeof buf, 0);
    struct nlmsgerr *e = NLMSG_DATA((struct nlmsghdr *)buf);
    close(s);
    return e->error;
}

static int prefixes(void) {
    FILE *f = fopen("/proc/net/fib_triestat", "r");
    char l[256];
    int n = 0, v;
    while (fgets(l, sizeof l, f))
        if (sscanf(l, "\tPrefixes:\t%d", &v) == 1)
            n += v;
    fclose(f);
    return n;
}

static int base;

static void dump(const char *what) {
    FILE *f = fopen("/proc/net/fib_trie", "r");
    char l[256], leaf[32] = "";
    while (fgets(l, sizeof l, f)) {
        char *p = strstr(l, "|-- ");
        if (p) {
            sscanf(p + 4, "%31s", leaf);
            continue;
        }
        char *s = l + strspn(l, " ");
        if (*s == '/' && !strncmp(leaf, "10.9.9.", 7))
            printf("%s trie %s %s", what, leaf, s);
    }
    fclose(f);
    f = fopen("/proc/net/route", "r");
    int routes = 0;
    while (fgets(l, sizeof l, f))
        routes += strstr(l, "0009090A") != NULL;
    fclose(f);
    printf("%s prefixes +%d route-lines %d\n", what, prefixes() - base, routes);
}

int main(void) {
    base = prefixes();
    printf("add primary %d\n", addr(RTM_NEWADDR, "10.9.9.1", 24));
    dump("primary");
    printf("add secondary %d\n", addr(RTM_NEWADDR, "10.9.9.2", 24));
    dump("both");
    printf("del secondary %d\n", addr(RTM_DELADDR, "10.9.9.2", 24));
    dump("removed");
    addr(RTM_DELADDR, "10.9.9.1", 24);
    printf("TEST PASS fibaddr\n");
    return 0;
}
