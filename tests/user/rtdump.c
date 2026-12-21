// RTM_GETROUTE dumps of every table, as `ip route show table all` reads
// them: lo's routes (other interfaces differ between systems), after an
// address is added to lo and after it is removed.
#include <arpa/inet.h>
#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void addr(int type, const char *a, int plen) {
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    struct {
        struct nlmsghdr h;
        struct ifaddrmsg m;
        char attrs[32];
    } q = {0};
    q.h.nlmsg_type = type;
    q.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | (type == RTM_NEWADDR ? NLM_F_CREATE | NLM_F_EXCL : 0);
    q.m.ifa_family = AF_INET;
    q.m.ifa_prefixlen = plen;
    q.m.ifa_index = 1;
    struct rtattr *r = (struct rtattr *)q.attrs;
    int types[] = {IFA_LOCAL, IFA_ADDRESS};
    for (int i = 0; i < 2; i++) {
        r->rta_type = types[i];
        r->rta_len = RTA_LENGTH(4);
        inet_pton(AF_INET, a, RTA_DATA(r));
        r = (struct rtattr *)((char *)r + RTA_ALIGN(r->rta_len));
    }
    q.h.nlmsg_len = (char *)r - (char *)&q;
    send(s, &q, q.h.nlmsg_len, 0);
    char buf[512];
    recv(s, buf, sizeof buf, 0);
    close(s);
}

static void dump(const char *what, int fam) {
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    struct {
        struct nlmsghdr h;
        struct rtmsg m;
    } q = {{sizeof q, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, 1, 0}, {.rtm_family = fam}};
    send(s, &q, sizeof q, 0);
    static char buf[65536];
    for (;;) {
        int n = recv(s, buf, sizeof buf, 0);
        if (n <= 0)
            break;
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR)
                goto done;
            struct rtmsg *m = NLMSG_DATA(h);
            int len = RTM_PAYLOAD(h), oif = 0;
            unsigned table = m->rtm_table, prio = 0;
            char dst[64] = "default", src[64] = "-";
            for (struct rtattr *a = RTM_RTA(m); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
                if (a->rta_type == RTA_DST)
                    inet_ntop(m->rtm_family, RTA_DATA(a), dst, sizeof dst);
                if (a->rta_type == RTA_PREFSRC)
                    inet_ntop(m->rtm_family, RTA_DATA(a), src, sizeof src);
                if (a->rta_type == RTA_OIF)
                    oif = *(int *)RTA_DATA(a);
                if (a->rta_type == RTA_TABLE)
                    table = *(unsigned *)RTA_DATA(a);
                if (a->rta_type == RTA_PRIORITY)
                    prio = *(unsigned *)RTA_DATA(a);
            }
            if (oif == 1)
                printf("%s fam=%d %s/%d table=%u type=%d scope=%d proto=%d src=%s prio=%u flags=%x\n", what,
                       m->rtm_family, dst, m->rtm_dst_len, table, m->rtm_type, m->rtm_scope, m->rtm_protocol, src,
                       prio, m->rtm_flags);
        }
    }
done:
    close(s);
}

int main(void) {
    dump("start", AF_INET);
    dump("start", AF_INET6);
    addr(RTM_NEWADDR, "10.9.9.1", 24);
    dump("added", AF_INET);
    addr(RTM_DELADDR, "10.9.9.1", 24);
    dump("removed", AF_INET);
    printf("TEST PASS rtdump\n");
    return 0;
}
