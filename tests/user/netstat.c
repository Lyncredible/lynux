// Network statistics in a fresh network namespace: /proc/net/sockstat,
// sockstat6 and snmp follow socket activity; lo counts its packets in
// /proc/net/dev and netlink (IFLA_STATS64).
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); exit(1); } } while (0)

static char buf[16384];

static const char *slurp(const char *path) {
    FILE *f = fopen(path, "r");
    CHECK(f);
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    buf[n] = 0;
    fclose(f);
    return buf;
}

// The number after "<line> ... <key> " in `path`, e.g. ("TCP:", "inuse").
static long field(const char *path, const char *line, const char *key) {
    const char *p = strstr(slurp(path), line);
    CHECK(p);
    char pat[64];
    snprintf(pat, sizeof pat, " %s ", key);
    const char *e = strchr(p, '\n'), *k = strstr(p, pat);
    CHECK(k && k < e);
    return atol(k + strlen(pat));
}

// A /proc/net/snmp counter: the header line names columns of the next line.
static long snmp(const char *proto, const char *name) {
    slurp("/proc/net/snmp");
    char head[32];
    snprintf(head, sizeof head, "%s:", proto);
    char *h = strstr(buf, head);
    CHECK(h);
    char *v = strchr(h, '\n') + 1;
    CHECK(strncmp(v, head, strlen(head)) == 0);
    char *hs, *vs;
    char *ht = strtok_r(h + strlen(head), " \n", &hs);
    char *vt = strtok_r(v + strlen(head), " \n", &vs);
    while (ht && vt) {
        if (strcmp(ht, name) == 0)
            return atol(vt);
        ht = strtok_r(0, " \n", &hs);
        vt = strtok_r(0, " \n", &vs);
    }
    CHECK(!"no such snmp counter");
    return 0;
}

// lo's (rx packets, tx packets, rx bytes) from /proc/net/dev.
static void dev_lo(long *rxp, long *txp, long *rxb) {
    const char *p = strstr(slurp("/proc/net/dev"), "lo:");
    CHECK(p);
    long v[16];
    CHECK(sscanf(p + 3, "%ld %ld %ld %ld %ld %ld %ld %ld %ld %ld", &v[0], &v[1], &v[2], &v[3],
                 &v[4], &v[5], &v[6], &v[7], &v[8], &v[9]) == 10);
    *rxb = v[0];
    *rxp = v[1];
    *txp = v[9];
}

// lo's rtnl_link_stats64 rx_packets through RTM_GETLINK.
static unsigned long long nl_lo_rx(void) {
    int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    CHECK(s >= 0);
    struct {
        struct nlmsghdr h;
        struct ifinfomsg i;
    } req = {{sizeof req, RTM_GETLINK, NLM_F_REQUEST, 1, 0}, {.ifi_index = 1}};
    CHECK(send(s, &req, sizeof req, 0) == sizeof req);
    int n = recv(s, buf, sizeof buf, 0);
    close(s);
    CHECK(n > 0);
    struct nlmsghdr *h = (void *)buf;
    CHECK(h->nlmsg_type == RTM_NEWLINK);
    int len = IFLA_PAYLOAD(h);
    for (struct rtattr *a = IFLA_RTA(NLMSG_DATA(h)); RTA_OK(a, len); a = RTA_NEXT(a, len))
        if (a->rta_type == IFLA_STATS64) {
            struct rtnl_link_stats64 st;
            memcpy(&st, RTA_DATA(a), sizeof st);
            return st.rx_packets;
        }
    CHECK(!"no IFLA_STATS64");
    return 0;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);
    CHECK(unshare(CLONE_NEWNET) == 0);
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r = {0};
    strcpy(r.ifr_name, "lo");
    CHECK(ioctl(s, SIOCGIFFLAGS, &r) == 0);
    r.ifr_flags |= IFF_UP;
    CHECK(ioctl(s, SIOCSIFFLAGS, &r) == 0);
    close(s);

    CHECK(field("/proc/net/sockstat", "TCP:", "inuse") == 0);
    CHECK(field("/proc/net/sockstat", "UDP:", "inuse") == 0);
    CHECK(field("/proc/net/sockstat6", "TCP6:", "inuse") == 0);
    CHECK(snmp("Ip", "Forwarding") == 2 && snmp("Ip", "DefaultTTL") == 64);
    CHECK(snmp("Tcp", "RtoMin") == 200 && snmp("Tcp", "MaxConn") == -1);
    CHECK(snmp("Tcp", "ActiveOpens") == 0 && snmp("Tcp", "CurrEstab") == 0);
    CHECK(snmp("Udp", "InDatagrams") == 0 && snmp("UdpLite", "OutDatagrams") == 0);
    long rxp, txp, rxb;
    dev_lo(&rxp, &txp, &rxb);
    CHECK(rxp == 0 && txp == 0 && rxb == 0);
    long alloc = field("/proc/net/sockstat", "TCP:", "alloc");

    int ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(7901)};
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    CHECK(bind(ls, (void *)&a, sizeof a) == 0 && listen(ls, 4) == 0);
    CHECK(field("/proc/net/sockstat", "TCP:", "inuse") == 1);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(connect(c, (void *)&a, sizeof a) == 0);
    int ac = accept(ls, 0, 0);
    CHECK(ac >= 0 && write(c, "hi", 2) == 2 && read(ac, buf, 2) == 2);
    CHECK(field("/proc/net/sockstat", "TCP:", "inuse") == 3);
    CHECK(field("/proc/net/sockstat", "TCP:", "alloc") >= alloc + 3);
    CHECK(field("/proc/net/sockstat", "sockets:", "used") >= 3);
    CHECK(snmp("Tcp", "ActiveOpens") == 1 && snmp("Tcp", "PassiveOpens") == 1);
    CHECK(snmp("Tcp", "CurrEstab") == 2);

    int l6 = socket(AF_INET6, SOCK_STREAM, 0);
    struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_port = htons(7902)};
    a6.sin6_addr = in6addr_loopback;
    CHECK(bind(l6, (void *)&a6, sizeof a6) == 0 && listen(l6, 1) == 0);
    CHECK(field("/proc/net/sockstat6", "TCP6:", "inuse") == 1);

    int u1 = socket(AF_INET, SOCK_DGRAM, 0), u2 = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in ua = a;
    ua.sin_port = htons(7903);
    CHECK(bind(u1, (void *)&ua, sizeof ua) == 0);
    CHECK(sendto(u2, "x", 1, 0, (void *)&ua, sizeof ua) == 1);
    CHECK(recv(u1, buf, sizeof buf, 0) == 1);
    CHECK(field("/proc/net/sockstat", "UDP:", "inuse") == 2);
    CHECK(snmp("Udp", "InDatagrams") == 1 && snmp("Udp", "OutDatagrams") == 1);

    CHECK(snmp("Ip", "InReceives") > 0 && snmp("Ip", "OutRequests") > 0);
    dev_lo(&rxp, &txp, &rxb);
    CHECK(rxp > 0 && txp == rxp && rxb > rxp * 20);
    CHECK(nl_lo_rx() >= (unsigned long long)rxp);

    // Exact deltas for one 1-byte datagram: lo counts the IP packet (20 + 8
    // + 1 bytes); IPv6 (40 + 8 + 1) stays out of the IPv4 Udp and Ip rows.
    // A delayed ACK from the TCP pair above may land in the window; retry.
    long rxp0, txp0, rxb0, udp = 1;
    int exact = 0;
    for (int i = 0; i < 5 && !exact; i++, udp++) {
        dev_lo(&rxp0, &txp0, &rxb0);
        CHECK(sendto(u2, "y", 1, 0, (void *)&ua, sizeof ua) == 1 && recv(u1, buf, sizeof buf, 0) == 1);
        dev_lo(&rxp, &txp, &rxb);
        exact = rxp == rxp0 + 1 && txp == txp0 + 1 && rxb == rxb0 + 29;
        if (!exact) usleep(250000);
    }
    CHECK(exact);
    CHECK(snmp("Udp", "InDatagrams") == udp && snmp("Udp", "OutDatagrams") == udp);
    int v1 = socket(AF_INET6, SOCK_DGRAM, 0), v2 = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 va = a6;
    va.sin6_port = htons(7904);
    CHECK(bind(v1, (void *)&va, sizeof va) == 0);
    for (int i = 0; i < 2; i++) {
        // Ip counts every interface: unrelated IPv4 traffic on the other
        // NIC may land in the window, so retry; an IPv6 datagram counted as
        // IPv4 would fail every attempt.
        int same = 0;
        for (int try = 0; try < 5 && !same; try++) {
            long ipin = snmp("Ip", "InReceives"), ipout = snmp("Ip", "OutRequests");
            dev_lo(&rxp0, &txp0, &rxb0);
            CHECK(sendto(v2, "z", 1, 0, (void *)&va, sizeof va) == 1 &&
                  recv(v1, buf, sizeof buf, 0) == 1);
            dev_lo(&rxp, &txp, &rxb);
            same = snmp("Ip", "InReceives") == ipin && snmp("Ip", "OutRequests") == ipout;
            // The first send may resolve the neighbor; the second is exact.
            if (i == 1)
                same = same && rxp == rxp0 + 1 && txp == txp0 + 1 && rxb == rxb0 + 49;
        }
        CHECK(same);
        CHECK(snmp("Udp", "InDatagrams") == udp && snmp("Udp", "OutDatagrams") == udp);
    }

    close(c);
    close(ac);
    close(ls);
    CHECK(field("/proc/net/sockstat", "TCP:", "inuse") <= 1); // the closer may linger
    puts("TEST PASS netstat");
    return 0;
}
