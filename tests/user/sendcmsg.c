// Send control messages on UDP and TCP, as Linux 7.0's ip_cmsg_send,
// ip6_datagram_send_ctl and __sock_cmsg_send: SOL_SOCKET ones (SO_MARK
// and SO_PRIORITY with their privilege checks, SO_TIMESTAMPING's TX
// flags, SCM_TXTIME and SCM_TS_OPT_ID unset, unknown types EINVAL;
// SCM_RIGHTS and SCM_CREDENTIALS ignored), IP_TOS, IPV6_TCLASS,
// IPV6_DONTFRAG, IPV6_FLOWINFO, and what the receiver gets. On TCP only
// SOL_SOCKET ones count (any error EINVAL). IP options (IP_RETOPTS) and
// IPv6 extension headers are not covered: Lynux rejects them.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
static int r4, r6, s4, s6; static struct sockaddr_in a4; static struct sockaddr_in6 a6;
static void rx(int r) {
    struct pollfd p = {r, POLLIN, 0};
    if (poll(&p, 1, 300) <= 0) { printf("   rx: none\n"); return; }
    char d[64], c[512]; struct iovec v = {d, sizeof d}; struct msghdr m = {0}; m.msg_iov = &v; m.msg_iovlen = 1; m.msg_control = c; m.msg_controllen = sizeof c;
    int n = recvmsg(r, &m, 0); printf("   rx: %d flags %#x", n, m.msg_flags);
    for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) {
        printf(" [%d/%d len %zu:", h->cmsg_level, h->cmsg_type, h->cmsg_len - CMSG_LEN(0));
        for (size_t i = 0; i < h->cmsg_len - CMSG_LEN(0) && i < 24; i++) printf("%02x", CMSG_DATA(h)[i]);
        printf("]");
    }
    printf("\n");
}
static void tx(const char *w, int v6, int lvl, int typ, const void *data, int len) {
    char c[256] = {0}; struct iovec v = {"hi", 2}; struct msghdr m = {0}; m.msg_iov = &v; m.msg_iovlen = 1;
    if (v6) { m.msg_name = &a6; m.msg_namelen = sizeof a6; } else { m.msg_name = &a4; m.msg_namelen = sizeof a4; }
    if (len >= 0) { m.msg_control = c; m.msg_controllen = CMSG_SPACE(len); struct cmsghdr *h = CMSG_FIRSTHDR(&m); h->cmsg_level = lvl; h->cmsg_type = typ; h->cmsg_len = CMSG_LEN(len); memcpy(CMSG_DATA(h), data, len); }
    errno = 0; int r = sendmsg(v6 ? s6 : s4, &m, 0);
    printf("%s: %d %s\n", w, r, r < 0 ? strerrorname_np(errno) : ""); rx(v6 ? r6 : r4);
}
static void on(int s, int l, int o) { int one = 1; setsockopt(s, l, o, &one, sizeof one); }
int main(void) {
    r4 = socket(AF_INET, SOCK_DGRAM, 0); a4.sin_family = AF_INET; a4.sin_addr.s_addr = htonl(INADDR_LOOPBACK); bind(r4, (void *)&a4, sizeof a4); socklen_t l = sizeof a4; getsockname(r4, (void *)&a4, &l);
    r6 = socket(AF_INET6, SOCK_DGRAM, 0); a6.sin6_family = AF_INET6; a6.sin6_addr = in6addr_loopback; bind(r6, (void *)&a6, sizeof a6); l = sizeof a6; getsockname(r6, (void *)&a6, &l);
    s4 = socket(AF_INET, SOCK_DGRAM, 0); s6 = socket(AF_INET6, SOCK_DGRAM, 0);
    on(r4, IPPROTO_IP, IP_RECVOPTS); on(r4, IPPROTO_IP, IP_RECVRETOPTS); on(r4, IPPROTO_IP, IP_RECVTOS);
    on(r6, IPPROTO_IPV6, IPV6_RECVHOPOPTS); on(r6, IPPROTO_IPV6, IPV6_RECVDSTOPTS); on(r6, IPPROTO_IPV6, IPV6_RECVRTHDR); on(r6, IPPROTO_IPV6, IPV6_RECVTCLASS);
    tx("v4 none", 0, 0, 0, 0, -1);
    unsigned char bad[4] = {7, 9, 0, 0}; tx("IP_RETOPTS bad rr", 0, IPPROTO_IP, IP_RETOPTS, bad, 4);
    int tos = 0x20; tx("IP_TOS int", 0, IPPROTO_IP, IP_TOS, &tos, 4);
    unsigned char tb = 0x40; tx("IP_TOS byte", 0, IPPROTO_IP, IP_TOS, &tb, 1);
    int mark = 5; tx("SO_MARK", 0, SOL_SOCKET, SO_MARK, &mark, 4);
    int prio = 3; tx("SO_PRIORITY", 0, SOL_SOCKET, SO_PRIORITY, &prio, 4);
    unsigned char nop4[4] = {1, 1, 1, 0};
    tx("IP_OPTIONS", 0, IPPROTO_IP, IP_OPTIONS, nop4, 4);
    tx("level 99", 0, 99, 1, &tos, 4);
    tx("v6 none", 1, 0, 0, 0, -1);
    unsigned char hop[8] = {0, 0, 1, 4, 0, 0, 0, 0};
    tx("IPV6_DSTOPTS short", 1, IPPROTO_IPV6, IPV6_DSTOPTS, hop, 4);
    unsigned char hop2[8] = {0, 1, 1, 4, 0, 0, 0, 0}; tx("IPV6_DSTOPTS bad len", 1, IPPROTO_IPV6, IPV6_DSTOPTS, hop2, 8);
    unsigned char rt[24] = {0, 2, 0, 1, 0, 0, 0, 0}; memcpy(rt + 8, &in6addr_loopback, 16); tx("IPV6_RTHDR type 0", 1, IPPROTO_IPV6, IPV6_RTHDR, rt, 24);
    int tc = 0x28; tx("IPV6_TCLASS", 1, IPPROTO_IPV6, IPV6_TCLASS, &tc, 4);
    int tcb = 300; tx("IPV6_TCLASS 300", 1, IPPROTO_IPV6, IPV6_TCLASS, &tcb, 4);
    int df = 1; tx("IPV6_DONTFRAG", 1, IPPROTO_IPV6, IPV6_DONTFRAG, &df, 4);
    struct sockaddr_in6 nh = a6; tx("IPV6_NEXTHOP", 1, IPPROTO_IPV6, IPV6_NEXTHOP, &nh, sizeof nh);
    tx("IPV6_NEXTHOP short", 1, IPPROTO_IPV6, IPV6_NEXTHOP, &nh, 8);
    int fl = 0; tx("IPV6_FLOWINFO", 1, IPPROTO_IPV6, 11, &fl, 4);
    tx("v6 SO_MARK", 1, SOL_SOCKET, SO_MARK, &mark, 4);
    int badfd = 999; tx("SCM_RIGHTS bad fd", 0, SOL_SOCKET, SCM_RIGHTS, &badfd, 4);
    int cr[3] = {1, 2, 3}; tx("SCM_CREDENTIALS bogus", 0, SOL_SOCKET, SCM_CREDENTIALS, cr, 12);
    tx("v6 SCM_RIGHTS bad fd", 1, SOL_SOCKET, SCM_RIGHTS, &badfd, 4);
    long long m8 = 5; tx("SO_MARK 8 bytes", 0, SOL_SOCKET, SO_MARK, &m8, 8);
    int p7 = 7; tx("SO_PRIORITY 7 (root)", 0, SOL_SOCKET, SO_PRIORITY, &p7, 4);
    int tsf = 2; tx("SO_TIMESTAMPING tx software", 0, SOL_SOCKET, SO_TIMESTAMPING, &tsf, 4);
    tsf = 8; tx("SO_TIMESTAMPING rx software", 0, SOL_SOCKET, SO_TIMESTAMPING, &tsf, 4);
    long long tt = 0; tx("SCM_TXTIME", 0, SOL_SOCKET, 61, &tt, 8);
    int oid = 1; tx("SCM_TS_OPT_ID", 0, SOL_SOCKET, 81, &oid, 4);
    tx("SOL_SOCKET 99", 0, SOL_SOCKET, 99, &oid, 4);
    tx("v6 SOL_SOCKET 99", 1, SOL_SOCKET, 99, &oid, 4);
    int fl2 = htonl(0x00001234); tx("IPV6_FLOWINFO label", 1, IPPROTO_IPV6, 11, &fl2, 4);
    fl2 = htonl(0x0ab00000); tx("IPV6_FLOWINFO tclass bits", 1, IPPROTO_IPV6, 11, &fl2, 4);
    tx("IPV6_FLOWINFO 2 bytes", 1, IPPROTO_IPV6, 11, &fl2, 2);
    int df2 = 2; tx("IPV6_DONTFRAG 2", 1, IPPROTO_IPV6, IPV6_DONTFRAG, &df2, 4);
    // TCP: only SOL_SOCKET counts.
    int l4 = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in la = a4; la.sin_port = 0; bind(l4, (void *)&la, sizeof la); listen(l4, 1); socklen_t ll = sizeof la; getsockname(l4, (void *)&la, &ll);
    int c4 = socket(AF_INET, SOCK_STREAM, 0); connect(c4, (void *)&la, sizeof la); int a = accept(l4, 0, 0);
    struct { int lvl, typ, len; const void *d; const char *w; } tcs[] = {
        {IPPROTO_IP, IP_TOS, 4, &tos, "tcp IP_TOS"}, {IPPROTO_IP, 99, 4, &tos, "tcp IP 99"}, {SOL_SOCKET, SO_MARK, 4, &mark, "tcp SO_MARK"},
        {SOL_SOCKET, SO_MARK, 8, &m8, "tcp SO_MARK 8 bytes"}, {SOL_SOCKET, 99, 4, &oid, "tcp SOL_SOCKET 99"}, {SOL_SOCKET, 81, 4, &oid, "tcp SCM_TS_OPT_ID"},
        {SOL_SOCKET, SCM_RIGHTS, 4, &badfd, "tcp SCM_RIGHTS bad fd"}, {IPPROTO_IPV6, IPV6_TCLASS, 4, &tc, "tcp IPV6_TCLASS"}};
    for (unsigned i = 0; i < sizeof tcs / sizeof tcs[0]; i++) {
        char c[64] = {0}; struct iovec v = {"t", 1}; struct msghdr m = {0}; m.msg_iov = &v; m.msg_iovlen = 1; m.msg_control = c; m.msg_controllen = CMSG_SPACE(tcs[i].len);
        struct cmsghdr *h = CMSG_FIRSTHDR(&m); h->cmsg_level = tcs[i].lvl; h->cmsg_type = tcs[i].typ; h->cmsg_len = CMSG_LEN(tcs[i].len); memcpy(CMSG_DATA(h), tcs[i].d, tcs[i].len);
        errno = 0; int r = sendmsg(c4, &m, 0); char b[8]; int got = r > 0 ? recv(a, b, sizeof b, 0) : 0;
        printf("%s: %d %s got %d\n", tcs[i].w, r, r < 0 ? strerrorname_np(errno) : "", got);
    }
    // Without privilege.
    if (setresuid(65534, 65534, 65534)) perror("setresuid");
    tx("nobody SO_MARK", 0, SOL_SOCKET, SO_MARK, &mark, 4);
    tx("nobody SO_PRIORITY 6", 0, SOL_SOCKET, SO_PRIORITY, &(int){6}, 4);
    tx("nobody SO_PRIORITY 7", 0, SOL_SOCKET, SO_PRIORITY, &p7, 4);
    printf("TEST PASS sendcmsg\n");
}
