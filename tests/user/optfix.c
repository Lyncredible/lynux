// Option sweep leftovers: NETLINK_LIST_MEMBERSHIPS's length, IPV6_FLOWLABEL_MGR
// reads, IP_MSFILTER on raw sockets.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/in6.h>
#include <linux/netlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
static void lm(const char *w, int s) { unsigned char b[64]; memset(b, 0xee, 64); for (int k = 0; k < 3; k++) { socklen_t l = k == 0 ? 64 : k == 1 ? 2 : 6; int r = getsockopt(s, SOL_NETLINK, NETLINK_LIST_MEMBERSHIPS, b, &l); printf("  %s, room %d: %s len %u:", w, k == 0 ? 64 : k == 1 ? 2 : 6, r ? strerrorname_np(errno) : "ok", l); for (unsigned i = 0; i < 8; i++) printf(" %02x", b[i]); puts(""); memset(b, 0xee, 64); } }
struct fl { struct in6_addr dst; unsigned label; unsigned char action, share; unsigned short flags, expires, linger; unsigned pad; };
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0);
    int l = socket(AF_INET, SOCK_DGRAM, 0); struct ifreq r = {0}; strcpy(r.ifr_name, "lo"); ioctl(l, SIOCGIFFLAGS, &r); r.ifr_flags |= IFF_UP; ioctl(l, SIOCSIFFLAGS, &r);
    puts("case: netlink memberships");
    { int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE); lm("unbound", s); struct sockaddr_nl a = {AF_NETLINK}; bind(s, (void *)&a, sizeof a); lm("bound", s); int g = 1; setsockopt(s, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &g, 4); g = 33; setsockopt(s, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &g, 4); lm("in 1 and 33", s); g = 1; setsockopt(s, SOL_NETLINK, NETLINK_DROP_MEMBERSHIP, &g, 4); g = 33; setsockopt(s, SOL_NETLINK, NETLINK_DROP_MEMBERSHIP, &g, 4); lm("left both", s); close(s); }
    { int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE); int g = 0; errno = 0; printf("  join group 0: %s\n", setsockopt(s, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &g, 4) ? strerrorname_np(errno) : "ok"); lm("after it", s); close(s); }
    { int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE); struct sockaddr_nl a = {AF_NETLINK, 0, 0, 5}; bind(s, (void *)&a, sizeof a); lm("bound to 1 and 3", s); close(s); }
    { int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE); unsigned char b[8]; socklen_t n = -1; errno = 0; printf("  a negative length: %s\n", getsockopt(s, SOL_NETLINK, NETLINK_LIST_MEMBERSHIPS, b, &n) ? strerrorname_np(errno) : "ok"); n = 2; errno = 0; printf("  a flag in 2 bytes: %s\n", getsockopt(s, SOL_NETLINK, NETLINK_PKTINFO, b, &n) ? strerrorname_np(errno) : "ok"); n = -1; errno = 0; printf("  a flag, negative: %s\n", getsockopt(s, SOL_NETLINK, NETLINK_PKTINFO, b, &n) ? strerrorname_np(errno) : "ok"); close(s); }
    puts("case: flow label requests");
    { int s = socket(AF_INET6, SOCK_DGRAM, 0); struct fl q; socklen_t n;
      for (int k = 0; k < 4; k++) { memset(&q, 0, sizeof q); q.action = k == 1 ? 1 : k == 2 ? 0xee : 0; n = k == 3 ? 31 : sizeof q; errno = 0; int x = getsockopt(s, IPPROTO_IPV6, IPV6_FLOWLABEL_MGR, &q, &n); printf("  action %d, %u bytes: %s\n", q.action, (unsigned)(k == 3 ? 31 : sizeof q), x ? strerrorname_np(errno) : "ok"); }
      errno = 0; n = sizeof q; printf("  a bad pointer: %s\n", getsockopt(s, IPPROTO_IPV6, IPV6_FLOWLABEL_MGR, (void *)8, &n) ? strerrorname_np(errno) : "ok"); }
    puts("case: raw IP_MSFILTER");
    { int s = socket(AF_INET, SOCK_RAW, IPPROTO_UDP); struct ip_msfilter m; socklen_t n;
      const struct { const char *w; unsigned g, i; int len; } t[] = {{"short", 0xe0000001, 0, 12}, {"not a group", 0x0a000001, 0, 16}, {"no such interface", 0xe0000001, 0xeeeeeeee, 16}, {"not joined", 0xe0000001, 0x7f000001, 16}};
      for (int k = 0; k < 4; k++) { memset(&m, 0, sizeof m); m.imsf_multiaddr.s_addr = htonl(t[k].g); m.imsf_interface.s_addr = htonl(t[k].i); n = t[k].len; errno = 0; int x = getsockopt(s, IPPROTO_IP, IP_MSFILTER, &m, &n); printf("  %s: %s\n", t[k].w, x ? strerrorname_np(errno) : "ok"); }
      struct group_filter g; memset(&g, 0, sizeof g); g.gf_interface = 1; struct sockaddr_in *gi = (void *)&g.gf_group; gi->sin_family = AF_INET; gi->sin_addr.s_addr = htonl(0xe0000001); n = sizeof g; errno = 0; printf("  MCAST_MSFILTER, not joined: %s\n", getsockopt(s, IPPROTO_IP, MCAST_MSFILTER, &g, &n) ? strerrorname_np(errno) : "ok"); n = 100; errno = 0; printf("  MCAST_MSFILTER, short: %s\n", getsockopt(s, IPPROTO_IP, MCAST_MSFILTER, &g, &n) ? strerrorname_np(errno) : "ok"); }
    puts("TEST PASS optfix"); return 0;
}
