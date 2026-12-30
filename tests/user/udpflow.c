// UDP's IPV6_FLOWINFO (traffic class and flow label as they came, when not
// zero) and RFC 2292's IPV6_2292PKTINFO and IPV6_2292HOPLIMIT, in
// ip6_datagram_recv_specific_ctl's order. Automatic flow labels are turned
// off, as Lynux sends none.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
static void show(int r, const char *w) {
  char b[64], c[512]; struct sockaddr_in6 from; struct iovec v = {b, sizeof b}; struct msghdr m = {&from, sizeof from, &v, 1, c, sizeof c, 0};
  int n = recvmsg(r, &m, MSG_DONTWAIT); printf("%s: %d flags %x\n", w, n, m.msg_flags);
  if (n >= 0) printf("  from flowinfo %08x\n", ntohl(from.sin6_flowinfo) & 0xff00000);
  for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) {
    int l = h->cmsg_len - CMSG_LEN(0); unsigned char *d = CMSG_DATA(h);
    printf("  cmsg %d/%d len %d:", h->cmsg_level, h->cmsg_type, l);
    if (h->cmsg_level == 41 && h->cmsg_type == 11) { unsigned x; memcpy(&x, d, 4); x = ntohl(x); printf(" tclass %02x label %s", x >> 20 & 0xff, (x & 0xfffff) ? "set" : "0"); }
    else { if (h->cmsg_type == 74) d[2] = d[3] = 0; /* the port */ for (int i = 0; i < l && i < 24; i++) printf(" %02x", d[i]); }
    printf("\n"); } }
int main(void) {
  setvbuf(stdout, 0, _IOLBF, 0); puts("case: udp flowinfo");
  { int fd = open("/proc/sys/net/ipv6/auto_flowlabels", O_WRONLY); printf("auto_flowlabels off: %s\n", fd >= 0 && write(fd, "0", 1) == 1 ? "yes" : "no"); if (fd >= 0) close(fd); }
  int r = socket(AF_INET6, SOCK_DGRAM, 0), s = socket(AF_INET6, SOCK_DGRAM, 0), one = 1;
  struct sockaddr_in6 a = {AF_INET6}; a.sin6_addr = in6addr_loopback; socklen_t al = sizeof a; bind(r, (void *)&a, al); getsockname(r, (void *)&a, &al);
  sendto(s, "x", 1, 0, (void *)&a, al); usleep(10000); show(r, "plain");
  printf("flowinfo opt %d\n", setsockopt(r, 41, 11, &one, sizeof one));
  sendto(s, "x", 1, 0, (void *)&a, al); usleep(10000); show(r, "flowinfo");
  int tc = 0x28; setsockopt(s, 41, 67, &tc, sizeof tc);
  sendto(s, "x", 1, 0, (void *)&a, al); usleep(10000); show(r, "flowinfo, tclass 28");
  int zero = 0; setsockopt(r, 41, 11, &zero, sizeof zero);
  for (int o = 2; o <= 8; o++) { if (o == 6 || o == 7) continue; printf("2292 opt %d: %d\n", o, setsockopt(r, 41, o, &one, sizeof one)); }
  sendto(s, "x", 1, 0, (void *)&a, al); usleep(10000); show(r, "2292 all");
  for (int o = 2; o <= 8; o++) { if (o == 6 || o == 7) continue; setsockopt(r, 41, o, &zero, sizeof zero); }
  // All of them, for their order.
  { int ons[] = {49, 51, 66, 11, 2, 8, 74}; for (unsigned i = 0; i < sizeof ons / sizeof *ons; i++) setsockopt(r, 41, ons[i], &one, sizeof one); }
  sendto(s, "x", 1, 0, (void *)&a, al); usleep(10000); show(r, "all");
  setsockopt(r, 41, 11, &zero, sizeof zero);
  int v = 0; socklen_t vl = sizeof v; getsockopt(r, 41, 11, &v, &vl); printf("get flowinfo %d\n", v);
  puts("TEST PASS udpflow"); return 0; }
