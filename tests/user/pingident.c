// An echo reply goes to the newest ping socket with its identifier that is
// bound to no address or the one it came to (ping_lookup), not to all.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <netinet/icmp6.h>
#include <arpa/inet.h>
static int mk(int v6, int reuse) { int s = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP); if (reuse) { int one = 1; setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one); } return s; }
static int bnd(int s, int v6, const char *a, int id) {
  if (v6) { struct sockaddr_in6 x = {AF_INET6, htons(id)}; inet_pton(AF_INET6, a, &x.sin6_addr); return bind(s, (void *)&x, sizeof x) ? -errno : 0; }
  struct sockaddr_in x = {AF_INET, htons(id)}; inet_pton(AF_INET, a, &x.sin_addr); return bind(s, (void *)&x, sizeof x) ? -errno : 0; }
static void ping(int s, int v6, const char *to, int seq) {
  unsigned char m[16] = {0}; m[0] = v6 ? 128 : 8; m[7] = seq;
  if (v6) { struct sockaddr_in6 x = {AF_INET6}; inet_pton(AF_INET6, to, &x.sin6_addr); sendto(s, m, sizeof m, 0, (void *)&x, sizeof x); }
  else { struct sockaddr_in x = {AF_INET}; inet_pton(AF_INET, to, &x.sin_addr); sendto(s, m, sizeof m, 0, (void *)&x, sizeof x); }
  usleep(30000); }
static void who(const char *w, int *s, int n) { printf("  %s:", w); for (int i = 0; i < n; i++) { unsigned char b[64]; int k = 0; while (recv(s[i], b, sizeof b, MSG_DONTWAIT) > 0) k++; printf(" %c=%d", 'a' + i, k); } printf("\n"); }
int main(void) {
  setvbuf(stdout, 0, _IOLBF, 0);
  int fd = open("/proc/sys/net/ipv4/ping_group_range", O_WRONLY); if (fd >= 0) { if (write(fd, "0 0", 3) != 3) puts("no ping_group_range"); close(fd); }
  puts("case: ping idents");
  for (int v6 = 0; v6 < 2; v6++) {
    const char *lo = v6 ? "::1" : "127.0.0.1", *any = v6 ? "::" : "0.0.0.0";
    printf("%s\n", v6 ? "v6" : "v4");
    // Ping sockets are made with SO_REUSEADDR (INET_PROTOSW_REUSE).
    { int a = mk(v6, 0), b = mk(v6, 0); int x = bnd(a, v6, any, 1000), y = bnd(b, v6, any, 1000); printf("  same identifier: %d %d\n", x, y); close(a); close(b); }
    int s[3]; for (int i = 0; i < 3; i++) s[i] = mk(v6, 1);
    int x = bnd(s[0], v6, any, 2000), y = bnd(s[1], v6, any, 2000); printf("  a then b: %d %d\n", x, y);
    ping(s[0], v6, lo, 1); who("a pinged", s, 2);
    ping(s[1], v6, lo, 2); who("b pinged", s, 2);
    printf("  bind c %d\n", bnd(s[2], v6, any, 2000)); ping(s[0], v6, lo, 3); who("c newest", s, 3);
    close(s[2]); ping(s[0], v6, lo, 4); who("c closed", s, 2);
    int e = mk(v6, 1); printf("  bind e to another address %d\n", bnd(e, v6, v6 ? "::1" : "127.0.0.2", 2000)); int all[3] = {s[0], s[1], e};
    ping(s[0], v6, lo, 5); who("e elsewhere", all, 3);
    if (!v6) { ping(s[0], v6, "127.0.0.2", 6); who("to e's", all, 3); ping(e, v6, "127.0.0.1", 7); who("e pinged from its address", all, 3); }
    close(e); close(s[0]); close(s[1]);
  }
  // A v6 socket bound to the same ident doesn't take v4's.
  { int a = mk(0, 1), b = mk(1, 1); int x = bnd(a, 0, "0.0.0.0", 3000), y = bnd(b, 1, "::", 3000); printf("mixed binds %d %d\n", x, y); int s2[2] = {a, b}; ping(a, 0, "127.0.0.1", 1); who("v4 ping", s2, 2); close(a); close(b); }
  puts("TEST PASS pingident"); return 0; }
