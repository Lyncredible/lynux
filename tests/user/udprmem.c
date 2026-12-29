// UDP's receive buffer as Linux counts it: each datagram charged its skb
// truesize (over lo), the SO_RCVBUF limit with its drops, memory given back
// in quarters of the buffer, and what /proc/net/udp, SO_MEMINFO and
// /proc/net/snmp show of it.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/sockios.h>
static char buf[70000];
static unsigned rmem(int s) { unsigned m[9] = {0}; socklen_t l = sizeof m; getsockopt(s, SOL_SOCKET, SO_MEMINFO, m, &l); return m[0]; }
static unsigned mdrops(int s) { unsigned m[9] = {0}; socklen_t l = sizeof m; getsockopt(s, SOL_SOCKET, SO_MEMINFO, m, &l); return m[8]; }
static void snmp(const char *w) { char b[8192]; int fd = open("/proc/net/snmp", O_RDONLY); int n = read(fd, b, sizeof b - 1); close(fd); b[n > 0 ? n : 0] = 0; char *p = strstr(b, "\nUdp: "); p = p ? strstr(p + 1, "\nUdp: ") : 0; if (p) { char *e = strchr(p + 1, '\n'); if (e) *e = 0; printf("  %s snmp%s\n", w, p); } }
static void proc(int r) { struct sockaddr_in a; socklen_t al = sizeof a; getsockname(r, (void *)&a, &al); char b[16384]; int fd = open("/proc/net/udp", O_RDONLY); int n = read(fd, b, sizeof b - 1); close(fd); b[n > 0 ? n : 0] = 0; char want[8]; snprintf(want, 8, ":%04X", ntohs(a.sin_port)); for (char *l = strtok(b, "\n"); l; l = strtok(0, "\n")) if (strstr(l, want) && strstr(l, "0100007F" ":") == strstr(l, "0100007F")) { char tq[16], rq[16]; unsigned d = 0; sscanf(l, "%*s %*s %*s %*s %15[^:]:%15s %*s %*s %*s %*s %*s %*s %*s %u", tq, rq, &d); printf("  proc tx %s rx %s drops %u\n", tq, rq, d); break; } }
static void run(int size, int count, int rcvbuf) {
  int r = socket(AF_INET, SOCK_DGRAM, 0), s = socket(AF_INET, SOCK_DGRAM, 0);
  if (rcvbuf) setsockopt(r, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);
  int rb; socklen_t rl = sizeof rb; getsockopt(r, SOL_SOCKET, SO_RCVBUF, &rb, &rl);
  struct sockaddr_in a = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}}; socklen_t al = sizeof a; bind(r, (void *)&a, al); getsockname(r, (void *)&a, &al);
  int sent = 0; for (int i = 0; i < count; i++) { if (sendto(s, buf, size, 0, (void *)&a, al) == size) sent++; if (i % 50 == 49) usleep(2000); }
  usleep(20000);
  int inq = -1; ioctl(r, SIOCINQ, &inq);
  printf("size %d count %d rcvbuf %d: sent %d rmem %u drops %u inq %d\n", size, count, rb, sent, rmem(r), mdrops(r), inq); proc(r);
  int got = 0; recv(r, buf, sizeof buf, 0); got++; printf("  one read: rmem %u\n", rmem(r)); proc(r);
  while (recv(r, buf, sizeof buf, MSG_DONTWAIT) >= 0) got++;
  printf("  got %d rmem after %u\n", got, rmem(r));
  close(r); close(s);
}
static void table(void) {
  int sizes[] = {0, 1, 2, 100, 200, 500, 1000, 1400, 1472, 1473, 1500, 2000, 3000, 4000, 8000, 16000, 32000, 65000, 65507};
  for (int v6 = 0; v6 < 2; v6++) {
    printf("%s\n", v6 ? "v6" : "v4");
    for (unsigned i = 0; i < sizeof sizes / sizeof *sizes; i++) {
      int f = v6 ? AF_INET6 : AF_INET; int r = socket(f, SOCK_DGRAM, 0), s = socket(f, SOCK_DGRAM, 0);
      struct sockaddr_storage a = {0}; socklen_t al;
      if (v6) { struct sockaddr_in6 *x = (void *)&a; x->sin6_family = AF_INET6; x->sin6_addr = in6addr_loopback; al = sizeof *x; }
      else { struct sockaddr_in *x = (void *)&a; x->sin_family = AF_INET; x->sin_addr.s_addr = htonl(INADDR_LOOPBACK); al = sizeof *x; }
      bind(r, (void *)&a, al); getsockname(r, (void *)&a, &al);
      int n = sendto(s, buf, sizes[i], 0, (void *)&a, al); usleep(5000);
      unsigned one = rmem(r);
      sendto(s, buf, sizes[i], 0, (void *)&a, al); usleep(5000);
      unsigned two = rmem(r);
      recv(r, buf, sizeof buf, 0); unsigned after = rmem(r);
      printf("  %5d sent %d: one %u two %u after-read %u\n", sizes[i], n, one, two, after);
      close(r); close(s);
    }
  }
}

int main(void) {
  setvbuf(stdout, 0, _IOLBF, 0);
  puts("case: udp receive memory");
  table();
  snmp("start");
  run(10, 400, 0); snmp("after small");
  run(1000, 200, 0); snmp("after 1000s");
  run(10, 100, 4096); snmp("after rcvbuf 4096");
  run(30000, 20, 0); snmp("after 30000s");
  run(0, 5, 0); run(16000, 3, 0); run(1, 3, 1);
  // A reader that keeps up with a writer: memory comes back as each batch
  // it took is read.
  {
    int r = socket(AF_INET, SOCK_DGRAM, 0), s = socket(AF_INET, SOCK_DGRAM, 0); struct sockaddr_in a = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}}; socklen_t al = sizeof a; bind(r, (void *)&a, al); getsockname(r, (void *)&a, &al);
    printf("interleaved:");
    for (int round = 0; round < 4; round++) {
      for (int i = 0; i < 3; i++) sendto(s, buf, 100, 0, (void *)&a, al);
      usleep(5000);
      for (int i = 0; i < 2; i++) { recv(r, buf, sizeof buf, 0); printf(" %u", rmem(r)); }
      printf(" |");
    }
    while (recv(r, buf, sizeof buf, MSG_DONTWAIT) >= 0) printf(" %u", rmem(r));
    printf("\n"); close(r); close(s);
  }
  { int r = socket(AF_INET6, SOCK_DGRAM, 0), t = socket(AF_INET6, SOCK_DGRAM, 0); struct sockaddr_in6 a = {AF_INET6}; a.sin6_addr = in6addr_loopback; socklen_t al = sizeof a; bind(r, (void *)&a, al); getsockname(r, (void *)&a, &al);
    for (int z = 0; z < 3; z++) { sendto(t, buf, z * 7000 + 100, 0, (void *)&a, al); } usleep(20000); printf("v6 three: rmem %u\n", rmem(r));
    int v4 = socket(AF_INET, SOCK_DGRAM, 0); struct sockaddr_in6 m = a; inet_pton(AF_INET6, "::ffff:127.0.0.1", &m.sin6_addr); struct sockaddr_in b = {AF_INET, a.sin6_port, {htonl(INADDR_LOOPBACK)}}; (void)m;
    int z = sendto(v4, buf, 16000, 0, (void *)&b, sizeof b); usleep(20000); printf("v4 to v6 any? %d rmem %u\n", z, rmem(r)); close(r); close(t); close(v4); }
  puts("TEST PASS udprmem"); return 0; }
