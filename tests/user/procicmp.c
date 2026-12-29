// /proc/net/icmp and icmp6: the bound ping sockets, as udp's lines.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <netinet/icmp6.h>
#include <arpa/inet.h>
static unsigned long inos[32]; static int nino;
static void note(int fd) { struct stat st; fstat(fd, &st); inos[nino++] = st.st_ino; }
static unsigned auto4, auto6;
static char *rows[32]; static int nr;
static int cmp(const void *a, const void *b) { return strcmp(*(char **)a, *(char **)b); }
static void dump(const char *f) {
  printf("%s\n", f); FILE *p = fopen(f, "r"); if (!p) { puts(" (none)"); return; } char l[512]; int first = 1; nr = 0;
  while (fgets(l, sizeof l, p)) {
    if (first) { fputs(l, stdout); first = 0; continue; }
    char loc[64], rem[64], st[8], txrx[32], trtm[32], retr[16]; unsigned uid, ino; int sl, to, ref, drops; char ptr[32];
    if (sscanf(l, "%d: %63s %63s %7s %31s %31s %15s %u %d %u %d %31s %d", &sl, loc, rem, st, txrx, trtm, retr, &uid, &to, &ino, &ref, ptr, &drops) != 13) { printf(" bad: %s", l); continue; }
    int id = -1; for (int k = 0; k < nino; k++) if (inos[k] == ino) id = k + 1;
    char *c = strrchr(loc, ':'); unsigned port = strtoul(c + 1, 0, 16); char ps[16];
    if (port == auto4 || port == auto6) strcpy(ps, "AUTO"); else snprintf(ps, sizeof ps, "%04X", port);
    *c = 0;
    // The slot is a hash bucket; v6 lines aren't padded, so their length
    // follows the inode number.
    char *r; if (asprintf(&r, " %s:%s %s %s %s %s %s uid %u timeout %d #%d ref %d drops %d | len %zu\n", loc, ps, rem, st, txrx, trtm, retr, uid, to, id, ref, drops, strlen(loc) > 8 ? 0 : strlen(l)) > 0) rows[nr++] = r;
  }
  qsort(rows, nr, sizeof *rows, cmp); for (int i = 0; i < nr; i++) { fputs(rows[i], stdout); free(rows[i]); }
  fclose(p); }
int main(void) {
  setvbuf(stdout, 0, _IOLBF, 0);
  { int f = open("/proc/sys/net/ipv4/ping_group_range", O_WRONLY); if (write(f, "0 2147483647", 12) != 12) puts("range not set"); close(f); }
  { int l = socket(AF_INET, SOCK_DGRAM, 0); close(l); }
  puts("case: proc icmp");
  int a = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP); note(a);
  int b = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP); note(b); struct sockaddr_in sb = {AF_INET, htons(0x1234), {htonl(INADDR_LOOPBACK)}}; printf("bind b %d\n", bind(b, (void *)&sb, sizeof sb));
  int c = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP); note(c); struct sockaddr_in to = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}}; printf("connect c %d\n", connect(c, (void *)&to, sizeof to));
  { struct sockaddr_in me; socklen_t ml = sizeof me; getsockname(c, (void *)&me, &ml); auto4 = ntohs(me.sin_port); }
  struct icmphdr e = {ICMP_ECHO, 0, 0, {{0, htons(1)}}}; char pl[64] = {0}; memcpy(pl, &e, sizeof e);
  printf("send c %zd\n", send(c, pl, 64, 0)); usleep(200000); printf("recv c %zd\n", recv(c, pl, 64, MSG_DONTWAIT));
  int d = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6); note(d); struct sockaddr_in6 sd = {AF_INET6, htons(0x4321)}; sd.sin6_addr = in6addr_loopback; printf("bind d %d\n", bind(d, (void *)&sd, sizeof sd));
  int f6 = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6); note(f6); struct sockaddr_in6 t6 = {AF_INET6}; t6.sin6_addr = in6addr_loopback; printf("connect f %d\n", connect(f6, (void *)&t6, sizeof t6));
  { struct sockaddr_in6 me; socklen_t ml = sizeof me; getsockname(f6, (void *)&me, &ml); auto6 = ntohs(me.sin6_port); }
  struct icmp6_hdr e6 = {0}; e6.icmp6_type = ICMP6_ECHO_REQUEST; memcpy(pl, &e6, sizeof e6); printf("send f %zd\n", send(f6, pl, 64, 0)); usleep(200000); printf("recv f %zd\n", recv(f6, pl, 64, MSG_DONTWAIT));
  int g = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6); note(g); struct sockaddr_in6 any6 = {AF_INET6, htons(0x77)}; printf("bind g %d\n", bind(g, (void *)&any6, sizeof any6));
  dump("/proc/net/icmp"); dump("/proc/net/icmp6");
  close(a); close(b); close(c); close(d); close(f6); close(g);
  dump("/proc/net/icmp");
  puts("TEST PASS procicmp"); return 0; }
