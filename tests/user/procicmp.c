// /proc/net/icmp and icmp6: the bound ping sockets, as udp's lines.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <pthread.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <netinet/icmp6.h>
#include <arpa/inet.h>
static unsigned long inos[32]; static int nino;
static void note(int fd) { struct stat st; fstat(fd, &st); inos[nino++] = st.st_ino; }
static unsigned auto4, auto6, auto7;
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
    if (port == auto4 || port == auto6 || port == auto7) strcpy(ps, "AUTO"); else snprintf(ps, sizeof ps, "%04X", port);
    *c = 0;
    // The slot is a hash bucket; v6 lines aren't padded, so their length
    // follows the inode number.
    char *r; if (asprintf(&r, " %s:%s %s %s %s %s %s uid %u timeout %d #%d ref %d drops %d | len %zu\n", loc, ps, rem, st, txrx, trtm, retr, uid, to, id, ref, drops, strlen(loc) > 8 ? 0 : strlen(l)) > 0) rows[nr++] = r;
  }
  qsort(rows, nr, sizeof *rows, cmp); for (int i = 0; i < nr; i++) { fputs(rows[i], stdout); free(rows[i]); }
  fclose(p); }
static int blocked; static int blocked_ret, blocked_err;
static void *reader(void *x) { (void)x; char b[64]; blocked_ret = recv(blocked, b, 64, 0); blocked_err = errno; return 0; }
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
  int h = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP); note(h); struct sockaddr_in t5 = {AF_INET, htons(5), {htonl(INADDR_LOOPBACK)}}; printf("connect h %d\n", connect(h, (void *)&t5, sizeof t5));
  { struct sockaddr_in me; socklen_t ml = sizeof me; getsockname(h, (void *)&me, &ml); auto7 = ntohs(me.sin_port); printf("h port %s\n", me.sin_port ? "set" : "0"); }
  int i = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP); note(i); printf("connect i %d\n", connect(i, (void *)&to, sizeof to)); struct sockaddr un = {AF_UNSPEC}; printf("disconnect i %d\n", connect(i, &un, sizeof un));
  { struct sockaddr_in me; socklen_t ml = sizeof me; getsockname(i, (void *)&me, &ml); printf("i port %s\n", me.sin_port ? "set" : "0"); }
  int j = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP); note(j); { char x[8]; int r = recv(j, x, 8, MSG_DONTWAIT); printf("recv j %d %s\n", r, r < 0 ? strerror(errno) : ""); struct sockaddr_in me; socklen_t ml = sizeof me; getsockname(j, (void *)&me, &ml); printf("j port %s\n", me.sin_port ? "set" : "0"); }
  int k = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP); note(k); struct sockaddr_in sk = {AF_INET, htons(0x55)}; printf("bind k %d\n", bind(k, (void *)&sk, sizeof sk)); printf("connect k %d\n", connect(k, (void *)&to, sizeof to)); printf("disconnect k %d\n", connect(k, &un, sizeof un));
  // Replies that came stay readable after a disconnect.
  { int m = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP); connect(m, (void *)&to, sizeof to); struct icmphdr e4 = {ICMP_ECHO, 0, 0, {{0, htons(2)}}}; char q[64] = {0}; memcpy(q, &e4, sizeof e4); send(m, q, 64, 0); usleep(200000);
    printf("disconnect m %d\n", connect(m, &un, sizeof un)); printf("recv m %zd\n", recv(m, q, 64, MSG_DONTWAIT)); int r = recv(m, q, 64, MSG_DONTWAIT); printf("recv m again %d %s\n", r, r < 0 ? strerror(errno) : ""); close(m); }
  // A receive waiting while another thread disconnects.
  { blocked = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP); connect(blocked, (void *)&to, sizeof to); struct timeval tv = {0, 400000}; setsockopt(blocked, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    pthread_t t; pthread_create(&t, 0, reader, 0); usleep(100000); printf("disconnect blocked %d\n", connect(blocked, &un, sizeof un));
    // Another kind of socket where its smoltcp socket was.
    int u = socket(AF_INET, SOCK_DGRAM, 0); struct sockaddr_in ul = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}}; bind(u, (void *)&ul, sizeof ul);
    int o = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP); connect(o, (void *)&to, sizeof to); struct icmphdr e4 = {ICMP_ECHO, 0, 0, {{0, htons(3)}}}; char q[64] = {0}; memcpy(q, &e4, sizeof e4); send(o, q, 64, 0);
    pthread_join(t, 0); printf("blocked recv %d %s\n", blocked_ret, blocked_ret < 0 ? strerror(blocked_err) : "");
    printf("o recv %zd\n", recv(o, q, 64, MSG_DONTWAIT)); close(o); close(u); close(blocked); }
  dump("/proc/net/icmp"); dump("/proc/net/icmp6");
  { FILE *p = fopen("/proc/net/protocols", "r"); char l[512]; while (p && fgets(l, sizeof l, p)) if (!strncmp(l, "PING", 4)) { char n[16]; int sz, cnt; sscanf(l, "%15s %d %d", n, &sz, &cnt); printf("protocols %s %d\n", n, cnt); } if (p) fclose(p); }
  close(h); close(i); close(j); close(k);
  close(a); close(b); close(c); close(d); close(f6); close(g);
  dump("/proc/net/icmp");
  puts("TEST PASS procicmp"); return 0; }
