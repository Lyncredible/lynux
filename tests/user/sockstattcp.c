// sockstat's "sockets: used" and TCP lines for connections not yet
// accepted and for orphans (closed by their program, not yet gone).
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <fcntl.h>
static int get(const char *key, int field) {
  FILE *p = fopen("/proc/net/sockstat", "r"); char l[256]; int v = -1;
  while (p && fgets(l, sizeof l, p)) if (!strncmp(l, key, strlen(key))) { char *t = strtok(l, " \n"); for (int i = 0; t && i < field; i++) t = strtok(0, " \n"); if (t) sscanf(t, "%d", &v); }
  if (p) fclose(p);
  return v; }
static int u0, i0, o0, a0;
static int get6(void) { FILE *p = fopen("/proc/net/sockstat6", "r"); char l[256]; int v = -1; while (p && fgets(l, sizeof l, p)) if (!strncmp(l, "TCP6:", 5)) sscanf(l, "TCP6: inuse %d", &v); if (p) fclose(p); return v; }
static int t60;
static void show(const char *w) { printf("%-24s used %+d TCP inuse %+d orphan %+d alloc %+d TCP6 %+d\n", w, get("sockets:", 2) - u0, get("TCP:", 2) - i0, get("TCP:", 4) - o0, get("TCP:", 8) - a0, get6() - t60); }
int main(void) {
  setvbuf(stdout, 0, _IOLBF, 0);
  puts("case: sockstat tcp");
  u0 = get("sockets:", 2); i0 = get("TCP:", 2); o0 = get("TCP:", 4); a0 = get("TCP:", 8); t60 = get6();
  int l = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in a = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}}; bind(l, (void *)&a, sizeof a); listen(l, 8); socklen_t al = sizeof a; getsockname(l, (void *)&a, &al); show("listener");
  int c = socket(AF_INET, SOCK_STREAM, 0); connect(c, (void *)&a, sizeof a); usleep(100000); show("connected, not accepted");
  int c2 = socket(AF_INET, SOCK_STREAM, 0); connect(c2, (void *)&a, sizeof a); usleep(100000); show("two not accepted");
  int s = accept(l, 0, 0); show("one accepted");
  // The client's orphan goes to FIN_WAIT2 and so becomes a timewait one.
  if (write(c, "x", 1) != 1) puts("write failed");
  usleep(100000); close(c); usleep(100000); show("client closed (FIN_WAIT2)");
  close(s); usleep(100000); show("server closed (TIME_WAIT)");
  // An orphan in FIN_WAIT1: its data waits on a peer that doesn't read.
  { int c3 = socket(AF_INET, SOCK_STREAM, 0); connect(c3, (void *)&a, sizeof a); int s3 = accept(l, 0, 0); fcntl(c3, F_SETFL, O_NONBLOCK);
    static char big[65536]; long n = 0; for (int i = 0; i < 1000; i++) { long w = write(c3, big, sizeof big); if (w <= 0) break; n += w; }
    printf("filled %s\n", n > 0 ? "yes" : "no"); usleep(100000); show("full, not read");
    close(c3); usleep(200000); show("writer closed (FIN_WAIT1)");
    close(s3); usleep(200000); show("reader closed"); }
  // A connection reset while it waits to be accepted.
  { int c4 = socket(AF_INET, SOCK_STREAM, 0); connect(c4, (void *)&a, sizeof a); usleep(100000); struct linger lg = {1, 0}; setsockopt(c4, SOL_SOCKET, SO_LINGER, &lg, sizeof lg); close(c4); usleep(100000); show("reset in backlog"); }
  close(l); usleep(100000); show("listener closed");
  close(c2); usleep(200000); show("unaccepted client closed");
  // A dual-stack listener's child is a TCPv6 socket, from IPv4 too.
  { int l6 = socket(AF_INET6, SOCK_STREAM, 0); struct sockaddr_in6 a6 = {AF_INET6}; bind(l6, (void *)&a6, sizeof a6); listen(l6, 8); socklen_t l6l = sizeof a6; getsockname(l6, (void *)&a6, &l6l); show("v6 listener");
    struct sockaddr_in a4 = {AF_INET, a6.sin6_port, {htonl(INADDR_LOOPBACK)}}; int c5 = socket(AF_INET, SOCK_STREAM, 0); connect(c5, (void *)&a4, sizeof a4); usleep(100000); show("v4 client, not accepted");
    close(l6); close(c5); usleep(200000); show("v6 done"); }
  puts("TEST PASS sockstattcp"); return 0; }
