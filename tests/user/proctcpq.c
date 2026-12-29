// /proc/net/tcp and tcp6 list connections waiting to be accepted, with
// inode 0, as Linux; and sock_diag dumps them.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <linux/inet_diag.h>
static unsigned short lport, cport, l6port, c6port;
static unsigned long inos[16]; static int nino;
static void note(int fd) { struct stat st; fstat(fd, &st); inos[nino++] = st.st_ino; }
static const char *who(unsigned long ino) { static char b[8][16]; static int k; k = (k + 1) % 8; if (!ino) return "0"; for (int i = 0; i < nino; i++) if (inos[i] == ino) { snprintf(b[k], 16, "#%d", i + 1); return b[k]; } return "?"; }
static const char *port(unsigned p) { static char b[8][16]; static int k; k = (k + 1) % 8; if (p == lport) return "L"; if (p == l6port) return "L6"; if (p == cport) return "C"; if (p == c6port) return "C6"; if (!p) return "0"; return "eph"; }
static char *rows[32]; static int nr;
static int cmp(const void *a, const void *b) { return strcmp(*(char **)a, *(char **)b); }
static void dump(const char *f) {
  printf("%s\n", f); FILE *p = fopen(f, "r"); char l[512]; fgets(l, sizeof l, p); nr = 0;
  while (fgets(l, sizeof l, p)) { char la[64], ra[64]; unsigned st, uid; unsigned long ino; if (sscanf(l, "%*d: %63s %63s %x %*s %*s %*s %u %*d %lu", la, ra, &st, &uid, &ino) != 5) continue;
    char *c1 = strrchr(la, ':'), *c2 = strrchr(ra, ':'); unsigned p1 = strtoul(c1 + 1, 0, 16), p2 = strtoul(c2 + 1, 0, 16); *c1 = *c2 = 0;
    if (strcmp(port(p1), "eph") && strcmp(port(p1), "0") || strcmp(port(p2), "eph") && strcmp(port(p2), "0")) { char *r; if (asprintf(&r, " %s:%s %s:%s st %02X uid %u ino %s\n", la, port(p1), ra, port(p2), st, uid, who(ino)) > 0) rows[nr++] = r; } }
  fclose(p); qsort(rows, nr, sizeof *rows, cmp); for (int i = 0; i < nr; i++) { fputs(rows[i], stdout); free(rows[i]); } }
static void diag(int fam) {
  printf("sock_diag family %d\n", fam);
  int n = socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG);
  struct { struct nlmsghdr h; struct inet_diag_req_v2 r; } q = {{sizeof q, SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, 1, 0}, {fam, IPPROTO_TCP, 0, 0, ~0u}};
  send(n, &q, sizeof q, 0); char b[65536]; nr = 0;
  for (int done = 0; !done;) { int l = recv(n, b, sizeof b, 0); if (l <= 0) break;
    for (struct nlmsghdr *h = (void *)b; NLMSG_OK(h, l); h = NLMSG_NEXT(h, l)) { if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) { done = 1; break; }
      struct inet_diag_msg *m = NLMSG_DATA(h); unsigned sp = ntohs(m->id.idiag_sport), dp = ntohs(m->id.idiag_dport);
      if (!strcmp(port(sp), "eph") && !strcmp(port(dp), "eph")) continue; if (!strcmp(port(sp), "0") && !strcmp(port(dp), "0")) continue;
      char *r; if (asprintf(&r, " state %d %s -> %s uid %u ino %s\n", m->idiag_state, port(sp), port(dp), m->idiag_uid, who(m->idiag_inode)) > 0) rows[nr++] = r; } }
  close(n); qsort(rows, nr, sizeof *rows, cmp); for (int i = 0; i < nr; i++) { fputs(rows[i], stdout); free(rows[i]); } }
int main(void) {
  setvbuf(stdout, 0, _IOLBF, 0);
  { const char *m[] = {"/mods/inet_diag.ko", "/mods/tcp_diag.ko"}; for (int i = 0; i < 2; i++) { int fd = open(m[i], O_RDONLY); if (fd >= 0) { syscall(SYS_finit_module, fd, "", 0); close(fd); } } }
  puts("case: unaccepted in /proc/net/tcp");
  int l = socket(AF_INET, SOCK_STREAM, 0); note(l); struct sockaddr_in a = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}}; bind(l, (void *)&a, sizeof a); listen(l, 8); socklen_t al = sizeof a; getsockname(l, (void *)&a, &al); lport = ntohs(a.sin_port);
  int c = socket(AF_INET, SOCK_STREAM, 0); note(c); connect(c, (void *)&a, sizeof a); struct sockaddr_in ca; socklen_t cl = sizeof ca; getsockname(c, (void *)&ca, &cl); cport = ntohs(ca.sin_port);
  int l6 = socket(AF_INET6, SOCK_STREAM, 0); note(l6); struct sockaddr_in6 a6 = {AF_INET6}; a6.sin6_addr = in6addr_loopback; bind(l6, (void *)&a6, sizeof a6); listen(l6, 8); socklen_t a6l = sizeof a6; getsockname(l6, (void *)&a6, &a6l); l6port = ntohs(a6.sin6_port);
  int c6 = socket(AF_INET6, SOCK_STREAM, 0); note(c6); connect(c6, (void *)&a6, sizeof a6); struct sockaddr_in6 c6a; socklen_t c6l = sizeof c6a; getsockname(c6, (void *)&c6a, &c6l); c6port = ntohs(c6a.sin6_port);
  usleep(100000);
  dump("/proc/net/tcp"); dump("/proc/net/tcp6"); diag(AF_INET); diag(AF_INET6);
  int s = accept(l, 0, 0); note(s); int s6 = accept(l6, 0, 0); note(s6); puts("accepted"); dump("/proc/net/tcp"); dump("/proc/net/tcp6");
  close(s); close(s6); close(c); close(c6); close(l); close(l6);
  puts("TEST PASS proctcpq"); return 0; }
