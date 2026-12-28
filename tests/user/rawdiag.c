// NETLINK_SOCK_DIAG for raw sockets (raw_diag): dumps, lookups and destroy.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <linux/inet_diag.h>
#include <fcntl.h>
#include <linux/sockios.h>
#include <poll.h>
#include <stdlib.h>
#include <stdarg.h>
#include <sys/syscall.h>
static void mods(void) { const char *m[] = {"inet_diag", "tcp_diag", "udp_diag", "raw_diag", "unix_diag", "netlink_diag", "af_packet_diag"}; for (int i = 0; i < 7; i++) { char p[64]; sprintf(p, "/mods/%s.ko", m[i]); int f = open(p, O_RDONLY); if (f < 0) continue; if (syscall(SYS_finit_module, f, "", 0)) printf("M %s: %s\n", m[i], strerrorname_np(errno)); close(f); } }
static unsigned long inos[64]; static int nino;
static char *lines[256]; static int nl; static char cur[4096]; static int curn;
static void out(const char *f, ...) { va_list a; va_start(a, f); curn += vsnprintf(cur + curn, sizeof cur - curn, f, a); va_end(a); }
static void endmsg(void) { if (curn) lines[nl++] = strdup(cur); curn = 0; cur[0] = 0; }
static int cmp(const void *a, const void *b) { return strcmp(*(char **)a, *(char **)b); }
static void flush(void) { endmsg(); qsort(lines, nl, sizeof *lines, cmp); for (int i = 0; i < nl; i++) { fputs(lines[i], stdout); free(lines[i]); } nl = 0; }
static int known(unsigned i) { for (int k = 0; k < nino; k++) if (inos[k] == i) return k; return -1; }
static void note(int fd) { struct stat s; fstat(fd, &s); inos[nino++] = s.st_ino; }
static int nlfd;
static struct inet_diag_msg last;
static void show(const char *w, void *req, int len) {
  int n = socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG); send(n, req, len, 0); printf("%s\n", w);
  char b[65536]; for (;;) { int len = recv(n, b, sizeof b, MSG_DONTWAIT); if (len <= 0) { flush(); if (len < 0 && errno == EAGAIN) printf(" (nothing more)\n"); else printf("recv %d %s\n", len, strerrorname_np(errno)); break; } int done = 0;
    for (struct nlmsghdr *h = (void *)b; NLMSG_OK(h, len); h = NLMSG_NEXT(h, len)) {
      if (h->nlmsg_type == NLMSG_DONE) { flush(); printf(" done len %u flags %x val %d\n", h->nlmsg_len, h->nlmsg_flags, *(int *)NLMSG_DATA(h)); done = 1; break; }
      if (h->nlmsg_type == NLMSG_ERROR) { flush(); printf(" error %d flags %x\n", *(int *)NLMSG_DATA(h), h->nlmsg_flags); done = 1; break; }
      struct inet_diag_msg *m = NLMSG_DATA(h); last = *m; char s[64], d[64]; inet_ntop(m->idiag_family, m->id.idiag_src, s, 64); inet_ntop(m->idiag_family, m->id.idiag_dst, d, 64);
      int sp = ntohs(m->id.idiag_sport), dp = ntohs(m->id.idiag_dport); char sps[16], dps[16]; sprintf(sps, "%d", sp); sprintf(dps, "%d", dp);
      endmsg(); out("  type %d flags %x len %u fam %d st %d tm %d %s:%s %s:%s\n", h->nlmsg_type, h->nlmsg_flags, h->nlmsg_len, m->idiag_family, m->idiag_state, m->idiag_timer, s, sp >= 32768 ? "eph" : sps, d, dp >= 32768 ? "eph" : dps);
    }
    if (done) break; usleep(10000); }
  close(n); }
/* How many TCP sockets of AF_INET are in `states`. */
static int count(unsigned states) {
  struct { struct nlmsghdr h; struct inet_diag_req_v2 r; } q = {{sizeof q, SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, 1, 0}, {AF_INET, IPPROTO_TCP, 0, 0, states}};
  int n = socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG), k = 0; send(n, &q, sizeof q, 0);
  char b[65536]; for (;;) { int len = recv(n, b, sizeof b, 0); if (len <= 0) break; int done = 0;
    for (struct nlmsghdr *h = (void *)b; NLMSG_OK(h, len); h = NLMSG_NEXT(h, len)) { if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) { done = 1; break; } k++; }
    if (done) break; }
  close(n); return k; }
/* Until `cond`, a second at most. */
#define UNTIL(cond) for (int i_ = 0; i_ < 200 && !(cond); i_++) usleep(10000)
static int rawp;
static void dump(const char *w, int fam, int proto, unsigned states, int ext) {
  int n = socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG); if (n < 0) { printf("socket %s\n", strerrorname_np(errno)); return; }
  struct { struct nlmsghdr h; struct inet_diag_req_v2 r; } q = {{sizeof q, SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, 7, 0}, {fam, proto, ext, rawp, states}};
  send(n, &q, sizeof q, 0); printf("%s\n", w);
  char b[65536]; for (;;) { int len = recv(n, b, sizeof b, 0); if (len <= 0) { flush(); printf("recv %d %s\n", len, strerrorname_np(errno)); break; } int done = 0;
    for (struct nlmsghdr *h = (void *)b; NLMSG_OK(h, len); h = NLMSG_NEXT(h, len)) {
      if (h->nlmsg_type == NLMSG_DONE) { flush(); printf(" done len %u flags %x val %d\n", h->nlmsg_len, h->nlmsg_flags, *(int *)NLMSG_DATA(h)); done = 1; break; }
      if (h->nlmsg_type == NLMSG_ERROR) { flush(); printf(" error %d\n", *(int *)NLMSG_DATA(h)); done = 1; break; }
      struct inet_diag_msg *m = NLMSG_DATA(h); char s[64], d[64]; inet_ntop(m->idiag_family, m->id.idiag_src, s, 64); inet_ntop(m->idiag_family, m->id.idiag_dst, d, 64);
      int k = known(m->idiag_inode); int sp = ntohs(m->id.idiag_sport), dp = ntohs(m->id.idiag_dport); char sps[16], dps[16], ks[16]; sprintf(sps, "%d", sp); sprintf(dps, "%d", dp); sprintf(ks, "#%d", k);
      endmsg(); out("  type %d flags %x len %u fam %d st %d tm %d re %d %s:%s %s:%s if %u cookie %s exp %s rq %u wq %u uid %u ino %s\n", h->nlmsg_type, h->nlmsg_flags, h->nlmsg_len, m->idiag_family, m->idiag_state, m->idiag_timer, m->idiag_retrans, s, sp >= 32768 ? "eph" : sps, d, dp >= 32768 ? "eph" : dps, m->id.idiag_if, (m->id.idiag_cookie[0] | m->id.idiag_cookie[1]) ? "set" : "0", m->idiag_expires ? "set" : "0", m->idiag_rqueue, m->idiag_wqueue, m->idiag_uid, k >= 0 ? ks : m->idiag_inode ? "other" : "0");
      struct rtattr *a = (void *)(m + 1); int al = h->nlmsg_len - NLMSG_LENGTH(sizeof *m);
      for (; RTA_OK(a, al); a = RTA_NEXT(a, al)) { int pl = RTA_PAYLOAD(a); unsigned char *p = RTA_DATA(a); out("    attr %d len %d:", a->rta_type, pl); if (a->rta_type == INET_DIAG_INFO) { out(" state %d ca %d retr %d probes %d backoff %d opts %d", p[0], p[1], p[2], p[3], p[4], p[5]); } else if (a->rta_type == INET_DIAG_CONG) out(" %.*s", pl, p); else if (a->rta_type == INET_DIAG_MEMINFO || a->rta_type == INET_DIAG_SKMEMINFO) out(" (memory)"); else for (int i = 0; i < pl && i < 40; i++) out(" %02x", p[i]); out("\n"); }
    }
    if (done) break; }
  close(n); }
int main(void) {
  setvbuf(stdout, 0, _IOLBF, 0); mods(); puts("case: raw_diag");
  int l = socket(AF_INET, SOCK_DGRAM, 0); struct ifreq r = {0}; strcpy(r.ifr_name, "lo"); ioctl(l, SIOCGIFFLAGS, &r); r.ifr_flags |= IFF_UP; ioctl(l, SIOCSIFFLAGS, &r); close(l);
  int r1 = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP); note(r1);
  int r2 = socket(AF_INET, SOCK_RAW, IPPROTO_RAW); note(r2);
  int r3 = socket(AF_INET, SOCK_RAW, 253); note(r3); struct sockaddr_in a = {AF_INET, 0, {htonl(0x7f000001)}}; bind(r3, (void *)&a, sizeof a); struct sockaddr_in b = {AF_INET, 0, {htonl(0x7f000002)}}; connect(r3, (void *)&b, sizeof b);
  int r4 = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6); note(r4);
  int r5 = socket(AF_INET6, SOCK_RAW, 253); note(r5); int one = 1; setsockopt(r5, IPPROTO_IPV6, IPV6_V6ONLY, &one, 4);
  int r6 = socket(AF_INET6, SOCK_RAW, IPPROTO_RAW); note(r6);
  int pg = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP); note(pg);
  rawp = 0; dump("raw4, all protocols", AF_INET, IPPROTO_RAW, ~0u, 0);
  rawp = IPPROTO_ICMP; dump("raw4, icmp", AF_INET, IPPROTO_RAW, ~0u, 0);
  rawp = 253; dump("raw4, 253, all ext", AF_INET, IPPROTO_RAW, ~0u, 0xff);
  rawp = 0; dump("raw6", AF_INET6, IPPROTO_RAW, ~0u, 0xff);
  rawp = 0; dump("raw4, established only", AF_INET, IPPROTO_RAW, 1 << 1, 0);
  rawp = 0; dump("ping (icmp protocol)", AF_INET, IPPROTO_ICMP, ~0u, 0);
  struct rq { struct nlmsghdr h; struct inet_diag_req_v2 r; unsigned char a[64]; } q;
#define REQ(fam, flags) memset(&q, 0, sizeof q); q.h = (struct nlmsghdr){sizeof(struct nlmsghdr) + sizeof(struct inet_diag_req_v2), SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | (flags), 9, 0}; q.r.sdiag_family = fam; q.r.sdiag_protocol = IPPROTO_RAW; q.r.idiag_states = ~0u
  REQ(AF_INET, 0); q.r.pad = 253; q.r.id.idiag_src[0] = htonl(0x7f000001); q.r.id.idiag_dst[0] = htonl(0x7f000002); q.r.id.idiag_cookie[0] = q.r.id.idiag_cookie[1] = ~0u; show("lookup of 253", &q, q.h.nlmsg_len);
  REQ(AF_INET, 0); q.r.pad = 253; q.r.id.idiag_src[0] = htonl(0x7f000001); q.r.id.idiag_cookie[0] = q.r.id.idiag_cookie[1] = ~0u; show("lookup of 253, no dst", &q, q.h.nlmsg_len);
  REQ(AF_INET, 0); q.r.pad = 1; q.r.id.idiag_cookie[0] = q.r.id.idiag_cookie[1] = ~0u; show("lookup of icmp, any", &q, q.h.nlmsg_len);
  REQ(AF_INET, 0); q.r.pad = 254; q.r.id.idiag_cookie[0] = q.r.id.idiag_cookie[1] = ~0u; show("lookup of none", &q, q.h.nlmsg_len);
  REQ(AF_INET, 0); q.r.pad = 253; q.r.id.idiag_src[0] = htonl(0x7f000001); q.r.id.idiag_dst[0] = htonl(0x7f000002); q.r.id.idiag_cookie[0] = 5; show("lookup, bad cookie", &q, q.h.nlmsg_len);
  REQ(AF_INET, NLM_F_ACK); q.h.nlmsg_type = SOCK_DESTROY; q.r.pad = 253; q.r.id.idiag_src[0] = htonl(0x7f000001); q.r.id.idiag_dst[0] = htonl(0x7f000002); q.r.id.idiag_cookie[0] = q.r.id.idiag_cookie[1] = ~0u; show("destroy 253", &q, q.h.nlmsg_len);
  { int e = 0; socklen_t el = sizeof e; getsockopt(r3, SOL_SOCKET, SO_ERROR, &e, &el); char c; errno = 0; ssize_t n = recv(r3, &c, 1, MSG_DONTWAIT); int re = errno; errno = 0; ssize_t w = send(r3, "x", 1, 0); printf("destroyed: error %s, recv %zd %s, send %zd %s\n", strerrorname_np(e), n, n < 0 ? strerrorname_np(re) : "", w, w < 0 ? strerrorname_np(errno) : ""); }
  rawp = 253; dump("raw4, 253 after", AF_INET, IPPROTO_RAW, ~0u, 0);
  { unsigned v = 255; REQ(AF_INET, NLM_F_DUMP); q.r.sdiag_protocol = 6; struct rtattr *at = (void *)q.a; at->rta_type = INET_DIAG_REQ_PROTOCOL; at->rta_len = RTA_LENGTH(4); memcpy(RTA_DATA(at), &v, 4); q.h.nlmsg_len += RTA_SPACE(4); show("protocol attr raw", &q, q.h.nlmsg_len); }
  { struct sockaddr_in n; socklen_t nl = sizeof n; getsockname(r3, (void *)&n, &nl); printf("destroyed one's name: %s\n", inet_ntoa(n.sin_addr)); }
  { /* A disconnect takes a raw socket out of the table for good, as SOCK_DESTROY. */
    int a1 = socket(AF_INET, SOCK_RAW, 254); note(a1); struct sockaddr_in me = {AF_INET, 0, {htonl(0x7f000001)}}; bind(a1, (void *)&me, sizeof me); connect(a1, (void *)&b, sizeof b);
    int a2 = socket(AF_INET, SOCK_RAW, 254); struct sockaddr_in to = {AF_INET, htons(7), {htonl(0x7f000001)}}; connect(a2, (void *)&to, sizeof to); note(a2);
    rawp = 0; dump("254s", AF_INET, IPPROTO_RAW, ~0u, 0);
    { struct sockaddr_in lo1 = {AF_INET, 0, {htonl(0x7f000001)}}; int a3 = socket(AF_INET, SOCK_RAW, 254); struct sockaddr_in src2 = {AF_INET, 0, {htonl(0x7f000002)}}; bind(a3, (void *)&src2, sizeof src2); sendto(a3, "early", 5, 0, (void *)&lo1, sizeof lo1); close(a3); usleep(50000); }
    struct sockaddr un = {AF_UNSPEC}; connect(a1, &un, sizeof un);
    { char e[64]; errno = 0; ssize_t k0 = recv(a1, e, sizeof e, MSG_DONTWAIT); printf("what came before: %zd %s\n", k0, k0 < 0 ? strerrorname_np(errno) : ""); } struct sockaddr_in n; socklen_t nl = sizeof n; getsockname(a1, (void *)&n, &nl); printf("after a disconnect: name %s\n", inet_ntoa(n.sin_addr));
    struct sockaddr_in lo = {AF_INET, 0, {htonl(0x7f000001)}}; sendto(a2, "hi", 2, 0, (void *)&lo, sizeof lo); usleep(50000); char c[64]; errno = 0; ssize_t k = recv(a1, c, sizeof c, MSG_DONTWAIT); printf("it receives: %zd %s\n", k, k < 0 ? strerrorname_np(errno) : "");
    while (recv(a2, c, sizeof c, MSG_DONTWAIT) > 0) {}
    dump("254s after", AF_INET, IPPROTO_RAW, ~0u, 0); close(a1); close(a2); }
  puts("TEST PASS rawdiag"); return 0; }
