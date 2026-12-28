// NETLINK_SOCK_DIAG for TCP and UDP: dumps, lookups, filters, the old
// TCPDIAG_GETSOCK, SOCK_DESTROY; memory counts and window scales left out.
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
static void show(const char *w, void *req, int len) {
  int n = socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG); send(n, req, len, 0); printf("%s\n", w);
  char b[65536]; for (;;) { int len = recv(n, b, sizeof b, MSG_DONTWAIT); if (len <= 0) { flush(); if (len < 0 && errno == EAGAIN) printf(" (nothing more)\n"); else printf("recv %d %s\n", len, strerrorname_np(errno)); break; } int done = 0;
    for (struct nlmsghdr *h = (void *)b; NLMSG_OK(h, len); h = NLMSG_NEXT(h, len)) {
      if (h->nlmsg_type == NLMSG_DONE) { flush(); printf(" done len %u flags %x val %d\n", h->nlmsg_len, h->nlmsg_flags, *(int *)NLMSG_DATA(h)); done = 1; break; }
      if (h->nlmsg_type == NLMSG_ERROR) { flush(); printf(" error %d flags %x\n", *(int *)NLMSG_DATA(h), h->nlmsg_flags); done = 1; break; }
      struct inet_diag_msg *m = NLMSG_DATA(h); char s[64], d[64]; inet_ntop(m->idiag_family, m->id.idiag_src, s, 64); inet_ntop(m->idiag_family, m->id.idiag_dst, d, 64);
      int sp = ntohs(m->id.idiag_sport), dp = ntohs(m->id.idiag_dport); char sps[16], dps[16]; sprintf(sps, "%d", sp); sprintf(dps, "%d", dp);
      endmsg(); out("  type %d flags %x len %u fam %d st %d tm %d %s:%s %s:%s\n", h->nlmsg_type, h->nlmsg_flags, h->nlmsg_len, m->idiag_family, m->idiag_state, m->idiag_timer, s, sp >= 32768 ? "eph" : sps, d, dp >= 32768 ? "eph" : dps);
    }
    if (done) break; usleep(10000); }
  close(n); }
static struct inet_diag_msg last;
static void dump(const char *w, int fam, int proto, unsigned states, int ext) {
  int n = socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG); if (n < 0) { printf("socket %s\n", strerrorname_np(errno)); return; }
  struct { struct nlmsghdr h; struct inet_diag_req_v2 r; } q = {{sizeof q, SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, 7, 0}, {fam, proto, ext, 0, states}};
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
  setvbuf(stdout, 0, _IOLBF, 0); mods(); puts("case: sock_diag");
  int l = socket(AF_INET, SOCK_DGRAM, 0); struct ifreq r = {0}; strcpy(r.ifr_name, "lo"); ioctl(l, SIOCGIFFLAGS, &r); r.ifr_flags |= IFF_UP; ioctl(l, SIOCSIFFLAGS, &r); close(l);
  int one = 1;
  int ls = socket(AF_INET, SOCK_STREAM, 0); note(ls); setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, 4); struct sockaddr_in a = {AF_INET, htons(5000), {htonl(0x7f000001)}}; bind(ls, (void *)&a, sizeof a); listen(ls, 5);
  int c = socket(AF_INET, SOCK_STREAM, 0); note(c); connect(c, (void *)&a, sizeof a); int ac = accept(ls, 0, 0); note(ac); write(c, "hello", 5); usleep(50000);
  int u = socket(AF_INET, SOCK_DGRAM, 0); note(u); struct sockaddr_in ua = {AF_INET, htons(5001), {htonl(0x7f000001)}}; bind(u, (void *)&ua, sizeof ua);
  int l6 = socket(AF_INET6, SOCK_STREAM, 0); note(l6); struct sockaddr_in6 a6 = {AF_INET6, htons(5002)}; a6.sin6_addr = in6addr_loopback; bind(l6, (void *)&a6, sizeof a6); listen(l6, 5);
  dump("tcp4 all", AF_INET, IPPROTO_TCP, ~0u, 0);
  dump("tcp4 listen, all ext", AF_INET, IPPROTO_TCP, 1 << 10, 0xff);
  dump("tcp4 established, all ext", AF_INET, IPPROTO_TCP, 1 << 1, 0xff);
  dump("tcp6", AF_INET6, IPPROTO_TCP, ~0u, 0);
  dump("udp4", AF_INET, IPPROTO_UDP, ~0u, 0);
  dump("bad family", 99, IPPROTO_TCP, ~0u, 0);
  struct rq { struct nlmsghdr h; struct inet_diag_req_v2 r; unsigned char a[256]; } q;
#define REQ(fam, pr, flags) memset(&q, 0, sizeof q); q.h = (struct nlmsghdr){sizeof(struct nlmsghdr) + sizeof(struct inet_diag_req_v2), SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | (flags), 9, 0}; q.r.sdiag_family = fam; q.r.sdiag_protocol = pr; q.r.idiag_states = ~0u
  REQ(AF_INET, 132, NLM_F_DUMP); show("sctp dump", &q, q.h.nlmsg_len);
  REQ(AF_INET, 132, 0); show("sctp lookup", &q, q.h.nlmsg_len);
  REQ(AF_INET, IPPROTO_TCP, NLM_F_DUMP); q.h.nlmsg_len = 16 + 40; show("short v2", &q, q.h.nlmsg_len);
  REQ(AF_INET, IPPROTO_TCP, NLM_F_DUMP); q.h.nlmsg_len = 16 + 1; show("one byte", &q, 20);
  REQ(AF_INET, IPPROTO_TCP, NLM_F_DUMP); q.h.nlmsg_type = 19; show("type 19", &q, q.h.nlmsg_len);
  REQ(AF_INET, IPPROTO_TCP, NLM_F_DUMP); q.h.nlmsg_type = 17; show("type 17", &q, q.h.nlmsg_len);
  REQ(AF_INET, IPPROTO_TCP, NLM_F_DUMP); q.r.id.idiag_sport = htons(5000); show("sport 5000", &q, q.h.nlmsg_len);
  REQ(AF_INET, IPPROTO_TCP, NLM_F_DUMP); q.r.id.idiag_dport = htons(5000); show("dport 5000", &q, q.h.nlmsg_len);
  REQ(AF_INET, IPPROTO_TCP, NLM_F_DUMP); q.r.idiag_states = 1 << 10; q.r.id.idiag_dport = htons(1); show("listen, dport 1", &q, q.h.nlmsg_len);
  REQ(AF_INET, IPPROTO_UDP, 0); q.r.id.idiag_dport = htons(5001); q.r.id.idiag_dst[0] = htonl(0x7f000001); q.r.id.idiag_cookie[0] = q.r.id.idiag_cookie[1] = ~0u; show("udp lookup", &q, q.h.nlmsg_len);
  REQ(AF_INET, IPPROTO_UDP, 0); q.r.id.idiag_dport = htons(5001); q.r.id.idiag_dst[0] = htonl(0x7f000001); q.r.id.idiag_cookie[0] = 1; show("udp lookup, bad cookie", &q, q.h.nlmsg_len);
  REQ(AF_INET, IPPROTO_TCP, NLM_F_ACK); q.r.id.idiag_sport = htons(5000); q.r.id.idiag_src[0] = htonl(0x7f000001); q.r.id.idiag_cookie[0] = q.r.id.idiag_cookie[1] = ~0u; show("tcp lookup listener, ack", &q, q.h.nlmsg_len);
  REQ(AF_INET, IPPROTO_TCP, 0); q.r.id.idiag_sport = htons(5000); q.r.id.idiag_src[0] = htonl(0x7f000001); q.r.id.idiag_cookie[0] = 5; show("tcp lookup, bad cookie", &q, q.h.nlmsg_len);
  REQ(AF_INET, IPPROTO_TCP, 0); q.r.id.idiag_sport = htons(5999); q.r.id.idiag_src[0] = htonl(0x7f000001); q.r.id.idiag_cookie[0] = q.r.id.idiag_cookie[1] = ~0u; show("tcp lookup, none", &q, q.h.nlmsg_len);
  REQ(AF_INET, IPPROTO_TCP, 0); q.h.nlmsg_type = SOCK_DESTROY; q.r.id.idiag_sport = htons(5000); q.r.id.idiag_src[0] = htonl(0x7f000001); q.r.id.idiag_cookie[0] = q.r.id.idiag_cookie[1] = ~0u; show("destroy the listener", &q, q.h.nlmsg_len);
  /* bytecode: sport == 5000 (S_EQ then port) */
  { REQ(AF_INET, IPPROTO_TCP, NLM_F_DUMP); unsigned char bc[] = {11, 8, 12, 0, 0, 0, 0x88, 0x13}; struct rtattr *a = (void *)q.a; a->rta_type = INET_DIAG_REQ_BYTECODE; a->rta_len = RTA_LENGTH(sizeof bc); memcpy(RTA_DATA(a), bc, sizeof bc); q.h.nlmsg_len += RTA_SPACE(sizeof bc); show("bytecode sport == 5000", &q, q.h.nlmsg_len); }
  { REQ(AF_INET, IPPROTO_TCP, NLM_F_DUMP); unsigned char bc[] = {4, 8, 12, 0, 0, 0, 0x88, 0x13}; struct rtattr *a = (void *)q.a; a->rta_type = INET_DIAG_REQ_BYTECODE; a->rta_len = RTA_LENGTH(sizeof bc); memcpy(RTA_DATA(a), bc, sizeof bc); q.h.nlmsg_len += RTA_SPACE(sizeof bc); show("bytecode dport >= 5000", &q, q.h.nlmsg_len); }
  { REQ(AF_INET, IPPROTO_TCP, NLM_F_DUMP); unsigned char bc[] = {7, 16, 20, 0, AF_INET, 8, 0, 0, 0xff, 0xff, 0xff, 0xff, 127, 0, 0, 0}; struct rtattr *a = (void *)q.a; a->rta_type = INET_DIAG_REQ_BYTECODE; a->rta_len = RTA_LENGTH(sizeof bc); memcpy(RTA_DATA(a), bc, sizeof bc); q.h.nlmsg_len += RTA_SPACE(sizeof bc); show("bytecode src 127/8", &q, q.h.nlmsg_len); }
  { REQ(AF_INET, IPPROTO_TCP, NLM_F_DUMP); unsigned char bc[] = {6, 4, 8, 0}; struct rtattr *a = (void *)q.a; a->rta_type = INET_DIAG_REQ_BYTECODE; a->rta_len = RTA_LENGTH(sizeof bc); memcpy(RTA_DATA(a), bc, sizeof bc); q.h.nlmsg_len += RTA_SPACE(sizeof bc); show("bytecode autobound", &q, q.h.nlmsg_len); }
  { REQ(AF_INET, IPPROTO_TCP, NLM_F_DUMP); unsigned char bc[] = {99, 4, 8, 0}; struct rtattr *a = (void *)q.a; a->rta_type = INET_DIAG_REQ_BYTECODE; a->rta_len = RTA_LENGTH(sizeof bc); memcpy(RTA_DATA(a), bc, sizeof bc); q.h.nlmsg_len += RTA_SPACE(sizeof bc); show("bytecode bad op", &q, q.h.nlmsg_len); }
  { REQ(AF_INET, IPPROTO_TCP, NLM_F_DUMP); unsigned char bc[] = {11, 4, 8, 0}; struct rtattr *a = (void *)q.a; a->rta_type = INET_DIAG_REQ_BYTECODE; a->rta_len = RTA_LENGTH(sizeof bc); memcpy(RTA_DATA(a), bc, sizeof bc); q.h.nlmsg_len += RTA_SPACE(sizeof bc); show("bytecode short port op", &q, q.h.nlmsg_len); }
  { REQ(AF_INET, IPPROTO_TCP, NLM_F_DUMP); unsigned v = 17; struct rtattr *a = (void *)q.a; a->rta_type = INET_DIAG_REQ_PROTOCOL; a->rta_len = RTA_LENGTH(4); memcpy(RTA_DATA(a), &v, 4); q.h.nlmsg_len += RTA_SPACE(4); show("protocol attr udp", &q, q.h.nlmsg_len); }
  { REQ(AF_INET, IPPROTO_TCP, NLM_F_DUMP); unsigned short v = 17; struct rtattr *a = (void *)q.a; a->rta_type = INET_DIAG_REQ_PROTOCOL; a->rta_len = RTA_LENGTH(2); memcpy(RTA_DATA(a), &v, 2); q.h.nlmsg_len += RTA_SPACE(2); show("protocol attr, 2 bytes", &q, q.h.nlmsg_len); }
  { struct { struct nlmsghdr h; struct inet_diag_req r; } o; memset(&o, 0, sizeof o); o.h = (struct nlmsghdr){sizeof o, TCPDIAG_GETSOCK, NLM_F_REQUEST | NLM_F_DUMP, 3, 0}; o.r.idiag_family = AF_INET; o.r.idiag_states = 1 << 10; show("old TCPDIAG_GETSOCK listeners", &o, sizeof o); o.h.nlmsg_type = DCCPDIAG_GETSOCK; show("old DCCPDIAG_GETSOCK", &o, sizeof o); o.h.nlmsg_flags = NLM_F_REQUEST; show("old DCCPDIAG_GETSOCK lookup", &o, sizeof o); o.h.nlmsg_type = TCPDIAG_GETSOCK; o.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP; o.h.nlmsg_len = 16 + 56; show("old, short", &o, 16 + 56); }
  { int b = socket(AF_INET, SOCK_STREAM, 0); note(b); struct sockaddr_in x = {AF_INET, htons(5003), {htonl(0x7f000001)}}; bind(b, (void *)&x, sizeof x); REQ(AF_INET, IPPROTO_TCP, NLM_F_DUMP); q.r.idiag_states = 1 << 13; show("bound only", &q, q.h.nlmsg_len); dump("bound only, attrs", AF_INET, IPPROTO_TCP, 1 << 13, 0xff); }
  { int l2 = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in x = {AF_INET, htons(5004), {htonl(0x7f000001)}}; bind(l2, (void *)&x, sizeof x); listen(l2, 5); int c2 = socket(AF_INET, SOCK_STREAM, 0); connect(c2, (void *)&x, sizeof x); int a2 = accept(l2, 0, 0); close(l2); struct sockaddr_in me; socklen_t ml = sizeof me; getsockname(c2, (void *)&me, &ml);
    REQ(AF_INET, IPPROTO_TCP, NLM_F_ACK); q.h.nlmsg_type = SOCK_DESTROY; q.r.id.idiag_sport = me.sin_port; q.r.id.idiag_dport = htons(5004); q.r.id.idiag_src[0] = q.r.id.idiag_dst[0] = htonl(0x7f000001); q.r.id.idiag_cookie[0] = q.r.id.idiag_cookie[1] = ~0u; show("destroy a connection, ack", &q, q.h.nlmsg_len); usleep(50000);
    int e = 0; socklen_t el = sizeof e; getsockopt(c2, SOL_SOCKET, SO_ERROR, &e, &el); char b; errno = 0; ssize_t r = recv(c2, &b, 1, MSG_DONTWAIT); int re = errno; errno = 0; ssize_t w = send(c2, "x", 1, MSG_NOSIGNAL); int we = errno;
    printf("destroyed: error %s, recv %zd %s, send %zd %s\n", strerrorname_np(e), r, r < 0 ? strerrorname_np(re) : "", w, w < 0 ? strerrorname_np(we) : "");
    errno = 0; r = recv(a2, &b, 1, MSG_DONTWAIT); printf("its peer: recv %zd %s\n", r, r < 0 ? strerrorname_np(errno) : "");
    struct pollfd pf = {c2, POLLIN | POLLOUT}; poll(&pf, 1, 0); printf("poll %x\n", pf.revents);
    REQ(AF_INET, IPPROTO_TCP, 0); q.h.nlmsg_type = SOCK_DESTROY; q.r.id.idiag_sport = me.sin_port; q.r.id.idiag_dport = htons(5004); q.r.id.idiag_src[0] = q.r.id.idiag_dst[0] = htonl(0x7f000001); q.r.id.idiag_cookie[0] = q.r.id.idiag_cookie[1] = ~0u; show("destroy it again", &q, q.h.nlmsg_len);
    close(c2); close(a2); }
  { close(c); usleep(100000); REQ(AF_INET, IPPROTO_TCP, NLM_F_DUMP); q.r.idiag_states = ~0u & ~(1 << 10); show("after the client closed", &q, q.h.nlmsg_len); }
  puts("TEST PASS sockdiag"); return 0; }
