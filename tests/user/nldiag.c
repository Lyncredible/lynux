// NETLINK_SOCK_DIAG for AF_NETLINK (netlink_diag): dumps of bound sockets
// and unbound group members, with MEMINFO, GROUPS and FLAGS.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <linux/netlink_diag.h>
static unsigned long inos[64]; static int nino;
static void note(int fd) { struct stat st; fstat(fd, &st); inos[nino++] = st.st_ino; }
static int ino_id(unsigned long i) { for (int k = 0; k < nino; k++) if (inos[k] == i) return k + 1; return -1; }
static char *lines[256]; static int nl; static char cur[8192]; static int curn;
static void out(const char *f, ...) { __builtin_va_list a; __builtin_va_start(a, f); curn += vsnprintf(cur + curn, sizeof cur - curn, f, a); __builtin_va_end(a); }
static void endmsg(void) { if (curn) lines[nl++] = strdup(cur); curn = 0; cur[0] = 0; }
static int cmp(const void *a, const void *b) { return strcmp(*(char **)a, *(char **)b); }
static void flush(void) { endmsg(); qsort(lines, nl, sizeof *lines, cmp); for (int i = 0; i < nl; i++) { fputs(lines[i], stdout); free(lines[i]); } nl = 0; }
static const char *port(unsigned p) { static char b[4][16]; static int k; k = (k + 1) % 4; if (p == 0) return "0"; if (p == (unsigned)getpid()) return "pid"; if ((int)p < 0) return "auto"; snprintf(b[k], 16, "%u", p); return b[k]; }
static void show(const char *w, void *req, int len) {
  int n = socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG); struct stat st; fstat(n, &st); unsigned long self = st.st_ino;
  send(n, req, len, 0); printf("%s\n", w);
  char b[65536]; for (;;) { int l = recv(n, b, sizeof b, MSG_DONTWAIT); if (l <= 0) { flush(); if (l < 0 && errno == EAGAIN) puts(" (nothing more)"); else printf(" recv %d\n", l); break; } int done = 0;
    for (struct nlmsghdr *h = (void *)b; NLMSG_OK(h, l); h = NLMSG_NEXT(h, l)) {
      if (h->nlmsg_type == NLMSG_DONE) { flush(); printf(" done len %u flags %x val %d\n", h->nlmsg_len, h->nlmsg_flags, *(int *)NLMSG_DATA(h)); done = 1; break; }
      if (h->nlmsg_type == NLMSG_ERROR) { flush(); printf(" error %d flags %x\n", *(int *)NLMSG_DATA(h), h->nlmsg_flags); done = 1; break; }
      struct netlink_diag_msg *m = NLMSG_DATA(h); char who[16];
      if (m->ndiag_ino == self) strcpy(who, "self"); else { int id = ino_id(m->ndiag_ino); if (id > 0) snprintf(who, 16, "#%d", id); else if (m->ndiag_portid == 0 && m->ndiag_ino) strcpy(who, "kernel"); else continue; }
      if (m->ndiag_protocol != NETLINK_ROUTE && m->ndiag_protocol != NETLINK_SOCK_DIAG) continue;
      endmsg(); out("  type %d flags %x len %u fam %d ty %d proto %d state %d port %s dport %s dgroup %u %s cookie %s\n", h->nlmsg_type, h->nlmsg_flags, h->nlmsg_len, m->ndiag_family, m->ndiag_type, m->ndiag_protocol, m->ndiag_state, port(m->ndiag_portid), port(m->ndiag_dst_portid), m->ndiag_dst_group, who, (m->ndiag_cookie[0] || m->ndiag_cookie[1]) ? "set" : "0");
      int al = h->nlmsg_len - NLMSG_LENGTH(sizeof *m);
      for (struct nlattr *a = (void *)(m + 1); al >= (int)sizeof *a && a->nla_len >= sizeof *a && a->nla_len <= al; al -= NLA_ALIGN(a->nla_len), a = (void *)((char *)a + NLA_ALIGN(a->nla_len))) {
        unsigned char *p = (void *)(a + 1); int pl = a->nla_len - sizeof *a; unsigned *u = (void *)p;
        out("    attr %d len %d:", a->nla_type, pl);
        if (a->nla_type == NETLINK_DIAG_MEMINFO) out(" (memory)");
        else for (int i = 0; i < pl / 4 && i < 16; i++) out(" %x", u[i]);
        out("\n");
      }
    }
    if (done) break;
    usleep(10000); }
  close(n); }
int main(void) {
  setvbuf(stdout, 0, _IOLBF, 0);
  { int fd = open("/mods/netlink_diag.ko", O_RDONLY); if (fd >= 0) { syscall(SYS_finit_module, fd, "", 0); close(fd); } }
  puts("case: netlink_diag");
  int a = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE); note(a); struct sockaddr_nl sa = {AF_NETLINK, 0, 0, RTMGRP_LINK | RTMGRP_IPV4_IFADDR}; printf("bind a %d\n", bind(a, (void *)&sa, sizeof sa));
  int b = socket(AF_NETLINK, SOCK_DGRAM, NETLINK_ROUTE); note(b); int g = 30; printf("join b %d\n", setsockopt(b, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &g, 4));
  int c = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE); note(c);
  int d = socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG); note(d); struct sockaddr_nl sd = {AF_NETLINK, 0, 1234, 0}; printf("bind d %d\n", bind(d, (void *)&sd, sizeof sd));
  { int one = 1; int o[] = {NETLINK_PKTINFO, NETLINK_NO_ENOBUFS, NETLINK_CAP_ACK, NETLINK_EXT_ACK, NETLINK_GET_STRICT_CHK, NETLINK_BROADCAST_ERROR, NETLINK_LISTEN_ALL_NSID}; for (int i = 0; i < 7; i++) setsockopt(d, SOL_NETLINK, o[i], &one, 4); }
  int e = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE); note(e); struct sockaddr_nl se = {AF_NETLINK, 0, 4321, 0}; printf("bind e %d\n", bind(e, (void *)&se, sizeof se)); struct sockaddr_nl k = {AF_NETLINK, 0, 0, 0}; printf("connect e %d\n", connect(e, (void *)&k, sizeof k));
  int f = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE); note(f); printf("connect f %d\n", connect(f, (void *)&k, sizeof k));
  int gs = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE); note(gs); struct sockaddr_nl kg = {AF_NETLINK, 0, 0, 1 << 3}; printf("connect g %d\n", connect(gs, (void *)&kg, sizeof kg));
  { struct sockaddr_nl pa = {0}; socklen_t pl = sizeof pa; int r = getpeername(gs, (void *)&pa, &pl); printf("peer g %d pid %u groups %x\n", r, pa.nl_pid, pa.nl_groups); }
  int h = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE); note(h); printf("connect h %d\n", connect(h, (void *)&k, sizeof k)); struct sockaddr un = {AF_UNSPEC}; printf("disconnect h %d\n", connect(h, &un, sizeof un));
  struct { struct nlmsghdr h; struct netlink_diag_req r; char pad[32]; } q;
#define REQ(flags, proto, show_) memset(&q, 0, sizeof q); q.h = (struct nlmsghdr){sizeof(struct nlmsghdr) + sizeof(struct netlink_diag_req), SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | (flags), 3, 0}; q.r.sdiag_family = AF_NETLINK; q.r.sdiag_protocol = proto; q.r.ndiag_show = show_
  REQ(NLM_F_DUMP, NDIAG_PROTO_ALL, 0); show("all, nothing shown", &q, q.h.nlmsg_len);
  REQ(NLM_F_DUMP, NDIAG_PROTO_ALL, NDIAG_SHOW_GROUPS | NDIAG_SHOW_FLAGS); show("all, groups and flags", &q, q.h.nlmsg_len);
  REQ(NLM_F_DUMP, NETLINK_ROUTE, NDIAG_SHOW_MEMINFO | NDIAG_SHOW_RING_CFG); show("route, meminfo and ring", &q, q.h.nlmsg_len);
  REQ(NLM_F_DUMP, NETLINK_SOCK_DIAG, NDIAG_SHOW_GROUPS | NDIAG_SHOW_FLAGS); show("sock_diag", &q, q.h.nlmsg_len);
  REQ(NLM_F_DUMP, 32, 0); show("protocol 32", &q, q.h.nlmsg_len);
  REQ(NLM_F_DUMP, 31, 0); show("protocol 31", &q, q.h.nlmsg_len);
  REQ(0, NETLINK_ROUTE, 0); q.r.ndiag_ino = inos[0]; show("lookup", &q, q.h.nlmsg_len);
  REQ(NLM_F_DUMP, NDIAG_PROTO_ALL, 0); q.h.nlmsg_len = 16 + 16; show("short", &q, q.h.nlmsg_len);
  REQ(NLM_F_ACK, NETLINK_ROUTE, 0); q.h.nlmsg_type = SOCK_DESTROY; show("destroy", &q, q.h.nlmsg_len);
  close(c); close(f);
  puts("TEST PASS nldiag"); return 0; }
