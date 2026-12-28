// NETLINK_SOCK_DIAG for AF_UNIX (unix_diag): dumps by state, lookups by
// inode and cookie, and every attribute but MEMINFO's values.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <sys/syscall.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <linux/unix_diag.h>
static unsigned long inos[64]; static int nino;
static void note(int fd) { struct stat st; fstat(fd, &st); inos[nino++] = st.st_ino; }
static int ino_id(unsigned long i) { for (int k = 0; k < nino; k++) if (inos[k] == i) return k + 1; return i ? -1 : 0; }
static char *lines[256]; static int nl; static char cur[4096]; static int curn;
static void out(const char *f, ...) { __builtin_va_list a; __builtin_va_start(a, f); curn += vsnprintf(cur + curn, sizeof cur - curn, f, a); __builtin_va_end(a); }
static void endmsg(void) { if (curn) lines[nl++] = strdup(cur); curn = 0; cur[0] = 0; }
static int cmp(const void *a, const void *b) { return strcmp(*(char **)a, *(char **)b); }
static void flush(void) { endmsg(); qsort(lines, nl, sizeof *lines, cmp); for (int i = 0; i < nl; i++) { fputs(lines[i], stdout); free(lines[i]); } nl = 0; }
static unsigned long pathino; static unsigned long pathdev;
static void show(const char *w, void *req, int len) {
  int n = socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG); send(n, req, len, 0); printf("%s\n", w);
  char b[65536]; for (;;) { int l = recv(n, b, sizeof b, MSG_DONTWAIT); if (l <= 0) { flush(); if (l < 0 && errno == EAGAIN) puts(" (nothing more)"); else printf(" recv %d\n", l); break; } int done = 0;
    for (struct nlmsghdr *h = (void *)b; NLMSG_OK(h, l); h = NLMSG_NEXT(h, l)) {
      if (h->nlmsg_type == NLMSG_DONE) { flush(); printf(" done len %u flags %x val %d\n", h->nlmsg_len, h->nlmsg_flags, *(int *)NLMSG_DATA(h)); done = 1; break; }
      if (h->nlmsg_type == NLMSG_ERROR) { flush(); printf(" error %d flags %x\n", *(int *)NLMSG_DATA(h), h->nlmsg_flags); done = 1; break; }
      struct unix_diag_msg *m = NLMSG_DATA(h); int id = ino_id(m->udiag_ino); if (id < 0) continue;
      endmsg(); out("  type %d flags %x len %u fam %d ty %d st %d ino #%d cookie %s\n", h->nlmsg_type, h->nlmsg_flags, h->nlmsg_len, m->udiag_family, m->udiag_type, m->udiag_state, id, (m->udiag_cookie[0] || m->udiag_cookie[1]) ? "set" : "0");
      int al = h->nlmsg_len - NLMSG_LENGTH(sizeof *m);
      for (struct nlattr *a = (void *)(m + 1); al >= (int)sizeof *a && a->nla_len >= sizeof *a && a->nla_len <= al; al -= NLA_ALIGN(a->nla_len), a = (void *)((char *)a + NLA_ALIGN(a->nla_len))) {
        unsigned char *p = (void *)(a + 1); int pl = a->nla_len - sizeof *a; unsigned *u = (void *)p;
        out("    attr %d len %d:", a->nla_type, pl);
        switch (a->nla_type) {
        case UNIX_DIAG_NAME: if (!p[0] && pl == 6 && strspn((char *)p + 1, "0123456789abcdef") == 5) out(" (autobound)"); else out(" %s%.*s", p[0] ? "" : "@", pl - !p[0], p + !p[0]); break;
        case UNIX_DIAG_VFS: out(" %s", u[0] == pathino ? "the path's inode" : "other"); out(", dev %s", u[1] == pathdev ? "the path's" : "other"); break;
        case UNIX_DIAG_PEER: out(" #%d", ino_id(u[0])); break;
        case UNIX_DIAG_ICONS: for (int i = 0; i < pl / 4; i++) out(" #%d", ino_id(u[i])); break;
        case UNIX_DIAG_RQLEN: out(" %u %u", u[0], u[1]); break;
        case UNIX_DIAG_MEMINFO: out(" (memory)"); break;
        default: for (int i = 0; i < pl && i < 40; i++) out(" %02x", p[i]);
        }
        out("\n");
      }
    }
    if (done) break; usleep(10000); }
  close(n); }
int main(void) {
  setvbuf(stdout, 0, _IOLBF, 0);
  { int fd = open("/mods/unix_diag.ko", O_RDONLY); if (fd >= 0) { syscall(SYS_finit_module, fd, "", 0); close(fd); } }
  puts("case: unix_diag");
  mkdir("/tmp", 0777);
  int ls = socket(AF_UNIX, SOCK_STREAM, 0); note(ls); struct sockaddr_un a = {AF_UNIX, "/tmp/ud.sock"}; unlink(a.sun_path); bind(ls, (void *)&a, sizeof a); listen(ls, 7);
  /* VFS has the kernel's dev_t, MAJOR << 20 | MINOR. */
  { struct stat st; stat(a.sun_path, &st); pathino = st.st_ino; pathdev = major(st.st_dev) << 20 | minor(st.st_dev); }
  int c1 = socket(AF_UNIX, SOCK_STREAM, 0); note(c1); connect(c1, (void *)&a, sizeof a);
  int c2 = socket(AF_UNIX, SOCK_STREAM, 0); note(c2); connect(c2, (void *)&a, sizeof a);
  int ac = accept(ls, 0, 0); note(ac); write(c1, "hello", 5); write(ac, "abc", 3); shutdown(ac, SHUT_WR);
  int ab = socket(AF_UNIX, SOCK_SEQPACKET, 0); note(ab); struct sockaddr_un b = {AF_UNIX, "\0abstract-ud"}; bind(ab, (void *)&b, offsetof(struct sockaddr_un, sun_path) + 12); listen(ab, 3);
  int sp[2]; socketpair(AF_UNIX, SOCK_DGRAM, 0, sp); note(sp[0]); note(sp[1]); send(sp[0], "xy", 2, 0);
  int d = socket(AF_UNIX, SOCK_DGRAM, 0); note(d);
  int nl2 = 0; (void)nl2;
  struct { struct nlmsghdr h; struct unix_diag_req r; char pad[64]; } q;
#define REQ(flags, states, show_) memset(&q, 0, sizeof q); q.h = (struct nlmsghdr){sizeof(struct nlmsghdr) + sizeof(struct unix_diag_req), SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | (flags), 5, 0}; q.r.sdiag_family = AF_UNIX; q.r.udiag_states = states; q.r.udiag_show = show_
  REQ(NLM_F_DUMP, ~0u, 0); show("all, nothing shown", &q, q.h.nlmsg_len);
  REQ(NLM_F_DUMP, ~0u, 0xff); show("all, everything shown", &q, q.h.nlmsg_len);
  REQ(NLM_F_DUMP, 1 << 10, UDIAG_SHOW_NAME); show("listeners", &q, q.h.nlmsg_len);
  REQ(NLM_F_DUMP, 1 << 1, UDIAG_SHOW_PEER); show("connected", &q, q.h.nlmsg_len);
  REQ(NLM_F_DUMP, 1 << 7, UDIAG_SHOW_PEER); show("unconnected", &q, q.h.nlmsg_len);
  struct stat st; fstat(ac, &st);
  REQ(0, 0, UDIAG_SHOW_PEER | UDIAG_SHOW_RQLEN); q.r.udiag_ino = st.st_ino; q.r.udiag_cookie[0] = q.r.udiag_cookie[1] = ~0u; show("lookup of the accepted one", &q, q.h.nlmsg_len);
  q.r.udiag_cookie[0] = 1; show("lookup, bad cookie", &q, q.h.nlmsg_len);
  REQ(0, 0, 0); q.r.udiag_ino = 0; show("lookup of inode 0", &q, q.h.nlmsg_len);
  REQ(0, 0, 0); q.r.udiag_ino = 999999; q.r.udiag_cookie[0] = q.r.udiag_cookie[1] = ~0u; show("lookup of none", &q, q.h.nlmsg_len);
  REQ(NLM_F_DUMP, ~0u, 0); q.h.nlmsg_len = 16 + 20; show("short", &q, q.h.nlmsg_len);
  REQ(NLM_F_DUMP, ~0u, 0); q.r.sdiag_protocol = 5; show("protocol 5", &q, q.h.nlmsg_len);
  REQ(NLM_F_ACK, 0, 0); q.h.nlmsg_type = SOCK_DESTROY; q.r.udiag_ino = st.st_ino; show("destroy", &q, q.h.nlmsg_len);
  close(c2); usleep(20000);
  REQ(NLM_F_DUMP, 1 << 10, UDIAG_SHOW_ICONS | UDIAG_SHOW_RQLEN); show("listener after a client went", &q, q.h.nlmsg_len);
  close(c1); usleep(20000);
  REQ(0, 0, UDIAG_SHOW_PEER | UDIAG_SHOW_RQLEN); q.r.udiag_ino = st.st_ino; q.r.udiag_cookie[0] = q.r.udiag_cookie[1] = ~0u; show("the accepted one, its client closed", &q, q.h.nlmsg_len);
  { int e = socket(AF_UNIX, SOCK_DGRAM, 0); note(e); struct sockaddr_un x = {AF_UNIX, "/tmp/ud.dgram"}; unlink(x.sun_path); bind(e, (void *)&x, sizeof x);
    int f = socket(AF_UNIX, SOCK_DGRAM, 0); note(f); connect(f, (void *)&x, sizeof x); send(f, "hello", 5, 0); send(f, "!", 1, 0);
    int g = socket(AF_UNIX, SOCK_STREAM, 0); note(g); struct sockaddr_un au = {AF_UNIX}; bind(g, (void *)&au, sizeof(sa_family_t));
    REQ(NLM_F_DUMP, ~0u, UDIAG_SHOW_NAME | UDIAG_SHOW_PEER | UDIAG_SHOW_RQLEN); show("datagrams and an autobound one", &q, q.h.nlmsg_len); }
  { int t1 = socket(AF_UNIX, SOCK_DGRAM, 0); note(t1); struct sockaddr_un x1 = {AF_UNIX, "\0ud-t1"}; bind(t1, (void *)&x1, offsetof(struct sockaddr_un, sun_path) + 6);
    int t2 = socket(AF_UNIX, SOCK_DGRAM, 0); note(t2); struct sockaddr_un x2 = {AF_UNIX, "\0ud-t2"}; bind(t2, (void *)&x2, offsetof(struct sockaddr_un, sun_path) + 6);
    int k = socket(AF_UNIX, SOCK_DGRAM, 0); note(k); connect(k, (void *)&x1, offsetof(struct sockaddr_un, sun_path) + 6);
    REQ(NLM_F_DUMP, ~0u, UDIAG_SHOW_NAME | UDIAG_SHOW_PEER); show("a datagram socket connected to t1", &q, q.h.nlmsg_len);
    connect(k, (void *)&x2, offsetof(struct sockaddr_un, sun_path) + 6); show("then to t2", &q, q.h.nlmsg_len);
    struct sockaddr_un un = {AF_UNSPEC}; connect(k, (void *)&un, sizeof(sa_family_t)); show("then to none", &q, q.h.nlmsg_len);
    connect(t2, (void *)&un, sizeof(sa_family_t)); show("t2 disconnects, having no peer", &q, q.h.nlmsg_len);
    connect(k, (void *)&x2, offsetof(struct sockaddr_un, sun_path) + 6); connect(t2, (void *)&un, sizeof(sa_family_t)); show("t2 disconnects while k is connected to it", &q, q.h.nlmsg_len);
    connect(t2, (void *)&x1, offsetof(struct sockaddr_un, sun_path) + 6); int k2 = socket(AF_UNIX, SOCK_DGRAM, 0); errno = 0; int r = connect(k2, (void *)&x2, offsetof(struct sockaddr_un, sun_path) + 6);
    printf("connect to t2, connected to t1: %d %s\n", r, r ? strerrorname_np(errno) : ""); close(k2);
    close(t1); close(t2); close(k); }
  { int l0 = socket(AF_UNIX, SOCK_STREAM, 0); note(l0); struct sockaddr_un x = {AF_UNIX, "\0ud-l0"}; bind(l0, (void *)&x, offsetof(struct sockaddr_un, sun_path) + 6); listen(l0, 2);
    int ok = 0; for (int i = 0; i < 5; i++) { int c = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0); if (connect(c, (void *)&x, offsetof(struct sockaddr_un, sun_path) + 6) == 0) ok++; }
    printf("listen(2) took %d\n", ok);
    REQ(NLM_F_DUMP, 1 << 10, UDIAG_SHOW_RQLEN); show("its queue", &q, q.h.nlmsg_len);
    listen(l0, 0); show("after listen(0)", &q, q.h.nlmsg_len); close(l0); }
  { int u = socket(AF_UNIX, SOCK_STREAM, 0); errno = 0; int r = listen(u, 1); printf("listen unbound: %d %s\n", r, r ? strerrorname_np(errno) : ""); close(u); }
  puts("TEST PASS unixdiag"); return 0; }
