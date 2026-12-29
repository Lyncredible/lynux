// NETLINK_SOCK_DIAG for AF_PACKET (packet_diag): dumps with INFO, MCLIST,
// RX_RING, TX_RING, FANOUT, UID, MEMINFO and FILTER.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <linux/filter.h>
#include <linux/net_tstamp.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <linux/packet_diag.h>
static unsigned long inos[64]; static int nino;
static void note(int fd) { struct stat st; fstat(fd, &st); inos[nino++] = st.st_ino; }
static int ino_id(unsigned long i) { for (int k = 0; k < nino; k++) if (inos[k] == i) return k + 1; return -1; }
static char *lines[256]; static int nl; static char cur[8192]; static int curn;
static void out(const char *f, ...) { __builtin_va_list a; __builtin_va_start(a, f); curn += vsnprintf(cur + curn, sizeof cur - curn, f, a); __builtin_va_end(a); }
static void endmsg(void) { if (curn) lines[nl++] = strdup(cur); curn = 0; cur[0] = 0; }
static int cmp(const void *a, const void *b) { return strcmp(*(char **)a, *(char **)b); }
static void flush(void) { endmsg(); qsort(lines, nl, sizeof *lines, cmp); for (int i = 0; i < nl; i++) { fputs(lines[i], stdout); free(lines[i]); } nl = 0; }
static int lo_index;
static void show(const char *w, void *req, int len) {
  int n = socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG); send(n, req, len, 0); printf("%s\n", w);
  char b[65536]; for (;;) { int l = recv(n, b, sizeof b, MSG_DONTWAIT); if (l <= 0) { flush(); if (l < 0 && errno == EAGAIN) puts(" (nothing more)"); else printf(" recv %d\n", l); break; } int done = 0;
    for (struct nlmsghdr *h = (void *)b; NLMSG_OK(h, l); h = NLMSG_NEXT(h, l)) {
      if (h->nlmsg_type == NLMSG_DONE) { flush(); printf(" done len %u flags %x val %d\n", h->nlmsg_len, h->nlmsg_flags, *(int *)NLMSG_DATA(h)); done = 1; break; }
      if (h->nlmsg_type == NLMSG_ERROR) { flush(); printf(" error %d flags %x\n", *(int *)NLMSG_DATA(h), h->nlmsg_flags); done = 1; break; }
      struct packet_diag_msg *m = NLMSG_DATA(h); int id = ino_id(m->pdiag_ino); if (id < 0) continue;
      endmsg(); out("  type %d flags %x len %u fam %d ty %d num %04x ino #%d cookie %s\n", h->nlmsg_type, h->nlmsg_flags, h->nlmsg_len, m->pdiag_family, m->pdiag_type, ntohs(m->pdiag_num), id, (m->pdiag_cookie[0] || m->pdiag_cookie[1]) ? "set" : "0");
      int al = h->nlmsg_len - NLMSG_LENGTH(sizeof *m);
      for (struct nlattr *a = (void *)(m + 1); al >= (int)sizeof *a && a->nla_len >= sizeof *a && a->nla_len <= al; al -= NLA_ALIGN(a->nla_len), a = (void *)((char *)a + NLA_ALIGN(a->nla_len))) {
        unsigned char *p = (void *)(a + 1); int pl = a->nla_len - sizeof *a; unsigned *u = (void *)p;
        out("    attr %d len %d:", a->nla_type, pl);
        if (a->nla_type == PACKET_DIAG_INFO) out(" index %s version %u reserve %u copy %u tstamp %u flags %x", u[0] == 0 ? "0" : (int)u[0] == lo_index ? "lo" : "other", u[1], u[2], u[3], u[4], u[5]);
        else if (a->nla_type == PACKET_DIAG_MCLIST) for (int i = 0; i + 44 <= pl; i += 44) { struct packet_diag_mclist *c = (void *)(p + i); out(" [%s count %u type %u alen %u %02x:%02x]", (int)c->pdmc_index == lo_index ? "lo" : "?", c->pdmc_count, c->pdmc_type, c->pdmc_alen, c->pdmc_addr[0], c->pdmc_addr[1]); }
        else if (a->nla_type == PACKET_DIAG_MEMINFO) out(" (memory)");
        else for (int i = 0; i < pl / 4 && i < 16; i++) out(" %u", u[i]);
        out("\n");
      }
    }
    if (done) break; usleep(10000); }
  close(n); }
int main(void) {
  setvbuf(stdout, 0, _IOLBF, 0);
  { int fd = open("/mods/af_packet_diag.ko", O_RDONLY); if (fd >= 0) { syscall(SYS_finit_module, fd, "", 0); close(fd); } }
  puts("case: packet_diag");
  int l = socket(AF_INET, SOCK_DGRAM, 0); struct ifreq r = {0}; strcpy(r.ifr_name, "lo"); ioctl(l, SIOCGIFFLAGS, &r); r.ifr_flags |= IFF_UP; ioctl(l, SIOCSIFFLAGS, &r); close(l);
  lo_index = if_nametoindex("lo");
  int a = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)); note(a); struct sockaddr_ll ll = {AF_PACKET, htons(ETH_P_ALL), lo_index}; bind(a, (void *)&ll, sizeof ll);
  int b = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP)); note(b);
  int one = 1, v2 = TPACKET_V2, res = 64, ct = 100, ts = SOF_TIMESTAMPING_RAW_HARDWARE;
  setsockopt(b, SOL_PACKET, PACKET_AUXDATA, &one, 4); setsockopt(b, SOL_PACKET, PACKET_ORIGDEV, &one, 4); setsockopt(b, SOL_PACKET, PACKET_LOSS, &one, 4);
  setsockopt(b, SOL_PACKET, PACKET_VERSION, &v2, 4); setsockopt(b, SOL_PACKET, PACKET_RESERVE, &res, 4); setsockopt(b, SOL_PACKET, PACKET_COPY_THRESH, &ct, 4); setsockopt(b, SOL_PACKET, PACKET_TIMESTAMP, &ts, 4);
  int c = socket(AF_PACKET, SOCK_RAW, 0); note(c); setsockopt(c, SOL_PACKET, PACKET_VNET_HDR, &one, 4);
  { struct packet_mreq mr = {lo_index, PACKET_MR_PROMISC}; setsockopt(c, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof mr); struct packet_mreq m2 = {lo_index, PACKET_MR_MULTICAST, 6, {0x01, 0x00, 0x5e, 0, 0, 1}}; setsockopt(c, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &m2, sizeof m2); setsockopt(c, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &m2, sizeof m2); }
  { struct sock_filter f[] = {{0x06, 0, 0, 0xffff}}; struct sock_fprog p = {1, f}; setsockopt(c, SOL_SOCKET, SO_ATTACH_FILTER, &p, sizeof p); }
  int d = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)); note(d); bind(d, (void *)&ll, sizeof ll);
  { int v3 = TPACKET_V3; setsockopt(d, SOL_PACKET, PACKET_VERSION, &v3, 4); struct tpacket_req3 rq = {4096, 4, 2048, 8, 60, 16, 0}; printf("rx ring %d\n", setsockopt(d, SOL_PACKET, PACKET_RX_RING, &rq, sizeof rq)); }
  int e = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)); note(e); bind(e, (void *)&ll, sizeof ll); int fo = 77 | PACKET_FANOUT_HASH << 16; printf("fanout %d\n", setsockopt(e, SOL_PACKET, PACKET_FANOUT, &fo, 4));
  struct { struct nlmsghdr h; struct packet_diag_req r; char pad[32]; } q;
#define REQ(flags, show_) memset(&q, 0, sizeof q); q.h = (struct nlmsghdr){sizeof(struct nlmsghdr) + sizeof(struct packet_diag_req), SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | (flags), 3, 0}; q.r.sdiag_family = AF_PACKET; q.r.pdiag_show = show_
  REQ(NLM_F_DUMP, 0); show("nothing shown", &q, q.h.nlmsg_len);
  REQ(NLM_F_DUMP, PACKET_SHOW_INFO); show("info", &q, q.h.nlmsg_len);
  REQ(NLM_F_DUMP, PACKET_SHOW_MCLIST | PACKET_SHOW_RING_CFG | PACKET_SHOW_FANOUT | PACKET_SHOW_FILTER); show("mclist, rings, fanout, filter", &q, q.h.nlmsg_len);
  REQ(NLM_F_DUMP, PACKET_SHOW_MEMINFO); show("meminfo", &q, q.h.nlmsg_len);
  REQ(NLM_F_DUMP, 0); q.r.sdiag_protocol = 9; show("protocol 9", &q, q.h.nlmsg_len);
  REQ(0, 0); q.r.pdiag_ino = inos[0]; show("lookup", &q, q.h.nlmsg_len);
  REQ(NLM_F_DUMP, 0); q.h.nlmsg_len = 16 + 12; show("short", &q, q.h.nlmsg_len);
  REQ(NLM_F_ACK, 0); q.h.nlmsg_type = SOCK_DESTROY; show("destroy", &q, q.h.nlmsg_len);
  puts("TEST PASS packetdiag"); return 0; }
