// sock_diag's destroy notices (ss -E): a socket's last close tells the
// SKNLGRP_INET{,6}_{TCP,UDP}_DESTROY groups.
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
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <linux/inet_diag.h>
static void note(int fd) { (void)fd; }
static unsigned short ports[8]; static int nport;
static const char *port(unsigned p) { static char b[8][8]; static int k; k = (k + 1) % 8; if (!p) return "0"; for (int i = 0; i < nport; i++) if (ports[i] == p) { snprintf(b[k], 8, "P%d", i + 1); return b[k]; } return "eph"; }
// TCP's after a disconnect is past the peer's largest window, which differs.
static const char *wq(struct inet_diag_msg *m) { static char b[16]; if (m->idiag_wqueue > 1000 && m->idiag_wqueue != 0xffffffff) return "past-window"; snprintf(b, 16, "%u", m->idiag_wqueue); return b; }
static void drain(int n, const char *w) {
  printf("%s\n", w); char b[65536];
  for (;;) { int l = recv(n, b, sizeof b, MSG_DONTWAIT); if (l < 0) { if (errno != EAGAIN) printf(" recv %s\n", strerror(errno)); break; }
    struct sockaddr_nl from; (void)from;
    for (struct nlmsghdr *h = (void *)b; NLMSG_OK(h, l); h = NLMSG_NEXT(h, l)) {
      struct inet_diag_msg *m = NLMSG_DATA(h);
      char sa[64], da[64]; inet_ntop(m->idiag_family, m->id.idiag_src, sa, sizeof sa); inet_ntop(m->idiag_family, m->id.idiag_dst, da, sizeof da);
      printf("  type %d flags %x seq %u pid %u len %u fam %d state %d timer %d retrans %d %s:%s -> %s:%s if %u cookie %s expires %u rq %u wq %s ino %s uid %u", h->nlmsg_type, h->nlmsg_flags, h->nlmsg_seq, h->nlmsg_pid, h->nlmsg_len, m->idiag_family, m->idiag_state, m->idiag_timer, m->idiag_retrans, sa, port(ntohs(m->id.idiag_sport)), da, port(ntohs(m->id.idiag_dport)), m->id.idiag_if, (m->id.idiag_cookie[0] | m->id.idiag_cookie[1]) ? "set" : "0", m->idiag_expires, m->idiag_rqueue, wq(m), m->idiag_inode ? "set" : "0", m->idiag_uid);
      int al = h->nlmsg_len - NLMSG_LENGTH(sizeof *m); printf(" attrs");
      for (struct nlattr *a = (void *)(m + 1); al >= (int)sizeof *a && a->nla_len >= sizeof *a && a->nla_len <= al; al -= NLA_ALIGN(a->nla_len), a = (void *)((char *)a + NLA_ALIGN(a->nla_len))) {
        unsigned char *d = (void *)(a + 1); printf(" %d/%d", a->nla_type, a->nla_len - 4);
        if (a->nla_type == 10) printf("=%d", d[0]);
        if (a->nla_type == 2) { unsigned *u = (void *)d; printf("(st %d ca %d opt %x pmtu %u advmss %u)", d[0], d[1], d[5], u[15], u[21]); } }
      printf("\n"); } } }
int main(void) {
  setvbuf(stdout, 0, _IOLBF, 0);
  { const char *m[] = {"/mods/inet_diag.ko", "/mods/tcp_diag.ko", "/mods/udp_diag.ko"}; for (int i = 0; i < 3; i++) { int fd = open(m[i], O_RDONLY); if (fd >= 0) { syscall(SYS_finit_module, fd, "", 0); close(fd); } } }
  puts("case: destroy notices");
  int n = socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG); struct sockaddr_nl sa = {AF_NETLINK, 0, 0, 0xf}; printf("bind %d\n", bind(n, (void *)&sa, sizeof sa));
  int n6 = socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG); struct sockaddr_nl s1 = {AF_NETLINK, 0, 0, 1}; bind(n6, (void *)&s1, sizeof s1);
  // A TCP connection on lo, closed both ways.
  int l = socket(AF_INET, SOCK_STREAM, 0); note(l); struct sockaddr_in a = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}}; bind(l, (void *)&a, sizeof a); listen(l, 1); socklen_t al = sizeof a; getsockname(l, (void *)&a, &al); ports[nport++] = ntohs(a.sin_port);
  int c = socket(AF_INET, SOCK_STREAM, 0); note(c); connect(c, (void *)&a, sizeof a); struct sockaddr_in ca; socklen_t cl = sizeof ca; getsockname(c, (void *)&ca, &cl); ports[nport++] = ntohs(ca.sin_port);
  int s = accept(l, 0, 0); note(s); drain(n, "connected");
  close(l); usleep(50000); drain(n, "listener closed");
  struct linger lg = {1, 0}; setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof lg); close(c); usleep(50000); drain(n, "client reset");
  close(s); usleep(50000); drain(n, "server closed");
  // UDP, bound and not.
  int u = socket(AF_INET, SOCK_DGRAM, 0); note(u); struct sockaddr_in ua = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}}; bind(u, (void *)&ua, sizeof ua); socklen_t ul = sizeof ua; getsockname(u, (void *)&ua, &ul); ports[nport++] = ntohs(ua.sin_port);
  close(u); usleep(50000); drain(n, "udp closed");
  int u2 = socket(AF_INET, SOCK_DGRAM, 0); close(u2); usleep(50000); drain(n, "unbound udp closed");
  int t6 = socket(AF_INET6, SOCK_STREAM, 0); note(t6); struct sockaddr_in6 a6 = {AF_INET6}; a6.sin6_addr = in6addr_loopback; bind(t6, (void *)&a6, sizeof a6); socklen_t a6l = sizeof a6; getsockname(t6, (void *)&a6, &a6l); ports[nport++] = ntohs(a6.sin6_port);
  close(t6); usleep(50000); drain(n, "bound tcp6 closed"); drain(n6, "group 1 only");
  int t0 = socket(AF_INET, SOCK_STREAM, 0); close(t0); usleep(50000); drain(n, "unbound tcp closed");
  // A FIN exchange: the server's side ends at LAST_ACK, the client's at TIME_WAIT.
  {
    int l2 = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in b = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}}; bind(l2, (void *)&b, sizeof b); listen(l2, 1); socklen_t bl = sizeof b; getsockname(l2, (void *)&b, &bl); ports[nport++] = ntohs(b.sin_port);
    int c2 = socket(AF_INET, SOCK_STREAM, 0); connect(c2, (void *)&b, sizeof b); struct sockaddr_in cb; socklen_t cbl = sizeof cb; getsockname(c2, (void *)&cb, &cbl); ports[nport++] = ntohs(cb.sin_port);
    int s2 = accept(l2, 0, 0); usleep(20000); drain(n, "second pair up");
    close(c2); usleep(50000); drain(n, "client sent FIN");
    close(s2); usleep(100000); drain(n, "server closed after FIN");
    // An unaccepted child goes with its listener.
    int c3 = socket(AF_INET, SOCK_STREAM, 0); connect(c3, (void *)&b, sizeof b); struct sockaddr_in cc; socklen_t ccl = sizeof cc; getsockname(c3, (void *)&cc, &ccl); ports[nport++] = ntohs(cc.sin_port);
    usleep(20000); close(l2); usleep(100000); drain(n, "listener with a child closed");
    close(c3); usleep(100000); drain(n, "reset client closed");
  }
  // Connections that end before the close.
  {
    int l4 = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in b = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}}; bind(l4, (void *)&b, sizeof b); listen(l4, 8); socklen_t bl = sizeof b; getsockname(l4, (void *)&b, &bl); ports[nport++] = ntohs(b.sin_port);
    int c[5], sv[5];
    for (int i = 0; i < 5; i++) { c[i] = socket(AF_INET, SOCK_STREAM, 0); connect(c[i], (void *)&b, sizeof b); struct sockaddr_in x; socklen_t xl = sizeof x; getsockname(c[i], (void *)&x, &xl); ports[nport++] = ntohs(x.sin_port); sv[i] = accept(l4, 0, 0); }
    usleep(20000); drain(n, "five pairs up");
    struct sockaddr un = {AF_UNSPEC}; printf("disconnect %d\n", connect(c[0], &un, sizeof un)); usleep(20000); drain(n, "client disconnected");
    close(c[0]); usleep(50000); drain(n, "disconnected client closed");
    close(sv[0]); usleep(50000); drain(n, "its reset server closed");
    // SOCK_DESTROY, then close.
    {
      struct { struct nlmsghdr h; struct inet_diag_req_v2 r; } q = {{sizeof q, SOCK_DESTROY, NLM_F_REQUEST | NLM_F_ACK, 7, 0}, {AF_INET, IPPROTO_TCP, 0, 0, ~0u}};
      struct sockaddr_in x; socklen_t xl = sizeof x; getsockname(sv[1], (void *)&x, &xl); q.r.id.idiag_sport = x.sin_port; memcpy(q.r.id.idiag_src, &x.sin_addr, 4);
      getpeername(sv[1], (void *)&x, &xl); q.r.id.idiag_dport = x.sin_port; memcpy(q.r.id.idiag_dst, &x.sin_addr, 4); q.r.id.idiag_cookie[0] = q.r.id.idiag_cookie[1] = ~0u;
      int d = socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG); send(d, &q, sizeof q, 0); char a[512]; int l = recv(d, a, sizeof a, 0); struct nlmsgerr *e = NLMSG_DATA((struct nlmsghdr *)a); printf("destroy %d err %d\n", l > 0, e->error); close(d);
      usleep(20000); drain(n, "server destroyed"); close(sv[1]); usleep(50000); drain(n, "destroyed server closed"); close(c[1]); usleep(50000); drain(n, "its client closed");
    }
    // A zero linger on an accepted socket: its listener's address stays.
    { struct linger lg = {1, 0}; setsockopt(sv[2], SOL_SOCKET, SO_LINGER, &lg, sizeof lg); close(sv[2]); usleep(50000); drain(n, "accepted, zero linger"); close(c[2]); usleep(50000); drain(n, "its client closed"); }
    // Unread data and the peer's FIN.
    { send(c[3], "xy", 2, 0); shutdown(c[3], SHUT_WR); usleep(50000); close(sv[3]); usleep(50000); drain(n, "unread data and a FIN"); close(c[3]); usleep(50000); drain(n, "its client closed"); }
    close(l4); usleep(50000); drain(n, "listener closed"); close(sv[4]); usleep(50000); close(c[4]); usleep(100000); drain(n, "last pair closed");
  }
  // An IPv6 socket with an IPv4 peer.
  {
    int l = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in b = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}}; bind(l, (void *)&b, sizeof b); listen(l, 1); socklen_t bl = sizeof b; getsockname(l, (void *)&b, &bl); ports[nport++] = ntohs(b.sin_port);
    int c6 = socket(AF_INET6, SOCK_STREAM, 0); struct sockaddr_in6 m = {AF_INET6, b.sin_port}; inet_pton(AF_INET6, "::ffff:127.0.0.1", &m.sin6_addr); connect(c6, (void *)&m, sizeof m); struct sockaddr_in6 x; socklen_t xl = sizeof x; getsockname(c6, (void *)&x, &xl); ports[nport++] = ntohs(x.sin6_port);
    int a = accept(l, 0, 0); usleep(20000); drain(n, "mapped pair up");
    struct linger lg = {1, 0}; setsockopt(a, SOL_SOCKET, SO_LINGER, &lg, sizeof lg); close(a); usleep(50000); drain(n, "its server reset");
    close(c6); usleep(50000); drain(n, "mapped client closed"); close(l); usleep(50000); drain(n, "its listener closed");
  }
  // Connected UDP keeps its peer.
  {
    int a1 = socket(AF_INET, SOCK_DGRAM, 0), a2 = socket(AF_INET, SOCK_DGRAM, 0); struct sockaddr_in x = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}}; bind(a2, (void *)&x, sizeof x); socklen_t xl = sizeof x; getsockname(a2, (void *)&x, &xl); ports[nport++] = ntohs(x.sin_port);
    connect(a1, (void *)&x, sizeof x); struct sockaddr_in y; socklen_t yl = sizeof y; getsockname(a1, (void *)&y, &yl); ports[nport++] = ntohs(y.sin_port);
    // Read, as Lynux counts what is queued in bytes, not memory.
    send(a1, "hi", 2, 0); usleep(20000); char hb[4]; recv(a2, hb, sizeof hb, MSG_DONTWAIT);
    close(a2); close(a1); usleep(50000); drain(n, "udp pair closed");
  }
  // Other kinds tell nobody.
  {
    int r = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP), p = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP), ul = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDPLITE), us = socket(AF_UNIX, SOCK_STREAM, 0);
    printf("made %d %d\n", r >= 0, us >= 0); close(r); if (p >= 0) close(p); if (ul >= 0) close(ul); close(us); usleep(50000); drain(n, "raw, ping, udplite, unix closed");
  }
  // Groups need CAP_NET_ADMIN.
  if (fork() == 0) { if (setgid(65534) || setuid(65534)) _exit(1); int q = socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG); struct sockaddr_nl g = {AF_NETLINK, 0, 0, 1}; int r = bind(q, (void *)&g, sizeof g); printf("unprivileged bind %d %s\n", r, r ? strerror(errno) : "");
    struct sockaddr_nl g0 = {AF_NETLINK, 0, 0, 0}; printf("unprivileged bind no groups %d\n", bind(q, (void *)&g0, sizeof g0)); int one = 1; r = setsockopt(q, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &one, sizeof one); printf("unprivileged add membership %d %s\n", r, r ? strerror(errno) : ""); _exit(0); }
  wait(0);
  close(n); int t1 = socket(AF_INET, SOCK_STREAM, 0); close(t1); usleep(50000); drain(n6, "after the 0xf listener left");
  puts("TEST PASS diagdestroy"); return 0; }
