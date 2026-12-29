// /proc/net/sockstat and sockstat6 counts for ping, raw and packet sockets:
// "sockets: used" counts every socket, RAW and RAW6 the hashed raw ones.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <linux/netlink.h>
static int get(const char *f, const char *key, int field) {
  FILE *p = fopen(f, "r"); char l[256]; int v = -1;
  while (p && fgets(l, sizeof l, p)) if (!strncmp(l, key, strlen(key))) { char *t = strtok(l, " \n"); for (int i = 0; t && i < field; i++) t = strtok(0, " \n"); if (t) sscanf(t, "%d", &v); }
  if (p) fclose(p);
  return v; }
static int u0, r0, r60;
static int pr0[5]; static const char *prn[5] = {"RAW ", "RAWv6 ", "PACKET ", "PING ", "NETLINK "};
static void show(const char *w) {
  printf("%-28s used %+d RAW %d RAW6 %d protocols", w, get("/proc/net/sockstat", "sockets:", 2) - u0, get("/proc/net/sockstat", "RAW:", 2) - r0, get("/proc/net/sockstat6", "RAW6:", 2) - r60);
  for (int i = 0; i < 5; i++) printf(" %s%d", prn[i], get("/proc/net/protocols", prn[i], 2) - pr0[i]);
  printf("\n"); }
int main(void) {
  setvbuf(stdout, 0, _IOLBF, 0);
  { int f = open("/proc/sys/net/ipv4/ping_group_range", O_WRONLY); if (write(f, "0 2147483647", 12) != 12) puts("range not set"); close(f); }
  puts("case: sockstat counts");
  u0 = get("/proc/net/sockstat", "sockets:", 2); r0 = get("/proc/net/sockstat", "RAW:", 2); r60 = get("/proc/net/sockstat6", "RAW6:", 2); for (int i = 0; i < 5; i++) pr0[i] = get("/proc/net/protocols", prn[i], 2);
  int p = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP); show("ping");
  struct sockaddr_in lo = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}}; connect(p, (void *)&lo, sizeof lo); show("ping connected");
  int p6 = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6); show("ping6");
  int r = socket(AF_INET, SOCK_RAW, IPPROTO_UDP); show("raw udp");
  int r2 = socket(AF_INET, SOCK_RAW, 0); show("raw 0");
  int r3 = socket(AF_INET, SOCK_RAW, IPPROTO_RAW); show("raw 255");
  int r6 = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6); show("raw6 icmpv6");
  struct sockaddr un = {AF_UNSPEC}; connect(r, (void *)&lo, sizeof lo); connect(r, &un, sizeof un); show("raw udp disconnected");
  int k = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)); show("packet");
  int k0 = socket(AF_PACKET, SOCK_DGRAM, 0); show("packet 0");
  int n = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE); show("netlink");
  struct sockaddr_nl na = {AF_NETLINK}; bind(n, (void *)&na, sizeof na); show("netlink bound");
  close(p); show("ping closed"); close(n); close(p6); close(r); close(r2); close(r3); close(r6); close(k); close(k0); show("all closed");
  puts("TEST PASS sockstatn"); return 0; }
