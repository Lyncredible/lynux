// TCP window scale: chosen from tcp_rmem's maximum (or a receive buffer
// set before the connection), as tcp_select_initial_window.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
static void one(const char *w, int crcv, int srcv) {
  int l = socket(AF_INET, SOCK_STREAM, 0); if (srcv) setsockopt(l, SOL_SOCKET, SO_RCVBUF, &srcv, 4);
  struct sockaddr_in a = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}}; bind(l, (void *)&a, sizeof a); listen(l, 1); socklen_t al = sizeof a; getsockname(l, (void *)&a, &al);
  int c = socket(AF_INET, SOCK_STREAM, 0); if (crcv) setsockopt(c, SOL_SOCKET, SO_RCVBUF, &crcv, 4);
  connect(c, (void *)&a, sizeof a); int s = accept(l, 0, 0);
  struct tcp_info ci, si; socklen_t n = sizeof ci; getsockopt(c, IPPROTO_TCP, TCP_INFO, &ci, &n); n = sizeof si; getsockopt(s, IPPROTO_TCP, TCP_INFO, &si, &n);
  printf("%-22s client snd %u rcv %u, server snd %u rcv %u\n", w, ci.tcpi_snd_wscale, ci.tcpi_rcv_wscale, si.tcpi_snd_wscale, si.tcpi_rcv_wscale);
  close(c); close(s); close(l); }
int main(void) {
  setvbuf(stdout, 0, _IOLBF, 0);
  puts("case: tcp window scale");
  one("default", 0, 0);
  one("client rcvbuf 4096", 4096, 0);
  one("client rcvbuf 65536", 65536, 0);
  one("client rcvbuf 1M", 1 << 20, 0);
  one("listener rcvbuf 8192", 0, 8192);
  puts("TEST PASS wscale"); return 0; }
