// Packet socket options: PACKET_VNET_HDR(_SZ) headers both ways,
// PACKET_COPY_THRESH, PACKET_TX_HAS_OFF, PACKET_QDISC_BYPASS, PACKET_TX_RING.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <poll.h>
#include <sys/socket.h>
#include <linux/filter.h>
#include <unistd.h>
static void say(const char *w, long r) { printf("  %s: %s\n", w, r < 0 ? strerrorname_np(errno) : "ok"); }
static int geti(int s, int o) { int v = -1; socklen_t l = 4; if (getsockopt(s, SOL_PACKET, o, &v, &l)) return -errno; return v; }
static void seti(const char *w, int s, int o, int v, int len) { errno = 0; int r = setsockopt(s, SOL_PACKET, o, &v, len); printf("  %s: %s, now %d\n", w, r ? strerrorname_np(errno) : "ok", geti(s, o)); }
static void head(const char *w, unsigned char *b, int n, int hl) { printf("  %s: %d bytes, header", w, n); for (int i = 0; i < hl; i++) printf(" %02x", b[i]); printf(", ethertype %02x%02x\n", b[hl + 12], b[hl + 13]); }
static int lo;
static void drain(int p, const char *w, int hl) { unsigned char b[2048]; for (int i = 0; i < 4; i++) { int n = recv(p, b, sizeof b, MSG_DONTWAIT); if (n < 0) break; head(w, b, n, hl); } }
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0);
    int l = socket(AF_INET, SOCK_DGRAM, 0); struct ifreq r = {0}; strcpy(r.ifr_name, "lo"); ioctl(l, SIOCGIFFLAGS, &r); r.ifr_flags |= IFF_UP; ioctl(l, SIOCSIFFLAGS, &r); lo = if_nametoindex("lo");
    puts("case: options"); int p = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IP)), d = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP));
    printf("  defaults: vnet %d sz %d thresh %d has_off %d bypass %d\n", geti(p, PACKET_VNET_HDR), geti(p, PACKET_VNET_HDR_SZ), geti(p, PACKET_COPY_THRESH), geti(p, PACKET_TX_HAS_OFF), geti(p, PACKET_QDISC_BYPASS));
    seti("thresh 5", p, PACKET_COPY_THRESH, 5, 4); seti("thresh, 8 bytes", p, PACKET_COPY_THRESH, 6, 8); seti("thresh, 2 bytes", p, PACKET_COPY_THRESH, 6, 2); seti("thresh -1", p, PACKET_COPY_THRESH, -1, 4);
    seti("has_off 7", p, PACKET_TX_HAS_OFF, 7, 4); seti("has_off, 8 bytes", p, PACKET_TX_HAS_OFF, 0, 8); seti("bypass 3", p, PACKET_QDISC_BYPASS, 3, 4); seti("bypass, 3 bytes", p, PACKET_QDISC_BYPASS, 0, 3);
    seti("vnet sz 12", p, PACKET_VNET_HDR_SZ, 12, 4); seti("vnet sz 11", p, PACKET_VNET_HDR_SZ, 11, 4); seti("vnet sz 10", p, PACKET_VNET_HDR_SZ, 10, 8); seti("vnet sz 0", p, PACKET_VNET_HDR_SZ, 0, 4); seti("vnet 5", p, PACKET_VNET_HDR, 5, 4); seti("vnet, 2 bytes", p, PACKET_VNET_HDR, 0, 2); seti("vnet 0", p, PACKET_VNET_HDR, 0, 4);
    seti("vnet on dgram", d, PACKET_VNET_HDR, 1, 4); seti("vnet sz on dgram", d, PACKET_VNET_HDR_SZ, 10, 4);
    { int v = 0; errno = 0; say("tx ring, an int", setsockopt(p, SOL_PACKET, PACKET_TX_RING, &v, 4)); }
    { struct tpacket_req q = {4096, 2, 4096, 2}; int one = 1; seti("vnet before a ring", p, PACKET_VNET_HDR, 1, 4); }
    puts("case: received");
    struct sockaddr_ll a = {AF_PACKET, htons(ETH_P_IP), lo}; bind(p, (void *)&a, sizeof a);
    struct sockaddr_in u4 = {AF_INET, htons(9999), {htonl(0x7f000001)}}; int u = socket(AF_INET, SOCK_DGRAM, 0); bind(u, (void *)&u4, sizeof u4);
    sendto(l, "hello", 5, 0, (void *)&u4, sizeof u4); drain(p, "udp", 10);
    int one = 1, ts = socket(AF_INET, SOCK_STREAM, 0); setsockopt(ts, SOL_SOCKET, SO_REUSEADDR, &one, 4); struct sockaddr_in t4 = u4; t4.sin_port = htons(9998); bind(ts, (void *)&t4, sizeof t4); listen(ts, 1); int tc = socket(AF_INET, SOCK_STREAM, 0); connect(tc, (void *)&t4, sizeof t4); usleep(100000); drain(p, "tcp", 10);
    { unsigned char b[8]; errno = 0; sendto(l, "x", 1, 0, (void *)&u4, sizeof u4); say("a buffer smaller than the header", recv(p, b, 8, MSG_DONTWAIT)); drain(p, "then", 10); }
    { unsigned char b[30]; sendto(l, "x", 1, 0, (void *)&u4, sizeof u4); int n = recv(p, b, 30, MSG_DONTWAIT | MSG_TRUNC); printf("  truncated: %d\n", n); }
    seti("vnet sz 12", p, PACKET_VNET_HDR_SZ, 12, 4); sendto(l, "again", 5, 0, (void *)&u4, sizeof u4); drain(p, "udp, 12", 12);
    seti("vnet sz 10", p, PACKET_VNET_HDR_SZ, 10, 4);
    puts("case: sent"); { char c[100]; while (recv(u, c, 100, MSG_DONTWAIT) > 0); }
    unsigned char pk[64] = {0}; memcpy(pk + 22, "\x08\x00", 2); unsigned char ip[] = {0x45, 0, 0, 33, 0, 0, 0x40, 0, 64, 17, 0, 0, 127, 0, 0, 1, 127, 0, 0, 1, 0x27, 0x0f, 0x27, 0x0f, 0, 13, 0, 0, 'w', 'o', 'r', 'l', 'd'};
    memcpy(pk + 24, ip, sizeof ip); unsigned s = 0; for (int i = 0; i < 20; i += 2) s += pk[24 + i] << 8 | pk[25 + i]; s = (s & 0xffff) + (s >> 16); s = ~s & 0xffff; pk[34] = s >> 8, pk[35] = s;
    struct sockaddr_ll to = {AF_PACKET, htons(ETH_P_IP), lo}; char g[100]; int n;
    n = sendto(p, pk, 24 + sizeof ip, 0, (void *)&to, sizeof to); printf("  no checksum: sent %d\n", n); n = recv(u, g, 100, MSG_DONTWAIT); printf("    udp got %d %.*s\n", n, n > 0 ? n : 0, g);
    { unsigned ps = 0x7f00 + 0x0001 + 0x7f00 + 0x0001 + 17 + 13; ps = (ps & 0xffff) + (ps >> 16); pk[0] = 1, pk[6] = 34, pk[8] = 6; pk[40] = ps >> 8, pk[41] = ps; n = sendto(p, pk, 24 + sizeof ip, 0, (void *)&to, sizeof to); printf("  checksum asked for: sent %d\n", n); n = recv(u, g, 100, MSG_DONTWAIT); printf("    udp got %d %.*s\n", n, n > 0 ? n : 0, g); }
    { pk[6] = 60; errno = 0; say("checksum past the end", sendto(p, pk, 24 + sizeof ip, 0, (void *)&to, sizeof to)); pk[0] = 0; }
    errno = 0; say("shorter than the header", sendto(p, pk, 8, 0, (void *)&to, sizeof to));
    errno = 0; say("only the header", sendto(p, pk, 10, 0, (void *)&to, sizeof to));
    drain(p, "seen", 10);
    puts("case: odd ones");
    { int q = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL)); int one = 1; setsockopt(q, SOL_PACKET, PACKET_VNET_HDR, &one, 4); unsigned char b[10]; errno = 0; say("unbound, shorter than the header", sendto(q, b, 4, 0, 0, 0)); close(q); }
    { int q = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IP)); int one = 1; setsockopt(q, SOL_PACKET, PACKET_VNET_HDR, &one, 4); bind(q, (void *)&a, sizeof a); struct sock_filter k[] = {{BPF_RET | BPF_K, 0, 0, 20}}; struct sock_fprog fp = {1, k}; say("a filter keeping 20 bytes", setsockopt(q, SOL_SOCKET, SO_ATTACH_FILTER, &fp, sizeof fp));
      sendto(l, "short", 5, 0, (void *)&u4, sizeof u4); drain(q, "kept 20", 10); close(q); }
    { unsigned char z[64] = {0}; z[0] = 1, z[6] = 20, z[8] = 0; memcpy(z + 22, "\x08\x00", 2); errno = 0; n = sendto(p, z, 10 + 22, 0, (void *)&to, sizeof to); printf("  short, a checksum at 20: %d %s\n", n, n < 0 ? strerrorname_np(errno) : ""); drain(p, "seen", 10);
      z[6] = 19; errno = 0; say("a checksum at 19", sendto(p, z, 10 + 22, 0, (void *)&to, sizeof to)); z[0] = 0, z[6] = 0; z[2] = 40; errno = 0; say("hdr_len past the end", sendto(p, z, 10 + 22, 0, (void *)&to, sizeof to)); z[2] = 22; errno = 0; say("hdr_len at the end", sendto(p, z, 10 + 22, 0, (void *)&to, sizeof to)); drain(p, "seen", 10); z[2] = 0; z[1] = 1; errno = 0; say("GSO", sendto(p, z, 10 + 22, 0, (void *)&to, sizeof to)); drain(p, "seen", 10); }
    { unsigned char z[64] = {0}; z[0] = 1, z[6] = 34, z[8] = 2; memcpy(z + 22, "\x08\x00", 2); unsigned char ic[] = {0x45, 0, 0, 28, 0, 0, 0x40, 0, 64, 1, 0, 0, 127, 0, 0, 1, 127, 0, 0, 1, 8, 0, 0, 0, 0x12, 0x34, 0, 1}; memcpy(z + 24, ic, sizeof ic); unsigned t = 0; for (int i = 0; i < 20; i += 2) t += z[24 + i] << 8 | z[25 + i]; t = (t & 0xffff) + (t >> 16); t = ~t & 0xffff; z[34] = t >> 8, z[35] = t;
      n = sendto(p, z, 24 + sizeof ic, 0, (void *)&to, sizeof to); printf("  an echo, its checksum asked for: %d\n", n); drain(p, "seen", 10); }
    /* Receive rings place the virtio header immediately before tp_mac. */
    for (int i = 0; i < 6; i++) {
        int v = i < 4 ? i % 2 : TPACKET_V3;
        unsigned frame = i == 2 || i == 3 ? 64 : 2048;
        int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IP));
        int sz = i % 2 == 0 ? 10 : 12;
        struct tpacket_req3 req = {4096, 1, frame, 4096 / frame, 10};
        if (bind(fd, (void *)&a, sizeof a) ||
            setsockopt(fd, SOL_PACKET, PACKET_VERSION, &v, sizeof v) ||
            setsockopt(fd, SOL_PACKET, PACKET_VNET_HDR_SZ, &sz, sizeof sz) ||
            setsockopt(fd, SOL_PACKET, PACKET_RX_RING, &req, sizeof req)) {
            perror("ring setup");
            return 1;
        }
        unsigned char *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (page == MAP_FAILED) return 1;
        sendto(l, "hello", 5, 0, (void *)&u4, sizeof u4);
        struct pollfd ready = {fd, POLLIN};
        if (poll(&ready, 1, 2000) != 1) return 1;
        unsigned char *pkt = page;
        unsigned mac, net, snap;
        if (v == TPACKET_V3) {
            struct tpacket_block_desc *block = (void *)page;
            unsigned off = block->hdr.bh1.offset_to_first_pkt;
            if (!block->hdr.bh1.num_pkts || off > 2048) return 1;
            pkt += off;
            struct tpacket3_hdr *h = (void *)pkt;
            mac = h->tp_mac; net = h->tp_net; snap = h->tp_snaplen;
        } else if (v == TPACKET_V2) {
            struct tpacket2_hdr *h = (void *)pkt;
            mac = h->tp_mac; net = h->tp_net; snap = h->tp_snaplen;
        } else {
            struct tpacket_hdr *h = (void *)pkt;
            mac = h->tp_mac; net = h->tp_net; snap = h->tp_snaplen;
        }
        if (mac < sz || mac > 2000) return 1;
        printf("  ring V%d mac %u net %u snap %u\n", v + 1, mac, net, snap);
        if (mac + 14 <= frame) head("ring", pkt + mac - sz, sz, sz);
        munmap(page, 4096);
        close(fd);
    }
    puts("TEST PASS vnethdr"); return 0;
}
