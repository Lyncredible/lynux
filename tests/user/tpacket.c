// TPACKET rings on lo: setup validation, V1/V2 frame rings and V3 block
// rings, frame layout (header, sockaddr_ll, offsets), status hand-back,
// poll, and drops when the ring is full.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

static void lo_up(void) {
    struct ifreq ifr = {0};
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    strcpy(ifr.ifr_name, "lo");
    ioctl(s, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    ioctl(s, SIOCSIFFLAGS, &ifr);
    close(s);
}
static void res(const char *what, long r) {
    printf("%s: %ld %s\n", what, r, r < 0 ? strerrorname_np(errno) : "");
}
static int u, c;
static struct sockaddr_in to;
static void send_udp(const char *m) {
    sendto(c, m, strlen(m), 0, (void *)&to, sizeof to);
    char b[64];
    struct pollfd p = {u, POLLIN, 0};
    poll(&p, 1, 300);
    recv(u, b, sizeof b, MSG_DONTWAIT);
}
static int mk(int type, int ver) {
    int s = socket(AF_PACKET, type, htons(ETH_P_ALL));
    struct sockaddr_ll a = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL), .sll_ifindex = 1};
    bind(s, (void *)&a, sizeof a);
    setsockopt(s, SOL_PACKET, PACKET_VERSION, &ver, sizeof ver);
    return s;
}
static void sll(const char *what, struct sockaddr_ll *a) {
    printf("%s sll: family %d proto %04x ifindex %d hatype %d pkttype %d halen %d\n", what, a->sll_family, ntohs(a->sll_protocol),
           a->sll_ifindex, a->sll_hatype, a->sll_pkttype, a->sll_halen);
}

static void frames(int type, int ver) {
    const char *tn = type == SOCK_RAW ? "raw" : "dgram";
    int s = mk(type, ver);
    int hl = ver;
    socklen_t l = sizeof hl;
    res("hdrlen", getsockopt(s, SOL_PACKET, PACKET_HDRLEN, &hl, &l));
    printf("v%d %s hdrlen %d\n", ver + 1, tn, hl);
    struct tpacket_req r = {4096, 2, 1024, 8};
    res("ring", setsockopt(s, SOL_PACKET, PACKET_RX_RING, &r, sizeof r));
    unsigned char *m = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, s, 0);
    printf("mmap ok %d\n", m != MAP_FAILED);
    struct pollfd p = {s, POLLIN, 0};
    printf("poll empty %d\n", poll(&p, 1, 0));
    send_udp("hello");
    printf("poll ready %d revents %x\n", poll(&p, 1, 300), p.revents);
    for (int i = 0; i < 3; i++) {
        unsigned char *f = m + i * 1024;
        if (ver == TPACKET_V1) {
            struct tpacket_hdr *h = (void *)f;
            printf("v1 %s frame %d: status %lx len %u snap %u mac %u net %u\n", tn, i, h->tp_status, h->tp_len, h->tp_snaplen, h->tp_mac,
                   h->tp_net);
            if (h->tp_status) {
                sll("v1", (void *)(f + TPACKET_ALIGN(sizeof *h)));
                printf("v1 data[mac] %02x data[net] %02x\n", f[h->tp_mac], f[h->tp_net]);
            }
        } else {
            struct tpacket2_hdr *h = (void *)f;
            printf("v2 %s frame %d: status %x len %u snap %u mac %u net %u vlan %u ts>0 %d\n", tn, i, h->tp_status, h->tp_len, h->tp_snaplen,
                   h->tp_mac, h->tp_net, h->tp_vlan_tci, h->tp_sec > 0);
            if (h->tp_status) {
                sll("v2", (void *)(f + TPACKET_ALIGN(sizeof *h)));
                printf("v2 data[mac] %02x data[net] %02x\n", f[h->tp_mac], f[h->tp_net]);
            }
        }
    }
    // Hand the frames back; recv on a ring socket gets nothing.
    for (int i = 0; i < 8; i++)
        *(volatile unsigned *)(m + i * 1024) = 0;
    char b[64];
    res("recv on ring", recv(s, b, sizeof b, MSG_DONTWAIT));
    // Fill the ring: 8 frames, 5 more packets (2 each) dropped.
    for (int i = 0; i < 6; i++)
        send_udp("fill");
    int used = 0;
    for (int i = 0; i < 8; i++)
        used += *(volatile unsigned *)(m + i * 1024) != 0;
    struct tpacket_stats st;
    socklen_t sl = sizeof st;
    getsockopt(s, SOL_PACKET, PACKET_STATISTICS, &st, &sl);
    printf("full: used %d packets %u drops %u\n", used, st.tp_packets, st.tp_drops);
    // Busy while mapped.
    res("ring again mapped", setsockopt(s, SOL_PACKET, PACKET_RX_RING, &r, sizeof r));
    int v = TPACKET_V1;
    res("version while ring", setsockopt(s, SOL_PACKET, PACKET_VERSION, &v, sizeof v));
    munmap(m, 8192);
    // Unmapped: the ring can be freed and replaced.
    struct tpacket_req z = {0};
    res("ring free after munmap", setsockopt(s, SOL_PACKET, PACKET_RX_RING, &z, sizeof z));
    res("ring after free", setsockopt(s, SOL_PACKET, PACKET_RX_RING, &r, sizeof r));
    close(s);
}

int main(void) {
    printf("first\n");
    lo_up();
    u = socket(AF_INET, SOCK_DGRAM, 0);
    c = socket(AF_INET, SOCK_DGRAM, 0);
    to = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    bind(u, (void *)&to, sizeof to);
    socklen_t tl = sizeof to;
    getsockname(u, (void *)&to, &tl);
    struct sockaddr_in cf = {.sin_family = AF_INET, .sin_port = htons(40001), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    bind(c, (void *)&cf, sizeof cf);

    // Validation.
    int s = mk(SOCK_RAW, TPACKET_V2);
    struct tpacket_req bad[] = {{4000, 2, 1024, 8}, {4096, 2, 1000, 8}, {4096, 2, 1024, 9}, {4096, 2, 32, 256}, {4096, 2, 8192, 1}, {0, 0, 0, 0}};
    const char *bn[] = {"block not page", "frame not aligned", "frame_nr mismatch", "frame too small", "frame > block", "all zero"};
    for (int i = 0; i < 6; i++)
        res(bn[i], setsockopt(s, SOL_PACKET, PACKET_RX_RING, &bad[i], sizeof bad[i]));
    struct tpacket_req ok = {4096, 2, 1024, 8};
    res("short optlen", setsockopt(s, SOL_PACKET, PACKET_RX_RING, &ok, 8));
    int v = 3;
    res("version 3", setsockopt(s, SOL_PACKET, PACKET_VERSION, &v, sizeof v));
    res("ring", setsockopt(s, SOL_PACKET, PACKET_RX_RING, &ok, sizeof ok));
    res("mmap wrong size", mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, s, 0) == MAP_FAILED ? -1 : 0);
    res("mmap offset", mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, s, 4096) == MAP_FAILED ? -1 : 0);
    res("ring replace unmapped", setsockopt(s, SOL_PACKET, PACKET_RX_RING, &ok, sizeof ok));
    res("ring free", setsockopt(s, SOL_PACKET, PACKET_RX_RING, &bad[5], sizeof bad[5]));
    int no = socket(AF_PACKET, SOCK_RAW, 0);
    res("mmap no ring", mmap(0, 4096, PROT_READ, MAP_SHARED, no, 0) == MAP_FAILED ? -1 : 0);
    int hl = 7;
    socklen_t l = sizeof hl;
    res("hdrlen bad version", getsockopt(s, SOL_PACKET, PACKET_HDRLEN, &hl, &l));
    close(s);
    close(no);

    frames(SOCK_RAW, TPACKET_V1);
    frames(SOCK_RAW, TPACKET_V2);
    frames(SOCK_DGRAM, TPACKET_V2);

    // V3: blocks, closed when full or after the retire timeout.
    s = mk(SOCK_RAW, TPACKET_V3);
    hl = TPACKET_V3;
    l = sizeof hl;
    getsockopt(s, SOL_PACKET, PACKET_HDRLEN, &hl, &l);
    printf("v3 hdrlen %d\n", hl);
    struct tpacket_req3 r3 = {.tp_block_size = 4096, .tp_block_nr = 2, .tp_frame_size = 2048, .tp_frame_nr = 4, .tp_retire_blk_tov = 50,
                              .tp_sizeof_priv = 16};
    // No room for a frame after the private area.
    for (unsigned pv = 3960; pv <= 4040; pv += 8) {
        struct tpacket_req3 big = {.tp_block_size = 4096, .tp_block_nr = 2, .tp_frame_size = 4096, .tp_frame_nr = 2, .tp_sizeof_priv = pv};
        char what[32];
        snprintf(what, sizeof what, "v3 priv %u", pv);
        res(what, setsockopt(s, SOL_PACKET, PACKET_RX_RING, &big, sizeof big));
        struct tpacket_req3 z3 = {0};
        setsockopt(s, SOL_PACKET, PACKET_RX_RING, &z3, sizeof z3);
    }
    res("v3 short req", setsockopt(s, SOL_PACKET, PACKET_RX_RING, &r3, sizeof(struct tpacket_req)));
    res("v3 ring", setsockopt(s, SOL_PACKET, PACKET_RX_RING, &r3, sizeof r3));
    unsigned char *m = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, s, 0);
    struct tpacket_block_desc *bd = (void *)m;
    printf("v3 block 0 before: version %u priv %u status %x pkts %u first %u\n", bd->version, bd->offset_to_priv,
           bd->hdr.bh1.block_status, bd->hdr.bh1.num_pkts, bd->hdr.bh1.offset_to_first_pkt);
    struct pollfd p = {s, POLLIN, 0};
    send_udp("one");
    send_udp("two");
    printf("v3 status right away %x\n", bd->hdr.bh1.block_status);
    printf("v3 poll %d\n", poll(&p, 1, 1000));
    struct tpacket_hdr_v1 *h1 = &bd->hdr.bh1;
    printf("v3 block 0: version %u priv %u status %x pkts %u first %u len %u seq %llu\n", bd->version, bd->offset_to_priv, h1->block_status,
           h1->num_pkts, h1->offset_to_first_pkt, h1->blk_len, (unsigned long long)h1->seq_num);
    unsigned char *pk = m + h1->offset_to_first_pkt;
    for (unsigned i = 0; i < h1->num_pkts; i++) {
        struct tpacket3_hdr *h = (void *)pk;
        printf("v3 pkt %u: next %u snap %u len %u status %x mac %u net %u data[mac+12] %02x\n", i, h->tp_next_offset, h->tp_snaplen,
               h->tp_len, h->tp_status, h->tp_mac, h->tp_net, pk[h->tp_mac + 12]);
        sll("v3", (void *)(pk + TPACKET_ALIGN(sizeof *h)));
        pk += h->tp_next_offset;
    }
    bd->hdr.bh1.block_status = TP_STATUS_KERNEL;
    // A full block closes without waiting.
    for (int i = 0; i < 40; i++)
        send_udp("filling the block up with many packets");
    struct tpacket_block_desc *b1 = (void *)(m + 4096);
    printf("v3 block 0 refilled %x pkts %u; block 1 status %x pkts %u seq %llu\n", bd->hdr.bh1.block_status & 1, bd->hdr.bh1.num_pkts,
           b1->hdr.bh1.block_status & 1, b1->hdr.bh1.num_pkts, (unsigned long long)b1->hdr.bh1.seq_num);
    struct tpacket_stats_v3 st3;
    socklen_t sl = sizeof st3;
    getsockopt(s, SOL_PACKET, PACKET_STATISTICS, &st3, &sl);
    printf("v3 stats len %u drops>0 %d freeze %u\n", sl, st3.tp_drops > 0, st3.tp_freeze_q_cnt);
    printf("TEST PASS tpacket\n");
    return 0;
}
