// TCP timestamps (RFC 7323): which segments carry them and what they echo, the
// sysctl, and segments with old ones, made here, that are dropped (PAWS).
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef unsigned char u8;
static int p, raw, port, mine; // mine: the client's, once known
static unsigned be32(const u8 *b) { return b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]; }
static void put32(u8 *b, unsigned v) { b[0] = v >> 24, b[1] = v >> 16, b[2] = v >> 8, b[3] = v; }
// The last seen from the client (0) and the server (1).
static struct seen {
    unsigned val, seq, ack;
    int stamped;
} last[2];
// Tell of what went by: `all`, or only what carries data or flags.
static int wire(int show) {
    int went = 0;
    for (struct pollfd q = {p, POLLIN, 0}; poll(&q, 1, 100) == 1;) {
        u8 b[2000];
        struct sockaddr_ll a;
        socklen_t n = sizeof a;
        int len = recvfrom(p, b, sizeof b, 0, (void *)&a, &n), from;
        if (len < 40 || a.sll_pkttype == PACKET_OUTGOING || b[9] != 6)
            continue;
        if ((b[20] << 8 | b[21]) == port)
            from = 1;
        else if ((b[22] << 8 | b[23]) == port)
            from = 0;
        else
            continue;
        if (mine && (from ? b[22] << 8 | b[23] : b[20] << 8 | b[21]) != mine)
            continue;
        went++;
        int hl = (b[32] >> 4) * 4, data = (b[2] << 8 | b[3]) - 20 - hl, at = 0;
        for (int i = 40; i < 20 + hl && b[i]; i += b[i] == 1 ? 1 : b[i + 1])
            if (b[i] == 8)
                at = i;
        struct seen *me = &last[from], *other = &last[!from];
        if (show && (data || b[33] & 7)) {
            printf("  %s %s%s%s%d:", from ? "server" : "client", b[33] & 2 ? "SYN " : "", b[33] & 1 ? "FIN " : "", b[33] & 4 ? "RST " : "", data);
            if (!at)
                printf(" no stamp\n");
            else
                printf(" stamp, echoes %s%s\n", !be32(b + at + 6) ? "0" : be32(b + at + 6) == other->val ? "the last" : "another", me->stamped && (int)(be32(b + at + 2) - me->val) < 0 ? ", goes back" : "");
        }
        if (at)
            me->val = be32(b + at + 2), me->stamped = 1;
        me->seq = be32(b + 24) + data + !!(b[33] & 3), me->ack = be32(b + 28);
    }
    return went;
}
static void sysctl(int on) {
    int f = open("/proc/sys/net/ipv4/tcp_timestamps", O_WRONLY);
    write(f, on ? "1" : "0", 1), close(f);
}
static int options(int s) {
    struct tcp_info i = {0};
    socklen_t n = sizeof i;
    getsockopt(s, IPPROTO_TCP, TCP_INFO, &i, &n);
    return i.tcpi_options & 1;
}
static struct sockaddr_in cl;
static void pair(int l, int *c, int *s) {
    struct sockaddr_in a;
    socklen_t n = sizeof a;
    getsockname(l, (void *)&a, &n), port = ntohs(a.sin_port);
    memset(last, 0, sizeof last), mine = 0;
    *c = socket(AF_INET, SOCK_STREAM, 0);
    connect(*c, (void *)&a, sizeof a);
    *s = accept(l, 0, 0);
    getsockname(*c, (void *)&cl, &n), mine = ntohs(cl.sin_port);
}
static int listener(void) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int l = socket(AF_INET, SOCK_STREAM, 0);
    bind(l, (void *)&a, sizeof a), listen(l, 5);
    return l;
}
// A segment as from the client, `off` after what it sent, `age` before its
// last stamp (or without one: -1); `less`: what it doesn't acknowledge, and
// how long before the server's last stamp it echoes.
static struct { int ack; unsigned echo; } less;
static void forge(int off, long age, int flags, const char *data) {
    u8 b[100] = {0x45}, ps[100] = {0};
    int len = strlen(data), hl = age == -1 ? 20 : 32, all = 20 + hl + len;
    b[3] = all, b[8] = 64, b[9] = 6;
    memcpy(b + 12, &cl.sin_addr, 4), memcpy(b + 16, &cl.sin_addr, 4);
    b[20] = ntohs(cl.sin_port) >> 8, b[21] = ntohs(cl.sin_port), b[22] = port >> 8, b[23] = port;
    put32(b + 24, last[0].seq + off), put32(b + 28, last[1].seq - less.ack);
    b[32] = hl / 4 << 4, b[33] = flags, b[34] = 1;
    if (age != -1)
        b[40] = b[41] = 1, b[42] = 8, b[43] = 10, put32(b + 44, last[0].val - age), put32(b + 48, last[1].val - less.echo);
    memcpy(b + 20 + hl, data, len);
    memcpy(ps, b + 12, 8), ps[9] = 6, ps[11] = hl + len, memcpy(ps + 12, b + 20, hl + len);
    unsigned sum = 0;
    for (int i = 0; i < 12 + hl + len; i += 2)
        sum += ps[i] << 8 | ps[i + 1];
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    sum = ~sum, b[36] = sum >> 8, b[37] = sum;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr = cl.sin_addr};
    sendto(raw, b, all, 0, (void *)&a, sizeof a);
}
static void got(const char *what, int s) {
    char b[100];
    struct pollfd q = {s, POLLIN, 0};
    int late = 0;
    while (!poll(&q, 1, 100) && late < 5)
        late++;
    int n = recv(s, b, sizeof b, MSG_DONTWAIT);
    printf("  %s: %d", what, n);
    if (n < 0)
        printf(" errno %d", errno);
    if (n > 0)
        printf(" %.*s", n, b);
    puts("");
}
int main(void) {
    setbuf(stdout, 0);
    p = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP));
    raw = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    int c, s, l;
    char b[10];
    for (int k = 0; k < 4; k++) {
        printf("%s at listen, %s at connect\n", k & 1 ? "off" : "on", k & 2 ? "off" : "on");
        sysctl(!(k & 1)), l = listener();
        sysctl(!(k & 2)), pair(l, &c, &s);
        wire(1);
        printf("  told: client %d, server %d\n", options(c), options(s));
        sysctl(k & 2); // no matter once connected
        send(c, "a", 1, 0), wire(1), recv(s, b, 1, 0);
        send(s, "b", 1, 0), wire(1), recv(c, b, 1, 0);
        send(c, "a", 1, 0), wire(1), recv(s, b, 1, 0);
        close(c), wire(1), close(s), wire(1), close(l);
    }
    sysctl(1), l = listener();
    pair(l, &c, &s), send(c, "a", 1, 0), wire(0), recv(s, b, 1, 0);
    puts("made up");
    forge(0, 1000, 0x18, "old"), got("1 s old", s);
    forge(0, 1, 0x18, "old"), got("1 ms old", s);
    forge(0, 0x7fffffff, 0x18, "old"), got("half the clock old", s);
    forge(0, 1000, 0x11, ""), got("old FIN", s);
    forge(0, 1000, 0x18, "old"), wire(0);
    printf("  the server acknowledges what it had: %d\n", last[1].ack == last[0].seq - 3);
    // The real client's, seen again.
    send(c, "real", 4, 0), wire(0), got("the client's own", s);
    forge(0, 0, 0x18, "same"), got("as old as the last", s);
    pair(l, &c, &s), send(c, "a", 1, 0), wire(0), recv(s, b, 1, 0);
    forge(0, -1, 0x18, "bare"), got("without a stamp", s);
    wire(0), sleep(2);
    printf("  the client, told of what it never sent, is quiet: %d\n", wire(0));
    pair(l, &c, &s), send(c, "a", 1, 0), wire(0), recv(s, b, 1, 0);
    forge(0, -5000, 0x18, "new"), got("5 s ahead", s);
    send(c, "late", 4, 0), got("then the client's own", s);
    pair(l, &c, &s), send(c, "a", 1, 0), wire(0), recv(s, b, 1, 0);
    forge(0, 1000, 0x14, ""), got("old RST", s);
    puts("round trips of weeks");
    unsigned long_ago[] = {2147483, 100000000, 2142294604, 2022948863, 2107843307, 2147483647};
    pair(l, &c, &s), send(c, "a", 1, 0), wire(0), recv(s, b, 1, 0);
    struct sock_filter none = BPF_STMT(BPF_RET | BPF_K, 0);
    struct sock_fprog f = {1, &none};
    setsockopt(c, SOL_SOCKET, SO_ATTACH_FILTER, &f, sizeof f);
    send(s, "0123456789", 10, 0), usleep(300000), wire(0);
    for (int i = 0; i < 6; i++) {
        struct tcp_info t = {0};
        socklen_t n = sizeof t;
        less.ack = 9 - i, less.echo = long_ago[i], forge(0, 0, 0x10, ""), usleep(20000);
        getsockopt(s, IPPROTO_TCP, TCP_INFO, &t, &n);
        printf("  %u ms: acknowledged %llu, rtt under 1 s: %d, rto from 200 ms to 2 s: %d\n", long_ago[i], (unsigned long long)t.tcpi_bytes_acked, t.tcpi_rtt < 1000000, t.tcpi_rto >= 200000 && t.tcpi_rto < 2000000);
    }
    puts("TEST PASS tcpstamps");
}
