// TCP_INFO over a connection's life: what depends neither on timing nor on how
// the stack sizes its windows and segments.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/filter.h>
#include <linux/tcp.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

// Whether the segments so far don't depend on their size.
static int segs = 1;

static void info(const char *what, int fd) {
    // The size in Linux 7.0; the header's may be smaller.
    union {
        struct tcp_info i;
        char size[280];
    } u;
    memset(&u, 0x55, sizeof u);
    socklen_t l = sizeof u;
    if (getsockopt(fd, 6, TCP_INFO, &u, &l)) {
        printf("%s: %s\n", what, strerrorname_np(errno));
        return;
    }
    struct tcp_info i = u.i;
    int conn = i.tcpi_snd_wscale != 0;
    printf("%s: len %u state %u ca %u rexm %u probes %u backoff %u sack+wscale %x scaled %d fastopen %u\n", what, l,
           i.tcpi_state, i.tcpi_ca_state, i.tcpi_retransmits, i.tcpi_probes, i.tcpi_backoff, i.tcpi_options & 6,
           i.tcpi_snd_wscale && i.tcpi_rcv_wscale, i.tcpi_fastopen_client_fail);
    printf("  rto %s ato %u mss %s/%s unacked %u sacked %u lost %u retrans %u fackets %u\n",
           conn ? i.tcpi_rto >= 200000 && i.tcpi_rto <= 1000000 ? "sane" : "bad" : i.tcpi_rto ? "set" : "0",
           i.tcpi_ato, i.tcpi_snd_mss > 30000 ? "big" : i.tcpi_snd_mss ? "536" : "0",
           i.tcpi_rcv_mss > 30000 ? "big" : i.tcpi_rcv_mss ? "536" : "0", i.tcpi_unacked, i.tcpi_sacked,
           i.tcpi_lost, i.tcpi_retrans, i.tcpi_fackets);
    if (conn)
        printf("  recent %d %d %d %d\n", i.tcpi_last_data_sent < 1000, i.tcpi_last_ack_sent == 0,
               i.tcpi_last_data_recv < 1000, i.tcpi_last_ack_recv < 1000);
    printf("  pmtu %u advmss %s rtt %s var %s ssthresh %u cwnd %u reord %u\n", i.tcpi_pmtu,
           i.tcpi_advmss > 65400 ? "big" : i.tcpi_advmss ? "?" : "0", i.tcpi_rtt ? "some" : "0",
           i.tcpi_rttvar || !conn ? "ok" : "0", i.tcpi_snd_ssthresh, i.tcpi_snd_cwnd, i.tcpi_reordering);
    printf("  rcv_rtt %u space %d ssthresh %d total_retrans %u pacing %s max %llx\n", i.tcpi_rcv_rtt,
           i.tcpi_rcv_space > 0, i.tcpi_rcv_ssthresh > 0, i.tcpi_total_retrans,
           i.tcpi_pacing_rate ? "some" : "0", (unsigned long long)i.tcpi_max_pacing_rate);
    printf("  acked %llu received %llu sent %llu retrans %llu notsent %u\n", (unsigned long long)i.tcpi_bytes_acked,
           (unsigned long long)i.tcpi_bytes_received, (unsigned long long)i.tcpi_bytes_sent,
           (unsigned long long)i.tcpi_bytes_retrans, i.tcpi_notsent_bytes);
    printf("  min_rtt %s rate %s dsack %u reord %u ooo %u windows %d %d rehash %u\n",
           i.tcpi_min_rtt == ~0u ? "none" : i.tcpi_min_rtt ? "some" : "0", i.tcpi_delivery_rate ? "some" : "0",
           i.tcpi_dsack_dups, i.tcpi_reord_seen, i.tcpi_rcv_ooopack, i.tcpi_snd_wnd > 65000, i.tcpi_rcv_wnd > 65000,
           i.tcpi_rehash);
    if (segs)
        printf("  segs %u/%u data %u/%u delivered %u\n", i.tcpi_segs_out, i.tcpi_segs_in, i.tcpi_data_segs_out,
               i.tcpi_data_segs_in, i.tcpi_delivered);
    fflush(stdout);
}

static void lens(int fd) {
    static const int L[] = {0, 1, 4, 104, 232, 248, 280, 400, -1};
    for (unsigned k = 0; k < sizeof L / sizeof *L; k++) {
        unsigned char b[512];
        memset(b, 0x55, sizeof b);
        socklen_t l = L[k];
        int r = getsockopt(fd, 6, TCP_INFO, b, &l), n = 512;
        while (n && b[n - 1] == 0x55)
            n--;
        printf("length %d: %s %d wrote %d\n", L[k], r ? strerrorname_np(errno) : "ok", (int)l, n);
    }
}

static struct tcp_info get(int fd) {
    struct tcp_info i;
    socklen_t n = sizeof i;
    memset(&i, 0, sizeof i);
    getsockopt(fd, 6, TCP_INFO, &i, &n);
    return i;
}

// The peer stops hearing us: what is lost isn't delivered, nor unsent.
static void vanish(int l, struct sockaddr_in *a) {
    static char b[1000];
    struct sock_filter none = BPF_STMT(BPF_RET | BPF_K, 0);
    struct sock_fprog f = {1, &none};
    int c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)a, sizeof *a);
    int s = accept(l, 0, 0);
    usleep(50000);
    printf("filter: %d\n", setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, &f, sizeof f));
    send(c, b, sizeof b, 0);
    struct tcp_info i = get(c);
    printf("gone: unacked %u notsent %u delivered %u acked %llu\n", i.tcpi_unacked, i.tcpi_notsent_bytes,
           i.tcpi_delivered, (unsigned long long)i.tcpi_bytes_acked);
    for (int k = 0; k < 800 && i.tcpi_retransmits < 2; k++) {
        usleep(10000);
        i = get(c);
    }
    printf("lost: ca %u rexm %u backoff %u unacked %u lost %u retrans %u notsent %u delivered %u rate %d acked %llu\n",
           i.tcpi_ca_state, i.tcpi_retransmits, i.tcpi_backoff, i.tcpi_unacked, i.tcpi_lost, i.tcpi_retrans,
           i.tcpi_notsent_bytes, i.tcpi_delivered, i.tcpi_delivery_rate > 0, (unsigned long long)i.tcpi_bytes_acked);
    printf("again: %d %d %d rto %u\n", i.tcpi_total_retrans >= 2, i.tcpi_bytes_retrans == 1000ull * i.tcpi_total_retrans,
           i.tcpi_bytes_sent == 1000 + i.tcpi_bytes_retrans, i.tcpi_total_rto);
    // It hears again.
    setsockopt(s, SOL_SOCKET, SO_DETACH_FILTER, &f, sizeof f);
    for (int k = 0; k < 1000 && get(c).tcpi_unacked; k++)
        usleep(10000);
    i = get(c);
    printf("back: ca %d rexm %u backoff %u unacked %u lost %u retrans %u notsent %u delivered %u acked %llu\n",
           i.tcpi_ca_state <= 4, i.tcpi_retransmits, i.tcpi_backoff, i.tcpi_unacked, i.tcpi_lost, i.tcpi_retrans,
           i.tcpi_notsent_bytes, i.tcpi_delivered, (unsigned long long)i.tcpi_bytes_acked);
    printf("received %llu\n", (unsigned long long)get(s).tcpi_bytes_received);
    close(c);
    close(s);
}

// Small segments, each counted, to a peer that is deaf from the start.
static void small(int l, struct sockaddr_in *a) {
    struct sock_filter none = BPF_STMT(BPF_RET | BPF_K, 0);
    struct sock_fprog f = {1, &none};
    int c = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    setsockopt(c, 6, TCP_NODELAY, &one, sizeof one);
    connect(c, (void *)a, sizeof *a);
    int s = accept(l, 0, 0);
    usleep(50000);
    setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, &f, sizeof f);
    for (int k = 0; k < 8; k++)
        send(c, "0123456789", 10, 0);
    struct tcp_info i = get(c);
    printf("small: unacked %u notsent %u delivered %u rate %d out %u\n", i.tcpi_unacked, i.tcpi_notsent_bytes,
           i.tcpi_delivered, i.tcpi_delivery_rate > 0, i.tcpi_data_segs_out);
    setsockopt(s, SOL_SOCKET, SO_DETACH_FILTER, &f, sizeof f);
    for (int k = 0; k < 1000 && get(c).tcpi_unacked; k++)
        usleep(10000);
    i = get(c);
    printf("small: unacked %u acked %llu\n", i.tcpi_unacked, (unsigned long long)i.tcpi_bytes_acked);
    shutdown(c, SHUT_WR);
    usleep(50000);
    unsigned was = i.tcpi_delivered;
    printf("small: the end delivered %u\n", get(c).tcpi_delivered - was);
    close(c);
    close(s);
    // The other end first: the last thing acknowledged counts.
    c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)a, sizeof *a);
    s = accept(l, 0, 0);
    usleep(50000);
    shutdown(s, SHUT_WR);
    usleep(50000);
    was = get(c).tcpi_delivered;
    shutdown(c, SHUT_WR);
    usleep(50000);
    i = get(c);
    printf("small: the last end state %u delivered %u\n", i.tcpi_state, i.tcpi_delivered - was);
    close(c);
    close(s);
    // Reset with something unacknowledged: nothing is outstanding.
    c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)a, sizeof *a);
    s = accept(l, 0, 0);
    usleep(50000);
    setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, &f, sizeof f);
    send(c, "0123456789", 10, 0);
    struct linger g = {1, 0};
    setsockopt(s, SOL_SOCKET, SO_LINGER, &g, sizeof g);
    printf("small: before the reset unacked %u\n", get(c).tcpi_unacked);
    close(s);
    usleep(50000);
    i = get(c);
    printf("small: reset state %u unacked %u lost %u retrans %u\n", i.tcpi_state, i.tcpi_unacked, i.tcpi_lost,
           i.tcpi_retrans);
    s = -1;
    close(c);
    close(s);
}

static unsigned short sum(const void *p, int n, unsigned s) {
    for (const unsigned short *w = p; n > 0; n -= 2)
        s += *w++;
    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);
    return ~s;
}

// Half-open connections that are reset leave nothing to the next one.
static void half_open(void) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(4002), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int l = socket(AF_INET, SOCK_STREAM, 0), raw = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    char b[100];
    int bad = 0, no_rtt = 0;
    bind(l, (void *)&a, sizeof a);
    listen(l, 1);
    for (int k = 0; k < 12; k++) {
        // A bare SYN: the answer meets no socket, and a reset.
        struct {
            unsigned src, dst;
            unsigned short proto, len;
            struct tcphdr t;
        } p = {a.sin_addr.s_addr, a.sin_addr.s_addr, htons(6), htons(20),
               {.source = htons(5000 + k), .dest = a.sin_port, .seq = htonl(k * 1000), .doff = 5, .syn = 1, .window = htons(1000)}};
        p.t.check = sum(&p, sizeof p, 0);
        sendto(raw, &p.t, 20, 0, (void *)&a, sizeof a);
        usleep(10000);
        int c = socket(AF_INET, SOCK_STREAM, 0);
        connect(c, (void *)&a, sizeof a);
        int s = accept(l, 0, 0);
        send(s, b, sizeof b, 0);
        recv(c, b, sizeof b, MSG_WAITALL);
        usleep(20000);
        struct tcp_info i = get(s);
        for (int w = 0; w < 100 && i.tcpi_bytes_acked < 100; w++)
            usleep(10000), i = get(s);
        if (i.tcpi_segs_in > 3 || i.tcpi_total_retrans || i.tcpi_bytes_retrans || i.tcpi_total_rto || i.tcpi_bytes_acked != 100) {
            printf("%d: segments in %u, retransmitted %u (%llu bytes), timeouts %u, acked %llu\n", k, i.tcpi_segs_in, i.tcpi_total_retrans,
                   (unsigned long long)i.tcpi_bytes_retrans, i.tcpi_total_rto, (unsigned long long)i.tcpi_bytes_acked);
            bad++;
        }
        no_rtt += !i.tcpi_rtt;
        close(c);
        close(s);
    }
    printf("after resets: %d wrong, %d without rtt\n", bad, no_rtt);
    close(l);
}

int main(void) {
    struct ifreq r = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    ioctl(socket(AF_INET, SOCK_DGRAM, 0), SIOCSIFFLAGS, &r);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(4000), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    static char b[100000];
    int l = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM, 0);
    info("new", c);
    lens(c);
    bind(l, (void *)&a, sizeof a);
    listen(l, 7);
    info("listener", l);
    connect(c, (void *)&a, sizeof a);
    int s = accept(l, 0, 0);
    usleep(100000);
    info("client", c);
    info("server", s);
    write(c, b, 100);
    read(s, b, 100);
    usleep(100000);
    info("client sent 100", c);
    info("server read 100", s);
    segs = 0;
    write(s, b, 50000);
    for (int n = 0; n < 50000;)
        n += read(c, b, sizeof b);
    usleep(100000);
    info("client read 50000", c);
    info("server sent 50000", s);
    shutdown(c, SHUT_WR);
    usleep(100000);
    info("client shut", c);
    info("server", s);
    close(s);
    usleep(100000);
    info("client, both closed", c);
    // Refused, and data nobody reads: the window fills.
    int d = socket(AF_INET, SOCK_STREAM, 0);
    a.sin_port = htons(4001);
    connect(d, (void *)&a, sizeof a);
    struct tcp_info i;
    socklen_t n = sizeof i;
    getsockopt(d, 6, TCP_INFO, &i, &n);
    printf("refused: state %u opts %x acked %llu\n", i.tcpi_state, i.tcpi_options,
           (unsigned long long)i.tcpi_bytes_acked);
    a.sin_port = htons(4000);
    c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)&a, sizeof a);
    n = sizeof i;
    getsockopt(l, 6, TCP_INFO, &i, &n);
    printf("one queued: %u of %u\n", i.tcpi_unacked, i.tcpi_sacked);
    s = accept(l, 0, 0);
    for (int idle = 0; idle < 10; idle++) {
        while (send(c, b, sizeof b, MSG_DONTWAIT) > 0)
            idle = 0;
        usleep(10000);
    }
    // The first probe: after some 200 ms, or more on a busy host.
    for (int k = 0; k < 100; k++) {
        usleep(50000);
        n = sizeof i;
        getsockopt(c, 6, TCP_INFO, &i, &n);
        if (i.tcpi_backoff && !i.tcpi_probes)
            break;
    }
    printf("full: notsent %d probes %d backoff %d window %u\n", i.tcpi_notsent_bytes > 0, i.tcpi_probes > 0,
           i.tcpi_backoff > 0, i.tcpi_snd_wnd);
    close(c);
    close(s);
    vanish(l, &a);
    small(l, &a);
    half_open();
    puts("TEST PASS tcpinfo");
    return 0;
}
