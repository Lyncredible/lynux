// PACKET_FANOUT: join rules and errnos, getsockopt, unique ids, member
// limits, and how frames spread over members (lb, hash, rollover, qm,
// cbpf), including after a member closes.
#define _GNU_SOURCE
#include <sched.h>
#include <arpa/inet.h>
#include <errno.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef PACKET_FANOUT_FLAG_IGNORE_OUTGOING
#define PACKET_FANOUT_FLAG_IGNORE_OUTGOING 0x4000
#endif
struct fargs {
    uint16_t id;
    uint16_t type_flags;
    uint32_t max_num_members;
};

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
static void send_udp(int sport) {
    struct sockaddr_in from = {AF_INET, htons(sport), {htonl(INADDR_LOOPBACK)}};
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    bind(s, (void *)&from, sizeof from);
    sendto(s, "x", 1, 0, (void *)&to, sizeof to);
    close(s);
    char b[64];
    struct pollfd p = {u, POLLIN, 0};
    poll(&p, 1, 300);
    recv(u, b, sizeof b, MSG_DONTWAIT);
}
// A socket for IPv4 frames bound to lo.
static int mk(void) {
    int s = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP));
    struct sockaddr_ll a = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_IP), .sll_ifindex = 1};
    bind(s, (void *)&a, sizeof a);
    return s;
}
static long join(int s, int id, int tf) {
    int v = id | tf << 16;
    return setsockopt(s, SOL_PACKET, PACKET_FANOUT, &v, sizeof v);
}
static int getf(int s) {
    int v = -1;
    socklen_t l = sizeof v;
    if (getsockopt(s, SOL_PACKET, PACKET_FANOUT, &v, &l) < 0)
        return -errno;
    return v;
}
static int drain(int s) {
    char b[256];
    int n = 0;
    while (recv(s, b, sizeof b, MSG_DONTWAIT) > 0)
        n++;
    return n;
}
// Send n packets (flow: same source port unless vary) and print which
// member got each.
static int same_only;
static void spread(const char *what, int *m, int nm, int n, int vary) {
    char line[256];
    int first = -2, same = 1;
    int o = snprintf(line, sizeof line, "%s:", what);
    for (int k = 0; k < nm; k++)
        drain(m[k]);
    for (int i = 0; i < n; i++) {
        send_udp(vary ? 41000 + i : 41000);
        int who = -1, cnt = 0;
        for (int k = 0; k < nm; k++) {
            int d = drain(m[k]);
            if (d) {
                who = k;
                cnt += d;
            }
        }
        o += snprintf(line + o, sizeof line - o, " %d%s", who, cnt > 1 ? "+" : "");
        if (first == -2)
            first = who;
        same &= who == first && who >= 0 && cnt == 1;
    }
    if (same_only)
        printf("%s: one member %s\n", what, same ? "yes" : "no");
    else
        puts(line);
}

int main(void) {
    lo_up();
    printf("first\n");
    u = socket(AF_INET, SOCK_DGRAM, 0);
    to = (struct sockaddr_in){AF_INET, htons(40001), {htonl(INADDR_LOOPBACK)}};
    bind(u, (void *)&to, sizeof to);
    c = socket(AF_INET, SOCK_DGRAM, 0);

    // Join rules.
    int idle = socket(AF_PACKET, SOCK_RAW, 0);
    res("not running", join(idle, 1, PACKET_FANOUT_LB));
    int a = mk();
    printf("no group: %d\n", getf(a));
    int v = 1;
    res("short optlen", setsockopt(a, SOL_PACKET, PACKET_FANOUT, &v, 2));
    res("bad type", join(a, 1, 9));
    res("rollover+flag", join(a, 1, PACKET_FANOUT_ROLLOVER | PACKET_FANOUT_FLAG_ROLLOVER));
    res("uniqueid with id", join(a, 5, PACKET_FANOUT_LB | PACKET_FANOUT_FLAG_UNIQUEID));
    res("join lb 7", join(a, 7, PACKET_FANOUT_LB));
    printf("getsockopt: %#x\n", getf(a));
    res("again", join(a, 7, PACKET_FANOUT_LB));
    res("again other", join(a, 8, PACKET_FANOUT_HASH));
    struct sockaddr_ll ba = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_IP), .sll_ifindex = 1};
    res("bind in group", bind(a, (void *)&ba, sizeof ba));
    int b = mk();
    res("type mismatch", join(b, 7, PACKET_FANOUT_HASH));
    res("flags mismatch", join(b, 7, PACKET_FANOUT_LB | PACKET_FANOUT_FLAG_DEFRAG));
    int arp = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_ARP));
    res("proto mismatch", join(arp, 7, PACKET_FANOUT_LB));
    int anydev = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP));
    res("dev mismatch", join(anydev, 7, PACKET_FANOUT_LB));
    res("join b", join(b, 7, PACKET_FANOUT_LB));
    int c3 = mk();
    res("join c", join(c3, 7, PACKET_FANOUT_LB));
    printf("b getsockopt: %#x\n", getf(b));

    // Unique ids.
    int u1 = mk(), u2 = mk();
    res("unique", join(u1, 0, PACKET_FANOUT_HASH | PACKET_FANOUT_FLAG_UNIQUEID));
    printf("unique id: %#x\n", getf(u1));
    res("unique 2", join(u2, 0, PACKET_FANOUT_HASH | PACKET_FANOUT_FLAG_UNIQUEID));
    printf("unique id 2: %#x\n", getf(u2));
    int u3 = mk();
    res("join unique id without flag", join(u3, getf(u1) & 0xffff, PACKET_FANOUT_HASH));
    close(u3);
    close(u1);
    close(u2);

    // Member limits (struct fanout_args).
    int l[4];
    for (int i = 0; i < 4; i++)
        l[i] = mk();
    struct fargs fa = {20, PACKET_FANOUT_LB, 2};
    res("args max 2", setsockopt(l[0], SOL_PACKET, PACKET_FANOUT, &fa, sizeof fa));
    res("args second", setsockopt(l[1], SOL_PACKET, PACKET_FANOUT, &fa, sizeof fa));
    res("args third", setsockopt(l[2], SOL_PACKET, PACKET_FANOUT, &fa, sizeof fa));
    fa.max_num_members = 3;
    res("args other max", setsockopt(l[2], SOL_PACKET, PACKET_FANOUT, &fa, sizeof fa));
    fa.max_num_members = 0;
    res("args max 0 joins", setsockopt(l[2], SOL_PACKET, PACKET_FANOUT, &fa, sizeof fa));
    fa = (struct fargs){21, PACKET_FANOUT_LB, 70000};
    res("args max too big", setsockopt(l[3], SOL_PACKET, PACKET_FANOUT, &fa, sizeof fa));
    for (int i = 0; i < 4; i++)
        close(l[i]);

    // Options of the group.
    long long rs[3];
    socklen_t rl = sizeof rs;
    res("rollover stats (lb)", getsockopt(a, SOL_PACKET, PACKET_ROLLOVER_STATS, rs, &rl));
    struct sock_filter one[] = {BPF_STMT(BPF_RET | BPF_K, 1)};
    struct sock_fprog prog = {1, one};
    res("fanout data on lb", setsockopt(a, SOL_PACKET, PACKET_FANOUT_DATA, &prog, sizeof prog));

    // Spreading.
    int m[3] = {a, b, c3};
    spread("lb", m, 3, 7, 1);
    close(a);
    int m2[2] = {c3, b};
    spread("lb after close", m2, 2, 5, 1);
    close(b);
    close(c3);

    int h[3] = {mk(), mk(), mk()};
    for (int i = 0; i < 3; i++)
        join(h[i], 30, PACKET_FANOUT_HASH);
    same_only = 1;
    spread("hash same flow", h, 3, 4, 0);
    same_only = 0;
    for (int i = 0; i < 3; i++)
        close(h[i]);

    int r[3] = {mk(), mk(), mk()};
    for (int i = 0; i < 3; i++)
        join(r[i], 31, PACKET_FANOUT_ROLLOVER);
    spread("rollover", r, 3, 4, 1);
    rl = sizeof rs;
    res("rollover stats", getsockopt(r[0], SOL_PACKET, PACKET_ROLLOVER_STATS, rs, &rl));
    printf("stats len %u: %lld %lld %lld\n", rl, rs[0], rs[1], rs[2]);
    for (int i = 0; i < 3; i++)
        close(r[i]);

    int q[2] = {mk(), mk()};
    for (int i = 0; i < 2; i++)
        join(q[i], 32, PACKET_FANOUT_QM);
    spread("qm", q, 2, 3, 1);
    close(q[0]);
    close(q[1]);

    int cb[3] = {mk(), mk(), mk()};
    for (int i = 0; i < 3; i++)
        join(cb[i], 33, PACKET_FANOUT_CBPF);
    spread("cbpf no prog", cb, 3, 3, 1);
    res("cbpf data", setsockopt(cb[2], SOL_PACKET, PACKET_FANOUT_DATA, &prog, sizeof prog));
    spread("cbpf ret 1", cb, 3, 3, 1);
    struct sock_filter seven[] = {BPF_STMT(BPF_RET | BPF_K, 7)};
    struct sock_fprog p7 = {1, seven};
    setsockopt(cb[0], SOL_PACKET, PACKET_FANOUT_DATA, &p7, sizeof p7);
    spread("cbpf ret 7", cb, 3, 3, 1);
    res("cbpf data short", setsockopt(cb[0], SOL_PACKET, PACKET_FANOUT_DATA, &p7, 4));
    for (int i = 0; i < 3; i++)
        close(cb[i]);

    // The program sees the network header of received frames: byte 9 is
    // the IP protocol (UDP, 17 % 3 = member 2).
    int cp[3] = {mk(), mk(), mk()};
    for (int i = 0; i < 3; i++)
        join(cp[i], 35, PACKET_FANOUT_CBPF);
    struct sock_filter proto[] = {BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 9), BPF_STMT(BPF_RET | BPF_A, 0)};
    struct sock_fprog pp = {2, proto};
    setsockopt(cp[0], SOL_PACKET, PACKET_FANOUT_DATA, &pp, sizeof pp);
    spread("cbpf ip proto", cp, 3, 3, 1);
    for (int i = 0; i < 3; i++)
        close(cp[i]);

    // fanout_args is exactly 4 or 8 bytes.
    int ol = mk();
    char args[16] = {36, 0, PACKET_FANOUT_LB, 0};
    res("optlen 5", setsockopt(ol, SOL_PACKET, PACKET_FANOUT, args, 5));
    res("optlen 16", setsockopt(ol, SOL_PACKET, PACKET_FANOUT, args, 16));
    res("optlen 8", setsockopt(ol, SOL_PACKET, PACKET_FANOUT, args, 8));
    close(ol);

    // cpu: the receiving CPU (pinned to 0); rnd: one member each.
    cpu_set_t c0;
    CPU_ZERO(&c0);
    CPU_SET(0, &c0);
    sched_setaffinity(0, sizeof c0, &c0);
    int cm[3] = {mk(), mk(), mk()};
    for (int i = 0; i < 3; i++)
        join(cm[i], 37, PACKET_FANOUT_CPU);
    spread("cpu pinned 0", cm, 3, 3, 1);
    for (int i = 0; i < 3; i++)
        close(cm[i]);
    int rn[3] = {mk(), mk(), mk()};
    for (int i = 0; i < 3; i++)
        join(rn[i], 38, PACKET_FANOUT_RND);
    same_only = 0;
    int once = 1;
    for (int n = 0; n < 6; n++) {
        send_udp(43000 + n);
        int t = 0;
        for (int k = 0; k < 3; k++)
            t += drain(rn[k]);
        once &= t == 1;
    }
    printf("rnd: each once %s\n", once ? "yes" : "no");
    for (int i = 0; i < 3; i++)
        close(rn[i]);

    // ETH_P_ALL groups see lo's outgoing copy too, unless told not to.
    for (int ig = 0; ig < 2; ig++) {
        int al[2];
        for (int i = 0; i < 2; i++) {
            al[i] = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
            struct sockaddr_ll a = {.sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL), .sll_ifindex = 1};
            bind(al[i], (void *)&a, sizeof a);
            join(al[i], 39 + ig, PACKET_FANOUT_LB | (ig ? PACKET_FANOUT_FLAG_IGNORE_OUTGOING : 0));
        }
        drain(al[0]);
        drain(al[1]);
        send_udp(44000);
        printf("eth_p_all%s: frames %d\n", ig ? " ignore outgoing" : "", drain(al[0]) + drain(al[1]));
        close(al[0]);
        close(al[1]);
    }

    // SO_RCVBUF: doubled, at least 2304, at most 2 * rmem_max (unsigned).
    int rb = mk();
    int vals[] = {-1, 0, 100, 5000};
    for (int i = 0; i < 4; i++) {
        int v = vals[i], g = 0;
        socklen_t gl = sizeof g;
        setsockopt(rb, SOL_SOCKET, SO_RCVBUF, &v, sizeof v);
        getsockopt(rb, SOL_SOCKET, SO_RCVBUF, &g, &gl);
        printf("rcvbuf %d: %d\n", v, g);
    }
    // Dropped once what is queued reaches the buffer: the first frame
    // always gets in.
    int tiny = 1;
    setsockopt(rb, SOL_SOCKET, SO_RCVBUF, &tiny, sizeof tiny);
    drain(rb);
    static char big[1400];
    for (int i = 0; i < 3; i++)
        sendto(c, big, sizeof big, 0, (void *)&to, sizeof to);
    usleep(100000);
    printf("small rcvbuf, 3 frames: %d\n", drain(rb));
    drain(u);
    close(rb);

    // A rollover flag group of one full member still delivers to others.
    int rf[2] = {mk(), mk()};
    for (int i = 0; i < 2; i++)
        join(rf[i], 34, PACKET_FANOUT_QM | PACKET_FANOUT_FLAG_ROLLOVER);
    int small = 1;
    setsockopt(rf[0], SOL_SOCKET, SO_RCVBUF, &small, sizeof small);
    int got[2] = {0, 0};
    for (int i = 0; i < 8; i++)
        send_udp(42000 + i);
    for (int k = 0; k < 2; k++)
        got[k] = drain(rf[k]);
    printf("rollover flag: first %s, second %s\n", got[0] ? "some" : "none",
           got[1] ? "some" : "none");
    printf("TEST PASS fanout\n");
    return 0;
}
