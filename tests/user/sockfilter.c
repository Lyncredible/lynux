// Classic BPF socket filters: options, verifier, SO_GET_FILTER, and
// filtering of unix datagrams, UDP and netlink replies.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/filter.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <net/if.h>
#include <sys/ioctl.h>

static void lo_up(void) {
    struct ifreq ifr = {0};
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    strcpy(ifr.ifr_name, "lo");
    ioctl(s, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    ioctl(s, SIOCSIFFLAGS, &ifr);
    close(s);
}

#define N(a) (sizeof(a) / sizeof((a)[0]))
static void res(const char *what, int r) {
    printf("%s: %d %s\n", what, r, r < 0 ? strerrorname_np(errno) : "");
}
static int attach(int s, struct sock_filter *f, int n) {
    struct sock_fprog p = {n, f};
    return setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, &p, sizeof p);
}
static void verify(const char *what, struct sock_filter *f, int n) {
    int s = socket(AF_UNIX, SOCK_DGRAM, 0);
    res(what, attach(s, f, n));
    close(s);
}

int main(void) {
    printf("first\n");
    lo_up();
    int zero = 0, one = 1;
    struct sock_filter all[] = {BPF_STMT(BPF_RET | BPF_K, 0xffff)};
    struct sock_filter drop[] = {BPF_STMT(BPF_RET | BPF_K, 0)};
    struct sock_filter trunc[] = {BPF_STMT(BPF_RET | BPF_K, 3)};

    // Options.
    int s = socket(AF_UNIX, SOCK_DGRAM, 0);
    res("detach none", setsockopt(s, SOL_SOCKET, SO_DETACH_FILTER, &zero, 4));
    res("detach short", setsockopt(s, SOL_SOCKET, SO_DETACH_FILTER, 0, 0));
    struct sock_fprog p = {1, all};
    res("attach short", setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, &p, 8));
    res("attach long", setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, &p, 24));
    struct sock_fprog pz = {0, all};
    res("attach empty", setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, &pz, sizeof pz));
    struct sock_fprog pn = {1, NULL};
    res("attach null", setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, &pn, sizeof pn));
    struct sock_fprog pf = {1, (void *)8};
    res("attach fault", setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, &pf, sizeof pf));
    socklen_t l = 0;
    res("get none", getsockopt(s, SOL_SOCKET, SO_GET_FILTER, NULL, &l));
    printf("len %u\n", l);
    struct sock_filter three[] = {BPF_STMT(BPF_LD | BPF_IMM, 7), BPF_STMT(BPF_ALU | BPF_ADD | BPF_K, 1),
                                  BPF_STMT(BPF_RET | BPF_A, 0)};
    res("attach", attach(s, three, 3));
    l = 0;
    res("get count", getsockopt(s, SOL_SOCKET, SO_GET_FILTER, NULL, &l));
    printf("len %u\n", l);
    struct sock_filter got[8];
    l = 2;
    res("get small", getsockopt(s, SOL_SOCKET, SO_GET_FILTER, got, &l));
    l = 8;
    res("get", getsockopt(s, SOL_SOCKET, SO_GET_FILTER, got, &l));
    printf("len %u code %x k %u code %x\n", l, got[0].code, got[0].k, got[2].code);
    int v;
    l = sizeof v;
    getsockopt(s, SOL_SOCKET, SO_LOCK_FILTER, &v, &l);
    printf("lock %d len %u\n", v, l);
    res("lock", setsockopt(s, SOL_SOCKET, SO_LOCK_FILTER, &one, 4));
    res("attach locked", attach(s, all, 1));
    res("detach locked", setsockopt(s, SOL_SOCKET, SO_DETACH_FILTER, &zero, 4));
    res("unlock", setsockopt(s, SOL_SOCKET, SO_LOCK_FILTER, &zero, 4));
    res("relock", setsockopt(s, SOL_SOCKET, SO_LOCK_FILTER, &one, 4));
    l = sizeof v;
    getsockopt(s, SOL_SOCKET, SO_LOCK_FILTER, &v, &l);
    printf("lock %d\n", v);
    close(s);
    s = socket(AF_UNIX, SOCK_DGRAM, 0);
    attach(s, all, 1);
    res("detach", setsockopt(s, SOL_SOCKET, SO_DETACH_FILTER, &zero, 4));
    res("detach again", setsockopt(s, SOL_SOCKET, SO_DETACH_FILTER, &zero, 4));
    res("attach bpf bad fd", setsockopt(s, SOL_SOCKET, SO_ATTACH_BPF, &(int){-1}, 4));
    res("attach bpf non-bpf fd", setsockopt(s, SOL_SOCKET, SO_ATTACH_BPF, &s, 4));
    close(s);

    // Verifier.
    struct sock_filter bad_code[] = {{0xffff, 0, 0, 0}, BPF_STMT(BPF_RET | BPF_K, 0)};
    verify("bad code", bad_code, 2);
    struct sock_filter div0[] = {BPF_STMT(BPF_ALU | BPF_DIV | BPF_K, 0), BPF_STMT(BPF_RET | BPF_K, 0)};
    verify("div 0", div0, 2);
    struct sock_filter mod0[] = {BPF_STMT(BPF_ALU | BPF_MOD | BPF_K, 0), BPF_STMT(BPF_RET | BPF_K, 0)};
    verify("mod 0", mod0, 2);
    struct sock_filter shift[] = {BPF_STMT(BPF_ALU | BPF_LSH | BPF_K, 32), BPF_STMT(BPF_RET | BPF_K, 0)};
    verify("shift 32", shift, 2);
    struct sock_filter jmp[] = {BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0), BPF_STMT(BPF_RET | BPF_K, 0)};
    verify("jump out", jmp, 2);
    struct sock_filter ja[] = {BPF_STMT(BPF_JMP | BPF_JA, 1), BPF_STMT(BPF_RET | BPF_K, 0)};
    verify("ja out", ja, 2);
    struct sock_filter noret[] = {BPF_STMT(BPF_LD | BPF_IMM, 0)};
    verify("no ret", noret, 1);
    struct sock_filter mem[] = {BPF_STMT(BPF_LD | BPF_MEM, 0), BPF_STMT(BPF_RET | BPF_A, 0)};
    verify("mem unset", mem, 2);
    struct sock_filter mem16[] = {BPF_STMT(BPF_ST, 16), BPF_STMT(BPF_RET | BPF_A, 0)};
    verify("mem 16", mem16, 2);
    struct sock_filter memok[] = {BPF_STMT(BPF_ST, 3), BPF_STMT(BPF_LD | BPF_MEM, 3), BPF_STMT(BPF_RET | BPF_A, 0)};
    verify("mem ok", memok, 3);
    struct sock_filter anc[] = {BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF + 2), BPF_STMT(BPF_RET | BPF_A, 0)};
    verify("bad ancillary", anc, 2);
    struct sock_filter anc_ind[] = {BPF_STMT(BPF_LD | BPF_W | BPF_IND, SKF_AD_OFF + 2), BPF_STMT(BPF_RET | BPF_A, 0)};
    verify("ind ancillary", anc_ind, 2);
    struct sock_filter big[4097];
    for (int i = 0; i < 4097; i++)
        big[i] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, 0);
    verify("4096", big, 4096);
    verify("4097", big, 4097);

    // Unix datagrams and seqpacket: trimmed, dropped; streams unfiltered.
    char b[64];
    int types[] = {SOCK_DGRAM, SOCK_SEQPACKET, SOCK_STREAM};
    for (int t = 0; t < 3; t++) {
        int sv[2];
        socketpair(AF_UNIX, types[t], 0, sv);
        attach(sv[0], trunc, 1);
        int n = send(sv[1], "hello", 5, 0);
        int r = recv(sv[0], b, sizeof b, MSG_DONTWAIT);
        printf("type %d trunc: sent %d got %d\n", types[t], n, r);
        attach(sv[0], drop, 1);
        n = send(sv[1], "hello", 5, 0);
        r = recv(sv[0], b, sizeof b, MSG_DONTWAIT);
        printf("type %d drop: sent %d got %d %s\n", types[t], n, r, r < 0 ? strerrorname_np(errno) : "");
        // Payload test: keep datagrams starting with 'k'.
        struct sock_filter k[] = {BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 0), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 'k', 0, 1),
                                  BPF_STMT(BPF_RET | BPF_K, 0xffff), BPF_STMT(BPF_RET | BPF_K, 0)};
        attach(sv[0], k, 4);
        send(sv[1], "x1", 2, 0);
        send(sv[1], "k2", 2, 0);
        r = recv(sv[0], b, sizeof b, MSG_DONTWAIT);
        printf("type %d match: %d %.*s\n", types[t], r, r > 0 ? r : 0, b);
        // Ancillary: no device on unix sockets drops; protocol is 0.
        struct sock_filter ifx[] = {BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF + SKF_AD_IFINDEX), BPF_STMT(BPF_RET | BPF_K, 0xffff)};
        attach(sv[0], ifx, 2);
        send(sv[1], "i", 1, 0);
        r = recv(sv[0], b, sizeof b, MSG_DONTWAIT);
        printf("type %d ifindex: %d\n", types[t], r);
        struct sock_filter pr[] = {BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF + SKF_AD_PROTOCOL), BPF_STMT(BPF_ALU | BPF_ADD | BPF_K, 1),
                                   BPF_STMT(BPF_RET | BPF_A, 0)};
        attach(sv[0], pr, 3);
        send(sv[1], "proto", 5, 0);
        r = recv(sv[0], b, sizeof b, MSG_DONTWAIT);
        printf("type %d protocol+1: %d\n", types[t], r);
        // Out-of-range load drops; LEN.
        struct sock_filter oob[] = {BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 100), BPF_STMT(BPF_RET | BPF_K, 0xffff)};
        attach(sv[0], oob, 2);
        send(sv[1], "o", 1, 0);
        r = recv(sv[0], b, sizeof b, MSG_DONTWAIT);
        printf("type %d oob: %d\n", types[t], r);
        struct sock_filter len[] = {BPF_STMT(BPF_LD | BPF_W | BPF_LEN, 0), BPF_STMT(BPF_ALU | BPF_SUB | BPF_K, 2),
                                    BPF_STMT(BPF_RET | BPF_A, 0)};
        attach(sv[0], len, 3);
        send(sv[1], "length", 6, 0);
        r = recv(sv[0], b, sizeof b, MSG_DONTWAIT);
        printf("type %d len-2: %d\n", types[t], r);
        close(sv[0]);
        close(sv[1]);
    }

    // UDP: the filter sees the UDP header; the IP header at SKF_NET_OFF.
    int u = socket(AF_INET, SOCK_DGRAM, 0), c = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    bind(u, (void *)&a, sizeof a);
    socklen_t al = sizeof a;
    getsockname(u, (void *)&a, &al);
    unsigned short port = ntohs(a.sin_port);
    struct sock_filter ud[] = {BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 2), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, port, 0, 4),
                               BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 4), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 8 + 4, 0, 2),
                               BPF_STMT(BPF_LD | BPF_B | BPF_ABS, SKF_NET_OFF + 9), BPF_STMT(BPF_RET | BPF_A, 0),
                               BPF_STMT(BPF_RET | BPF_K, 0)};
    res("udp attach", attach(u, ud, 7));
    sendto(c, "abcdefgh", 8, 0, (void *)&a, sizeof a);
    sendto(c, "four", 4, 0, (void *)&a, sizeof a);
    int r = recv(u, b, sizeof b, MSG_DONTWAIT);
    printf("udp: %d %.*s\n", r, r > 0 ? r : 0, b);
    r = recv(u, b, sizeof b, MSG_DONTWAIT);
    printf("udp next: %d %s\n", r, r < 0 ? strerrorname_np(errno) : "");
    struct sock_filter uanc[] = {BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF + SKF_AD_PROTOCOL), BPF_STMT(BPF_ST, 0),
                                 BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF + SKF_AD_IFINDEX), BPF_STMT(BPF_ST, 1),
                                 BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF + SKF_AD_HATYPE), BPF_STMT(BPF_ST, 2),
                                 // keep 8 + protocol/0x100 + ifindex + hatype/0x100
                                 BPF_STMT(BPF_LD | BPF_MEM, 0), BPF_STMT(BPF_ALU | BPF_RSH | BPF_K, 8),
                                 BPF_STMT(BPF_LDX | BPF_MEM, 1), BPF_STMT(BPF_ALU | BPF_ADD | BPF_X, 0),
                                 BPF_STMT(BPF_LDX | BPF_MEM, 2), BPF_STMT(BPF_MISC | BPF_TXA, 0),
                                 BPF_STMT(BPF_ALU | BPF_RSH | BPF_K, 8), BPF_STMT(BPF_ALU | BPF_ADD | BPF_X, 0),
                                 BPF_STMT(BPF_LDX | BPF_MEM, 0), BPF_STMT(BPF_ALU | BPF_RSH | BPF_K, 0),
                                 BPF_STMT(BPF_ALU | BPF_ADD | BPF_K, 8), BPF_STMT(BPF_RET | BPF_A, 0)};
    res("udp anc attach", attach(u, uanc, N(uanc)));
    sendto(c, "0123456789abcdefghijklmnopqrstuvwxyz", 36, 0, (void *)&a, sizeof a);
    r = recv(u, b, sizeof b, MSG_DONTWAIT);
    printf("udp anc: %d\n", r);
    attach(u, trunc, 1);
    sendto(c, "0123456789", 10, 0, (void *)&a, sizeof a);
    r = recv(u, b, sizeof b, MSG_DONTWAIT);
    printf("udp trunc to 3 (cap 8): %d\n", r);
    attach(u, drop, 1);
    sendto(c, "x", 1, 0, (void *)&a, sizeof a);
    r = recv(u, b, sizeof b, MSG_DONTWAIT);
    printf("udp drop: %d %s\n", r, r < 0 ? strerrorname_np(errno) : "");
    close(u);
    close(c);

    // Netlink: acks pass the filter; dumps don't.
    int nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    struct {
        struct nlmsghdr h;
        struct ifinfomsg i;
    } req = {{sizeof req, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, 1, 0}, {0}};
    attach(nl, drop, 1);
    send(nl, &req, sizeof req, 0);
    static char nb[65536];
    r = recv(nl, nb, sizeof nb, MSG_DONTWAIT);
    printf("netlink dump through drop filter: %d\n", r > 0);
    while (recv(nl, nb, sizeof nb, MSG_DONTWAIT) > 0)
        ;
    req.h.nlmsg_type = RTM_NEWLINK + 100;
    req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    send(nl, &req, sizeof req, 0);
    r = recv(nl, nb, sizeof nb, MSG_DONTWAIT);
    printf("netlink error reply through drop filter: %d %s\n", r, r < 0 ? strerrorname_np(errno) : "");
    setsockopt(nl, SOL_SOCKET, SO_DETACH_FILTER, &zero, 4);
    send(nl, &req, sizeof req, 0);
    r = recv(nl, nb, sizeof nb, MSG_DONTWAIT);
    printf("netlink error reply unfiltered: %d\n", r);
    printf("TEST PASS sockfilter\n");
    return 0;
}
