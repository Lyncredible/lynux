// Connections their program has closed: what answers data that still comes, how
// long they wait in FIN-WAIT-2 (TCP_LINGER2, tcp_fin_timeout), and who is reset.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/tcp.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static struct sockaddr_in a;
static int p;
static void wire(int ms) {
    unsigned char b[2000];
    struct sockaddr_ll l;
    struct pollfd q = {p, POLLIN, 0};
    while (poll(&q, 1, ms) == 1) {
        socklen_t n = sizeof l;
        int len = recvfrom(p, b, sizeof b, 0, (void *)&l, &n);
        if (len < 40 || l.sll_pkttype == PACKET_OUTGOING || b[9] != 6)
            continue;
        // Bare ACKs vary with the timing.
        int f = b[33], data = (b[2] << 8 | b[3]) - 20 - (b[32] >> 4) * 4;
        if (!(f & 7) && !data)
            continue;
        printf("  %s:%s%s%s%s %d\n", (b[22] << 8 | b[23]) == ntohs(a.sin_port) ? "closer" : "peer", f & 2 ? " SYN" : "", f & 1 ? " FIN" : "", f & 4 ? " RST" : "", f & 16 ? " ACK" : "", data);
    }
}
static void row(const char *when) {
    char l[300], closer[60] = "", peer[60] = "";
    FILE *f = fopen("/proc/net/tcp", "r");
    fgets(l, sizeof l, f);
    while (fgets(l, sizeof l, f)) {
        unsigned lp, rp, st, uid;
        unsigned long ino;
        sscanf(l, "%*d: %*x:%x %*x:%x %x %*x:%*x %*x:%*x %*x %u %*u %lu", &lp, &rp, &st, &uid, &ino);
        if (st != 10)
            sprintf(lp == ntohs(a.sin_port) ? peer : closer, " %s %u (uid %u, inode %d)", lp == ntohs(a.sin_port) ? "peer" : "closer", st, uid, ino != 0);
    }
    printf("  %s:%s%s%s", when, closer, peer, *closer || *peer ? "" : " none");
    fclose(f);
    int use, orphan, tw;
    f = fopen("/proc/net/sockstat", "r");
    while (fgets(l, sizeof l, f))
        if (sscanf(l, "TCP: inuse %d orphan %d tw %d", &use, &orphan, &tw) == 3)
            printf("; in use %d, orphans %d, waiting %d\n", use, orphan, tw);
    fclose(f);
}
static void state(int s, const char *who) {
    char b[100];
    struct pollfd q = {s, POLLIN | POLLOUT | POLLRDHUP, 0};
    poll(&q, 1, 0);
    int r = recv(s, b, sizeof b, MSG_DONTWAIT), e = errno;
    printf("  %s: poll %x, read %d", who, q.revents, r < 0 ? -e : r);
    r = send(s, "x", 1, MSG_NOSIGNAL | MSG_DONTWAIT), e = errno;
    printf(", write %d\n", r < 0 ? -e : r);
}
static void set(const char *name, const char *v) {
    char path[100];
    snprintf(path, sizeof path, "/proc/sys/net/ipv4/tcp_%s", name);
    int f = open(path, O_WRONLY);
    write(f, v, strlen(v)), close(f);
}
static const char *names[] = {
    "data after the close", "data after both ways are shut", "data in flight at the close", "TCP_LINGER2 1", "TCP_LINGER2 -1", "tcp_fin_timeout 1", "shut down, not closed", "FIN after the close", "to a peer that hears nothing", "data to one shut down for reading", "closed with data to read", "more than the window, then closed", "closed, and the peer never reads",
};
enum { AFTER, SHUT, FLIGHT, LINGER, NEVER, TIMEOUT, HALF, PEERFIN, DEAF, SHUTRD, UNREAD, FULL, STUCK, CASES };
static void run(int k) {
    int l, c, s, v;
    socklen_t n = sizeof a;
    char b[100] = "", big[4096] = "";
    unshare(CLONE_NEWNET);
    struct ifreq i = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
    p = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP));
    ioctl(p, SIOCSIFFLAGS, &i);
    set("early_retrans", "0");
    if (k == TIMEOUT)
        set("fin_timeout", "1");
    if (k == STUCK) // the longest wait between probes
        set("rto_max_ms", "1000");
    if (k == DEAF)
        set("orphan_retries", "2");
    seteuid(1000);
    l = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM, 0);
    a = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    bind(l, (void *)&a, sizeof a), listen(l, 5), getsockname(l, (void *)&a, &n);
    connect(c, (void *)&a, sizeof a), s = accept(l, 0, 0);
    if (k == LINGER || k == NEVER)
        v = k == LINGER ? 1 : -1, setsockopt(c, IPPROTO_TCP, TCP_LINGER2, &v, sizeof v);
    usleep(50000);
    while (recv(p, big, sizeof big, MSG_DONTWAIT) >= 0)
        ;
    if (k == DEAF) {
        struct sock_filter none = BPF_STMT(BPF_RET | BPF_K, 0);
        struct sock_fprog f = {1, &none};
        seteuid(0);
        if (setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, &f, sizeof f))
            printf("  no filter: %d\n", errno);
        seteuid(1000);
    }
    if (k == UNREAD)
        send(s, "abc", 3, 0), usleep(50000);
    if (k == FULL || k == STUCK) {
        fcntl(c, F_SETFL, O_NONBLOCK);
        long all = 0, got = 0;
        for (ssize_t r; (r = send(c, big, sizeof big, 0)) > 0;)
            all += r;
        for (int full = 0; k == STUCK && full < 5;) // the window too
            send(c, big, sizeof big, 0) > 0 ? (full = 0) : (usleep(50000), full++);
        close(c);
        if (k == STUCK) {
            usleep(500000), row("after 0.5 s"), usleep(4500000), row("after 5 s");
            return;
        }
        usleep(100000);
        for (ssize_t r; (r = recv(s, big, sizeof big, 0)) > 0;)
            got += r;
        printf("  all heard: %d\n", got == all);
        state(s, "peer");
        usleep(50000), state(s, "peer");
        return;
    }
    if (k == SHUT || k == HALF)
        shutdown(c, k == HALF ? SHUT_WR : SHUT_RDWR);
    else if (k == SHUTRD)
        shutdown(c, SHUT_RD);
    else if (k == FLIGHT || k == DEAF)
        send(c, "abc", 3, 0), close(c);
    else
        close(c);
    wire(100), row("then");
    if (k == LINGER || k == NEVER || k == TIMEOUT || k == HALF) {
        usleep(700000), row("after 0.8 s");
        usleep(1700000), row("after 2.5 s");
    }
    if (k == PEERFIN) {
        close(s);
        wire(100);
        return;
    }
    if (k == DEAF) {
        usleep(700000), row("after 0.8 s");
        usleep(3000000), row("after 3.8 s");
        // It hears the reset for its own FIN.
        setsockopt(s, SOL_SOCKET, SO_DETACH_FILTER, &v, sizeof v);
        return;
    }
    state(s, "peer"), wire(100), row("then");
    state(s, "peer"), wire(100), row("last");
    if (k == SHUT || k == HALF || k == SHUTRD)
        n = recv(c, b, sizeof b, MSG_DONTWAIT), printf("  closer reads %d\n", (int)n < 0 ? -errno : (int)n), wire(100);
}
int main(void) {
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, 0, _IOFBF, 65536);
    for (int k = 0; k < CASES; k++) {
        printf("case: %s\n", names[k]), fflush(stdout);
        if (!fork())
            run(k), fflush(stdout), _exit(0);
        wait(0);
    }
    puts("TEST PASS tcporphan");
}
