// Edge-triggered epoll on TCP, UDP and other network sockets.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <time.h>
#include <termios.h>
#include <sys/un.h>
#include <linux/if_packet.h>
#include <netinet/ip_icmp.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <unistd.h>

static int ep;
static char buf[1 << 20];
static void add(int fd, unsigned ev, unsigned d) {
    if (epoll_ctl(ep, EPOLL_CTL_ADD, fd, &(struct epoll_event){ev, {.u32 = d}}))
        printf(" (add %d)", errno);
}
static void mod(int fd, unsigned ev, unsigned d) { epoll_ctl(ep, EPOLL_CTL_MOD, fd, &(struct epoll_event){ev, {.u32 = d}}); }
static void take(const char *what, int max) {
    struct epoll_event e[16];
    usleep(3000);
    int n = epoll_wait(ep, e, max, 0);
    printf("  %s:", what);
    for (int i = 0; i < n; i++)
        printf(" %d/%x", e[i].data.u32, e[i].events);
    puts(n < 0 ? " error" : "");
}
// Something ready elsewhere.
static void unrelated(void) {
    int e = eventfd(0, 0), p[2];
    eventfd_write(e, 1), pipe(p), write(p[1], "x", 1), read(p[0], buf, 1), close(e), close(p[0]), close(p[1]);
}
static void et(const char *what, int rd, int wr, int n) {
    printf("case: edge, %s\n", what);
    ep = epoll_create1(0), add(rd, EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET, 1);
    take("added", 8), take("again", 8);
    write(wr, buf, n), take("written", 8), take("again", 8), unrelated(), take("something else", 8);
    write(wr, buf, n), take("written more", 8), write(wr, buf, n), write(wr, buf, n), take("twice", 8);
    read(rd, buf, 1), take("read some", 8), fcntl(rd, F_SETFL, O_NONBLOCK);
    while (read(rd, buf, sizeof buf) > 0)
        ;
    take("read all", 8), write(wr, buf, n), read(rd, buf, sizeof buf), take("written and read", 8);
    write(wr, buf, n), take("written", 8), mod(rd, EPOLLIN | EPOLLET, 2), take("MOD", 8), take("again", 8), mod(rd, EPOLLOUT | EPOLLET, 3), take("MOD, out", 8);
    mod(rd, EPOLLIN | EPOLLRDHUP | EPOLLET, 4), take("MOD, in", 8), read(rd, buf, sizeof buf), shutdown(wr, SHUT_WR), take("shut down", 8), close(wr), take("closed", 8), take("again", 8), close(ep);
}
static struct sockaddr_in at(int port) { return (struct sockaddr_in){AF_INET, htons(port), {htonl(INADDR_LOOPBACK)}}; }
static int listener(int port) {
    struct sockaddr_in a = at(port);
    int l = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &(int){1}, 4), bind(l, (void *)&a, sizeof a), listen(l, 5);
    return l;
}
static int conn(int port) {
    struct sockaddr_in a = at(port);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)&a, sizeof a), setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &(int){1}, 4);
    return c;
}
static int udp(int port, int to) {
    struct sockaddr_in a = at(port), b = at(to);
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    bind(u, (void *)&a, sizeof a), to ? connect(u, (void *)&b, sizeof b) : 0;
    return u;
}
#define ALL (EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLPRI | EPOLLET)
// Someone sleeps in epoll_wait as `how` happens; nothing else does for 700 ms.
static void sleeper(const char *what, int how, int events) {
    int l = listener(7200), s = conn(7200), c = accept(l, 0, 0), u = udp(7201, 7202), v = udp(7202, 7201), w = udp(7203, 7998), n = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE), p = socket(AF_PACKET, SOCK_DGRAM, 0), r = socket(AF_PACKET, SOCK_DGRAM, 0);
    struct tpacket_req3 q = {.tp_block_size = 4096, .tp_block_nr = 1, .tp_frame_size = 2048, .tp_frame_nr = 2, .tp_retire_blk_tov = 10000};
    struct sockaddr_ll ll = {.sll_family = AF_PACKET, .sll_protocol = htons(0x88b6), .sll_ifindex = 1, .sll_halen = 6};
    setsockopt(r, SOL_PACKET, PACKET_VERSION, &(int){TPACKET_V3}, 4), setsockopt(r, SOL_PACKET, PACKET_RX_RING, &q, sizeof q), bind(r, (void *)&ll, sizeof ll);
    int on[] = {s, s, s, s, l, u, u, u, w, n, r};
    if (how == 1)
        for (int i = fcntl(s, F_SETFL, O_NONBLOCK); i < 30; i++, usleep(3000))
            while (write(s, buf, 65536) > 0)
                ;
    ep = epoll_create1(0), add(on[how], events, 1);
    pid_t pid = fork();
    if (!pid) {
        struct {
            struct nlmsghdr h;
            struct ifinfomsg i;
        } g = {{sizeof g, RTM_GETLINK, NLM_F_REQUEST, 1, 0}, {.ifi_index = 1}};
        usleep(40000), fcntl(c, F_SETFL, O_NONBLOCK);
        if (how == 0)
            write(c, "x", 1);
        for (int i = 0; how == 1 && i < 60; i++, usleep(3000))
            while (read(c, buf, sizeof buf) > 0)
                ;
        if (how == 2)
            shutdown(c, SHUT_WR);
        if (how == 3)
            connect(c, &(struct sockaddr){AF_UNSPEC}, sizeof(struct sockaddr));
        if (how == 4)
            conn(7200);
        if (how == 5)
            send(v, "x", 1, 0);
        if (how == 6 || how == 7)
            shutdown(u, how == 6 ? SHUT_RD : SHUT_RDWR);
        if (how == 8)
            send(w, "x", 1, 0);
        if (how == 9)
            send(n, &g, sizeof g, 0);
        for (int i = 0; how == 10 && i < 30; i++)
            sendto(p, buf, 200, 0, (void *)&ll, sizeof ll);
        usleep(700000), _exit(0);
    }
    struct epoll_event e = {0};
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int k = epoll_wait(ep, &e, 1, 2000);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    printf("  %s: %d %x%s\n", what, k, k > 0 ? e.events : 0, ms > 500 ? " late" : ms < 20 ? " early" : "");
    waitpid(pid, 0, 0), close(l), close(s), close(c), close(u), close(v), close(w), close(n), close(p), close(r), close(ep);
}
int main(void) {
    setvbuf(stdout, 0, _IONBF, 0), alarm(60), signal(SIGPIPE, SIG_IGN);
    int l = listener(7100), c = conn(7100), u, v, s;
    et("TCP", accept(l, 0, 0), c, 100);
    u = udp(7100, 7101), v = udp(7101, 7100), et("UDP", u, v, 100);
    puts("case: a listener");
    ep = epoll_create1(0), add(l, EPOLLIN | EPOLLET, 1), take("added", 8), conn(7100), take("a connection", 8), take("again", 8), unrelated(), take("something else", 8), conn(7100), take("a second", 8);
    accept(l, 0, 0), take("one accepted", 8), accept(l, 0, 0), take("both", 8), conn(7100), take("a third", 8), shutdown(l, SHUT_RDWR), take("shut down", 8), close(l), close(ep);
    puts("case: a connection being made");
    l = listener(7100), s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in a = at(7100), b = at(7999);
    ep = epoll_create1(0), add(s, ALL, 1), take("new", 8), connect(s, (void *)&a, sizeof a), take("connecting", 8), take("again", 8), c = accept(l, 0, 0), take("accepted", 8), close(s), close(c), close(ep);
    s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0), ep = epoll_create1(0), add(s, ALL, 1), take("another", 8), connect(s, (void *)&b, sizeof b), take("refused", 8), take("again", 8), connect(s, (void *)&b, sizeof b), take("told", 8), close(s), close(ep);
    puts("case: a full TCP connection");
    s = conn(7100), c = accept(l, 0, 0), ep = epoll_create1(0), add(s, EPOLLOUT | EPOLLET, 1), fcntl(s, F_SETFL, O_NONBLOCK), take("added", 8), write(s, buf, 10), take("a little sent", 8), read(c, buf, 10), take("read", 8);
    for (int i = 0; i < 30; i++, usleep(3000))
        while (write(s, buf, 65536) > 0)
            ;
    take("filled", 8), fcntl(c, F_SETFL, O_NONBLOCK), read(c, buf, 100), take("read 100", 8);
    for (int i = 0; i < 60; i++, usleep(3000))
        while (read(c, buf, sizeof buf) > 0)
            ;
    take("emptied", 8), take("again", 8), close(c), close(s), close(ep);
    puts("case: the end of a TCP connection");
    for (int k = 0; k < 6; k++) {
        const char *n[] = {"the peer shuts down", "the peer closes", "a reset", "shut down here for writing", "for reading", "both ways"};
        s = conn(7100), c = accept(l, 0, 0), ep = epoll_create1(0), add(s, ALL, 1), printf(" %s\n", n[k]), take("added", 8);
        if (k == 0)
            shutdown(c, SHUT_WR), take("told", 8), write(s, buf, 1), take("written", 8), close(c), take("closed", 8);
        else if (k == 1)
            close(c), take("told", 8), write(s, buf, 1), take("written", 8), take("again", 8);
        else if (k == 2)
            setsockopt(c, SOL_SOCKET, SO_LINGER, &(struct linger){1, 0}, sizeof(struct linger)), close(c), take("told", 8), take("again", 8), read(s, buf, 1), take("read", 8);
        else
            shutdown(s, k == 3 ? SHUT_WR : k == 4 ? SHUT_RD : SHUT_RDWR), take("told", 8), take("again", 8), write(c, buf, 1), take("the peer writes", 8), close(c), take("the peer closes", 8);
        close(s), close(ep);
    }
    puts("case: urgent data");
    s = conn(7100), c = accept(l, 0, 0), ep = epoll_create1(0), add(s, ALL, 1), take("added", 8), send(c, "u", 1, MSG_OOB), take("sent", 8), take("again", 8), recv(s, buf, 1, MSG_OOB), take("read", 8), send(c, "ab", 2, 0), take("more", 8), close(s), close(c), close(ep), close(l);
    puts("case: UDP");
    ep = epoll_create1(0), u = udp(7102, 0), add(u, ALL, 1), take("new", 8), a = at(7102), v = udp(7103, 0), sendto(v, buf, 1, 0, (void *)&a, sizeof a), take("received", 8), a = at(7103), sendto(u, buf, 1, 0, (void *)&a, sizeof a), take("sent", 8), sendto(u, buf, 1, 0, (void *)&a, sizeof a), sendto(u, buf, 1, 0, (void *)&a, sizeof a), take("two sent", 8), connect(u, (void *)&a, sizeof a), take("connected", 8), shutdown(u, SHUT_RD), take("shut down", 8), shutdown(u, SHUT_WR), take("both ways", 8), close(u), close(v), close(ep);
    u = udp(7102, 7998), ep = epoll_create1(0), add(u, ALL, 1), take("another", 8), send(u, "x", 1, 0), take("an error", 8), take("again", 8), send(u, "x", 1, 0), take("told", 8), close(u), close(ep);
    puts("case: a datagram for one of two");
    u = udp(7104, 0), v = udp(7105, 0), c = udp(7106, 0), ep = epoll_create1(0), add(u, EPOLLIN | EPOLLET, 1), add(v, EPOLLIN | EPOLLET, 2), a = at(7105), sendto(c, buf, 1, 0, (void *)&a, sizeof a), take("the second", 8), a = at(7104), sendto(c, buf, 1, 0, (void *)&a, sizeof a), take("the first", 8), sendto(c, buf, 1, 0, (void *)&a, sizeof a), a = at(7105), sendto(c, buf, 1, 0, (void *)&a, sizeof a), take("both", 8), close(u), close(v), close(ep);
    puts("case: raw sockets");
    u = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP), ep = epoll_create1(0), add(u, ALL, 1), take("added", 8);
    struct icmphdr ih = {.type = 0, .checksum = 0xffff};
    a = at(0), v = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP), sendto(v, &ih, sizeof ih, 0, (void *)&a, sizeof a), take("received", 8), take("again", 8), unrelated(), take("something else", 8), read(u, buf, 99), take("read", 8), close(u), close(v), close(ep);
    puts("case: netlink");
    u = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE), ep = epoll_create1(0), add(u, ALL, 1), take("added", 8);
    struct {
        struct nlmsghdr h;
        struct ifinfomsg i;
    } r = {{sizeof r, RTM_GETLINK, NLM_F_REQUEST, 1, 0}, {.ifi_index = 1}};
    send(u, &r, sizeof r, 0), take("answered", 8), take("again", 8), unrelated(), take("something else", 8), recv(u, buf, sizeof buf, 0), take("read", 8), close(u), close(ep);
    puts("case: packet sockets");
    u = socket(AF_PACKET, SOCK_DGRAM, 0), ep = epoll_create1(0), add(u, ALL, 1), take("added", 8);
    struct sockaddr_ll ll = {.sll_family = AF_PACKET, .sll_protocol = htons(0x88b5), .sll_ifindex = 1, .sll_halen = 6};
    sendto(u, buf, 50, 0, (void *)&ll, sizeof ll), take("sent", 8), v = socket(AF_PACKET, SOCK_DGRAM, htons(0x88b5)), add(v, ALL, 2), take("a second", 8), sendto(u, buf, 50, 0, (void *)&ll, sizeof ll), take("sent to it", 8), take("again", 8), recv(v, buf, 99, 0), take("read", 8), close(u), close(v), close(ep);
    puts("case: a unix datagram socket connects");
    struct sockaddr_un n1 = {AF_UNIX, "\0epn1"}, n2 = {AF_UNIX, "\0epn2"};
    u = socket(AF_UNIX, SOCK_DGRAM, 0), v = socket(AF_UNIX, SOCK_DGRAM, 0), c = socket(AF_UNIX, SOCK_DGRAM, 0), bind(v, (void *)&n1, sizeof n1), bind(c, (void *)&n2, sizeof n2);
    ep = epoll_create1(0), add(u, EPOLLOUT | EPOLLET, 1), take("added", 8), connect(u, (void *)&n1, sizeof n1), take("connected", 8), connect(u, (void *)&n2, sizeof n2), take("to another", 8);
    fcntl(u, F_SETFL, O_NONBLOCK);
    while (send(u, "x", 1, 0) == 1)
        ;
    take("that one full", 8), connect(u, (void *)&n1, sizeof n1), take("to the first", 8), connect(u, &(struct sockaddr){AF_UNSPEC}, sizeof(struct sockaddr)), take("to none", 8), close(u), close(v), close(c), close(ep);
    puts("case: terminal flushes");
    static const int flush[] = {TCIFLUSH, TCOFLUSH, TCIOFLUSH};
    for (int k = 0; k < 6; k++) {
        int m = posix_openpt(O_RDWR | O_NOCTTY), no;
        grantpt(m), unlockpt(m), ioctl(m, TIOCGPTN, &no);
        char name[32];
        snprintf(name, sizeof name, "/dev/pts/%d", no), s = open(name, O_RDWR | O_NOCTTY);
        ep = epoll_create1(0), add(m, EPOLLIN | EPOLLOUT | EPOLLET, 1), add(s, EPOLLIN | EPOLLOUT | EPOLLET, 2), take("added", 8), ioctl(k < 3 ? s : m, TCFLSH, flush[k % 3]);
        printf(" %s %s\n", k < 3 ? "the slave's" : "the master's", k % 3 ? k % 3 > 1 ? "both" : "output" : "input"), take("flushed", 8), close(m), close(s), close(ep);
    }
    static const char *hows[] = {"data", "room", "the peer's end", "a reset", "a connection", "a datagram", "shutdown", "shutdown both ways", "an ICMP error", "netlink's answer", "a full block"};
    for (int k = 0; k < 2; k++) {
        printf("case: asleep in epoll_wait%s\n", k ? ", EPOLLET" : "");
        for (int i = 0; i < 11; i++)
            sleeper(hows[i], i, (i == 1 ? EPOLLOUT : EPOLLIN | EPOLLRDHUP) | (k ? EPOLLET : 0));
    }
    puts("TEST PASS epollnet");
}
