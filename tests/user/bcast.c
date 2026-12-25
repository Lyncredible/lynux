// Broadcast sends need SO_BROADCAST; who hears them.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }
static struct sockaddr_in ad(const char *a, int port) {
    struct sockaddr_in s = {AF_INET, htons(port)};
    s.sin_addr.s_addr = inet_addr(a);
    return s;
}
static int conn(int s, const char *a) {
    struct sockaddr_in to = ad(a, 7001);
    return connect(s, (void *)&to, sizeof to);
}
static int to(int s, const char *a) {
    struct sockaddr_in to = ad(a, 7001);
    return sendto(s, "x", 1, 0, (void *)&to, sizeof to);
}
int main(void) {
    setbuf(stdout, NULL);
    struct ifreq q = {.ifr_name = "lo"};
    int c = socket(AF_INET, SOCK_DGRAM, 0), on = 1, off = 0;
    ioctl(c, SIOCGIFFLAGS, &q);
    q.ifr_flags |= IFF_UP;
    ioctl(c, SIOCSIFFLAGS, &q);
    strcpy(q.ifr_name, "eth0");
    ioctl(c, SIOCGIFFLAGS, &q);
    q.ifr_flags |= IFF_UP;
    ioctl(c, SIOCSIFFLAGS, &q);
    // Where the kernel comes up without an address: what Lynux has.
    struct sockaddr_in a = ad("10.0.2.15", 0);
    memcpy(&q.ifr_addr, &a, sizeof a);
    ioctl(c, SIOCSIFADDR, &q);
    a = ad("255.255.255.0", 0);
    memcpy(&q.ifr_addr, &a, sizeof a);
    ioctl(c, SIOCSIFNETMASK, &q);
    struct rtentry rt;
    memset(&rt, 0, sizeof rt);
    a = ad("0.0.0.0", 0);
    memcpy(&rt.rt_dst, &a, sizeof a);
    memcpy(&rt.rt_genmask, &a, sizeof a);
    a = ad("10.0.2.2", 0);
    memcpy(&rt.rt_gateway, &a, sizeof a);
    rt.rt_flags = RTF_UP | RTF_GATEWAY;
    ioctl(c, SIOCADDRT, &rt);
    static const char *const t[] = {"255.255.255.255", "10.0.2.255", "10.0.2.0", "127.255.255.255", "0.0.0.0", "10.0.2.15"};
    int s[3];
    static const char *const at[] = {"0.0.0.0", "10.0.2.15", "10.0.2.255"};
    for (int i = 0; i < 3; i++) {
        s[i] = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
        setsockopt(s[i], SOL_SOCKET, SO_REUSEADDR, &on, 4);
        a = ad(at[i], 7001);
        printf("bind %s: %s\n", at[i], err(bind(s[i], (void *)&a, sizeof a)));
    }
    for (int b = 0; b < 2; b++)
        for (int i = 0; i < 6; i++) {
            int u = socket(AF_INET, SOCK_DGRAM, 0);
            setsockopt(u, SOL_SOCKET, SO_BROADCAST, b ? &on : &off, 4);
            printf("broadcast %d to %s: send %s", b, t[i], err(to(u, t[i])));
            printf(", connect %s", err(conn(u, t[i])));
            struct sockaddr_in me = {0};
            socklen_t l = sizeof me;
            getsockname(u, (void *)&me, &l);
            printf(" from %s", inet_ntoa(me.sin_addr));
            printf(", send %s, heard", err(send(u, "y", 1, 0)));
            usleep(20000);
            for (int k = 0; k < 3; k++) {
                char z[8];
                struct sockaddr_in f;
                l = sizeof f;
                while (recvfrom(s[k], z, 8, 0, (void *)&f, &l) > 0)
                    printf(" %d%c", k, z[0]);
            }
            puts("");
            close(u);
        }
    int r = socket(AF_INET, SOCK_RAW, 253);
    printf("raw: %s", err(to(r, t[0])));
    printf(", %s", err(to(r, t[1])));
    setsockopt(r, SOL_SOCKET, SO_BROADCAST, &on, 4);
    printf(", with it %s\n", err(to(r, t[1])));
    int st = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    printf("tcp: %s", err(conn(st, t[0])));
    printf(", %s", err(conn(st, t[1])));
    st = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    printf(", bind %s", (a = ad(t[1], 7005), err(bind(st, (void *)&a, sizeof a))));
    a = ad(t[0], 7005);
    printf(", %s\n", err(bind(st, (void *)&a, sizeof a)));
    int d = socket(AF_INET, SOCK_DGRAM, 0);
    printf("dontroute %s", err(setsockopt(d, SOL_SOCKET, SO_DONTROUTE, &on, 4)));
    printf(": far %s", err(to(d, "8.8.8.8")));
    printf(", near %s", err(to(d, "10.0.2.2")));
    printf(", flag %s\n", (a = ad("8.8.8.8", 7001), err(sendto(d, "x", 1, MSG_DONTROUTE, (void *)&a, sizeof a))));
    // Off the subnet: the address the route picks, and it stays.
    d = socket(AF_INET, SOCK_DGRAM, 0);
    printf("off subnet %s", err(conn(d, "8.8.8.8")));
    struct sockaddr_in me;
    socklen_t l = sizeof me;
    getsockname(d, (void *)&me, &l);
    printf(" from %s", inet_ntoa(me.sin_addr));
    printf(", unknown option, length -1: %s\n", err(setsockopt(d, IPPROTO_IP, 999, &on, -1)));
    // A socket connected to a sender doesn't hear its broadcasts.
    int p = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    int w = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    setsockopt(p, SOL_SOCKET, SO_REUSEADDR, &on, 4);
    setsockopt(w, SOL_SOCKET, SO_REUSEADDR, &on, 4);
    a = ad("0.0.0.0", 7009);
    bind(p, (void *)&a, sizeof a);
    bind(w, (void *)&a, sizeof a);
    d = socket(AF_INET, SOCK_DGRAM, 0);
    setsockopt(d, SOL_SOCKET, SO_BROADCAST, &on, 4);
    a = ad("127.0.0.1", 7010);
    bind(d, (void *)&a, sizeof a);
    connect(p, (void *)&a, sizeof a);
    a = ad("127.255.255.255", 7009);
    printf("off its peer: %s", err(sendto(d, "x", 1, 0, (void *)&a, sizeof a)));
    usleep(20000);
    char z[4];
    printf(", connected %s", err(recv(p, z, 4, 0)));
    printf(", other %s\n", err(recv(w, z, 4, 0)));
    // A loopback source doesn't leave by eth0.
    d = socket(AF_INET, SOCK_DGRAM, 0);
    printf("loopback source: connect %s", err(conn(d, "127.0.0.1")));
    printf(", send off %s, connect off %s", err(to(d, "8.8.8.8")), err(conn(d, "8.8.8.8")));
    printf(", to eth0's %s\n", err(to(d, "10.0.2.15")));
    for (int i = 0; i < 2; i++) {
        d = socket(AF_INET, i ? SOCK_STREAM | SOCK_NONBLOCK : SOCK_DGRAM, 0);
        a = ad("127.0.0.1", 0);
        bind(d, (void *)&a, sizeof a);
        printf("loopback bound: connect off %s", err(conn(d, "8.8.8.8")));
        printf(", near %s\n", err(conn(d, "10.0.2.2")));
    }
    puts("TEST PASS bcast");
}
