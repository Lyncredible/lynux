// A full neighbour table whose entries are asked for without end leaves the
// CPU that runs the timers to its tasks.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
static double t(void) { struct timespec s; clock_gettime(CLOCK_MONOTONIC, &s); return s.tv_sec + s.tv_nsec / 1e9; }
static long spin(const char *w) {
    double e = t() + 1, last = t(), gap = 0; long n = 0;
    while (last < e) { double x = t(); if (x - last > gap) gap = x - last; last = x; n++; }
    printf("%s: %ld rounds, longest gap %.3f ms\n", w, n, gap * 1e3);
    return n;
}
static void set(const char *k, const char *v) {
    char p[99]; sprintf(p, "/proc/sys/net/ipv6/neigh/lo/%s", k);
    int f = open(p, O_WRONLY); if (write(f, v, strlen(v)) < 0) perror(p); close(f);
}
// A table on lo as full as can be, in a namespace of its own if `apart`.
static int fill(int apart) {
    if (apart && unshare(CLONE_NEWNET))
        return -1;
    int s = socket(AF_INET, SOCK_DGRAM, 0), nl = socket(AF_NETLINK, SOCK_RAW, 0), ok = 0;
    struct ifreq q = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    ioctl(s, SIOCSIFFLAGS, &q);
    set("ucast_solicit", "0"), set("app_solicit", "2147483647"), set("retrans_time_ms", "0"), set("interval_probe_time_ms", "1");
    for (int i = 0; i < 6200; i++) {
        struct {
            struct nlmsghdr h;
            struct ndmsg d;
            struct rtattr a;
            unsigned char ip[16];
            struct rtattr b;
            unsigned char m[8];
        } r = {{sizeof r - 2, RTM_NEWNEIGH, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE, 0, 0}, {.ndm_family = AF_INET6, .ndm_ifindex = 1, .ndm_state = NUD_PROBE, .ndm_flags = NTF_EXT_LEARNED}, {20, NDA_DST}, {0xfd, [14] = i >> 8, [15] = i}, {10, NDA_LLADDR}, {2}};
        char b[512];
        send(nl, &r, sizeof r - 2, 0), recv(nl, b, sizeof b, 0);
        ok += *(int *)(b + 16) == 0;
    }
    for (int i = 0; i < 20; i++) {
        struct sockaddr_nl a = {AF_NETLINK, 0, 0, RTMGRP_NEIGH};
        bind(socket(AF_NETLINK, SOCK_RAW, 0), (void *)&a, sizeof a);
    }
    return ok;
}
int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 1024);
    cpu_set_t c;
    CPU_ZERO(&c);
    CPU_SET(0, &c);
    sched_setaffinity(0, sizeof c, &c);
    long idle = spin("idle");
    int ok = fill(0);
    printf("added %d\n", ok);
    long one = spin("full, 20 listen");
    int p[2];
    if (pipe(p))
        return 1;
    for (int i = 0; i < 15; i++)
        if (!fork()) {
            int n = fill(1);
            if (write(p[1], &n, 4) == 4)
                pause();
            _exit(1);
        }
    for (int i = 0, n; i < 15; i++)
        if (read(p[0], &n, 4) != 4 || n < 1000)
            printf("another: %d\n", n), ok = 0;
    long all = spin("16 of them");
    if (ok > 1000 && one > idle / 2 && all > idle / 2)
        puts("TEST PASS neighload");
}
