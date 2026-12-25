// Notifications come in the order things happened, and before the ack: two
// threads add and delete one address while each looks for its own change.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_addr.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define ROUNDS 3000
static int late, order, lost, on = -1;
static volatile int done;

static int sock(int groups) {
    int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    struct sockaddr_nl a = {.nl_family = AF_NETLINK, .nl_groups = groups};
    bind(s, (void *)&a, sizeof a);
    return s;
}
static int change(int s, int add, int seq) {
    struct {
        struct nlmsghdr h;
        struct ifaddrmsg a;
        struct rtattr r;
        unsigned ip;
    } q = {{sizeof q, add ? RTM_NEWADDR : RTM_DELADDR, NLM_F_REQUEST | NLM_F_ACK | (add ? NLM_F_CREATE | NLM_F_EXCL : 0), seq},
           {AF_INET, 24, 0, 0, 1}, {8, IFA_LOCAL}, inet_addr("10.1.0.1")};
    char b[4096];
    send(s, &q, sizeof q, 0);
    recv(s, b, sizeof b, 0);
    return ((struct nlmsgerr *)NLMSG_DATA((struct nlmsghdr *)b))->error;
}
// Whether change `seq` of port `pid` is among what `m` has now.
static int heard(int m, unsigned pid, unsigned seq) {
    char b[4096];
    int r = 0;
    while (recv(m, b, sizeof b, MSG_DONTWAIT) > 0) {
        struct nlmsghdr *h = (void *)b;
        r |= h->nlmsg_pid == pid && h->nlmsg_seq == seq;
    }
    return r;
}
static void *worker(void *add) {
    int s = sock(0), m = sock(RTMGRP_IPV4_IFADDR);
    struct sockaddr_nl a;
    socklen_t l = sizeof a;
    getsockname(s, (void *)&a, &l);
    for (int i = 1; i <= ROUNDS; i++) {
        if (change(s, add != 0, i) == 0 && !heard(m, a.nl_pid, i))
            __sync_fetch_and_add(&late, 1);
        else
            heard(m, 0, 0);
    }
    return 0;
}
static void *monitor(void *p) {
    int m = *(int *)p;
    char b[4096];
    for (;;) {
        int n = recv(m, b, sizeof b, MSG_DONTWAIT);
        if (n < 0 && errno == ENOBUFS)
            lost++;
        else if (n < 0 && done)
            return 0;
        else if (n > 0) {
            int now = ((struct nlmsghdr *)b)->nlmsg_type == RTM_NEWADDR;
            order += now == on;
            on = now;
        }
    }
}
int main(void) {
    setbuf(stdout, NULL);
    unshare(CLONE_NEWNET);
    struct ifreq r = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    ioctl(socket(AF_INET, SOCK_DGRAM, 0), SIOCSIFFLAGS, &r);
    int m = sock(RTMGRP_IPV4_IFADDR);
    pthread_t t[3];
    pthread_create(&t[2], 0, monitor, &m);
    pthread_create(&t[0], 0, worker, (void *)1);
    pthread_create(&t[1], 0, worker, 0);
    pthread_join(t[0], 0);
    pthread_join(t[1], 0);
    done = 1;
    pthread_join(t[2], 0);
    int s = sock(0), left = change(s, 0, 1) == 0;
    printf("after the ack: %d\nout of order: %d\nlost: %d\nlast heard: %s\n", late, order, lost,
           on == left ? "right" : "wrong");
    puts(late || order || on != left ? "TEST FAIL rtorder" : "TEST PASS rtorder");
}
