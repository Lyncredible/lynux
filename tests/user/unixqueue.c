// How much unix sockets take: datagram sizes, queue lengths, send buffers.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <linux/sockios.h>
#include <unistd.h>

static char big[1 << 20], in[1 << 20];
static const int ty[] = {SOCK_STREAM, SOCK_SEQPACKET, SOCK_DGRAM};
static const char *nm[] = {"stream", "seqpacket", "datagram"};
static int pollof(int fd) {
    struct pollfd p = {fd, POLLIN | POLLOUT};
    poll(&p, 1, 0);
    return p.revents;
}
static long res(long r) { return r < 0 ? -errno : r; }
static int fill(int fd, int len, int flags) {
    int n = 0;
    while (send(fd, big, len, MSG_DONTWAIT | flags) == len)
        n++;
    printf(" %d of %d (then %d, poll %x)", n, len, errno, pollof(fd));
    return n;
}
int main(void) {
    int s[2], v;
    socklen_t l;
    setvbuf(stdout, 0, _IOFBF, 65536), signal(SIGPIPE, SIG_IGN);
    for (int i = 0; i < (int)sizeof big; i++)
        big[i] = i * 7 + (i >> 12);
    puts("case: sizes");
    for (int t = 1; t < 3; t++)
        for (int k = 0; k < 7; k++) {
            int len[] = {65536, 65537, 150000, 212900, 212960, 212961, 262144};
            socketpair(AF_UNIX, ty[t], 0, s);
            long w = res(write(s[0], big, len[k])), r = -1;
            if (w > 0)
                r = res(read(s[1], in, sizeof in));
            printf("  %s %d: write %ld read %ld%s", nm[t], len[k], w, r, r > 0 && memcmp(in, big, r) ? " wrong" : "");
            struct iovec o[2] = {{big, 100}, {big + 100, len[k] - 100}}, q[2] = {{in, 70000}, {in + 70000, sizeof in - 70000}};
            w = res(writev(s[0], o, 2)), r = -1;
            if (w > 0)
                r = res(readv(s[1], q, 2));
            printf(", writev %ld readv %ld%s\n", w, r, r > 0 && memcmp(in, big, r) ? " wrong" : "");
            close(s[0]), close(s[1]);
        }
    puts("case: how many fit");
    for (int t = 0; t < 3; t++)
        for (int k = 0; k < 8; k++) {
            int len[] = {1, 100, 1000, 4000, 10000, 30000, 60000, 100000};
            if (t == 0 && k == 0)
                continue;
            socketpair(AF_UNIX, ty[t], 0, s);
            printf("  %s:", nm[t]);
            fill(s[0], len[k], 0);
            ioctl(s[0], SIOCOUTQ, &v), printf(" outq %d", v);
            read(s[1], in, len[k]), printf(", one read: poll %x,", pollof(s[0])), fill(s[0], len[k], 0);
            puts("");
            close(s[0]), close(s[1]);
        }
    puts("case: SO_SNDBUF");
    for (int t = 0; t < 3; t++)
        for (int k = 0; k < 4; k++) {
            int b[] = {1, 5000, 50000, 1000000};
            socketpair(AF_UNIX, ty[t], 0, s);
            printf("  %s %d:", nm[t], b[k]);
            setsockopt(s[0], SOL_SOCKET, SO_SNDBUF, &b[k], 4), l = 4, getsockopt(s[0], SOL_SOCKET, SO_SNDBUF, &v, &l), printf(" now %d,", v);
            fill(s[0], 1000, 0), printf(", large %ld\n", res(send(s[0], big, 300000, MSG_DONTWAIT)));
            close(s[0]), close(s[1]);
        }
    puts("case: a named receiver");
    struct sockaddr_un a = {AF_UNIX, "/tmp/uq"};
    int r = socket(AF_UNIX, SOCK_DGRAM, 0), c = socket(AF_UNIX, SOCK_DGRAM, 0), d = socket(AF_UNIX, SOCK_DGRAM, 0), n = 0;
    bind(r, (void *)&a, sizeof a), connect(c, (void *)&a, sizeof a);
    fill(c, 10, 0), printf("\n  unconnected: poll %x, sendto %ld\n", pollof(d), res(sendto(d, big, 10, MSG_DONTWAIT, (void *)&a, sizeof a)));
    recv(r, in, 100, 0), printf("  one read: poll %x %x", pollof(c), pollof(d)), fill(c, 10, 0), puts("");
    while (recv(r, in, 100, MSG_DONTWAIT) > 0)
        n++;
    printf("  had %d\n", n);
    // A sender that waits is woken by a read, or by the end of the receiver.
    fill(c, 10, 0), puts(""), fflush(stdout);
    for (int k = 0; k < 2; k++) {
        if (!fork()) {
            struct pollfd p = {c, POLLOUT};
            close(r);
            if (k == 0)
                printf("  poll %d", poll(&p, 1, 1000)), printf(" %x", p.revents);
            printf("  send %ld\n", res(send(c, big, 10, 0))), fflush(stdout), _exit(0);
        }
        usleep(100000);
        k ? close(r) : recv(r, in, 100, 0);
        wait(0);
    }
    puts("case: to itself");
    unlink("/tmp/uq"), r = socket(AF_UNIX, SOCK_DGRAM, 0), bind(r, (void *)&a, sizeof a), connect(r, (void *)&a, sizeof a), printf(" "), fill(r, 10, 0), puts("");
    puts("case: max_dgram_qlen");
    FILE *f = fopen("/proc/sys/net/unix/max_dgram_qlen", "r+");
    printf("  is %d\n", f && fscanf(f, "%d", &v) == 1 ? v : -1);
    if (f)
        fclose(f), f = fopen("/proc/sys/net/unix/max_dgram_qlen", "w"), fputs("3", f), fclose(f);
    unlink("/tmp/uq"), r = socket(AF_UNIX, SOCK_DGRAM, 0), bind(r, (void *)&a, sizeof a), c = socket(AF_UNIX, SOCK_DGRAM, 0), connect(c, (void *)&a, sizeof a), printf("  new receiver:"), fill(c, 10, 0), puts("");
    puts("case: one read, one message");
    struct sockaddr_in u = {AF_INET, htons(7010), {htonl(INADDR_LOOPBACK)}};
    int us = socket(AF_INET, SOCK_DGRAM, 0);
    bind(us, (void *)&u, sizeof u), connect(us, (void *)&u, sizeof u), printf("  UDP write of 70000: %ld\n", res(write(us, big, 70000)));
    socketpair(AF_UNIX, SOCK_DGRAM, 0, s);
    int fds[] = {us, s[0]}, rds[] = {us, s[1]};
    for (int k = 0; k < 2; k++) {
        struct iovec w[3] = {{big, 30}, {big + 30, 0}, {big + 30, 70}}, q[2] = {{in, 50}, {in + 50, 500}};
        memset(in, 0, 600), printf("  writev %ld", res(writev(fds[k], w, 3))), write(fds[k], "second", 6), printf(", readv %ld", res(readv(rds[k], q, 2)));
        printf(" %s", memcmp(in, big, 100) ? "wrong" : "right"), q[1].iov_len = 0, q[0].iov_len = 3, printf(", cut to %ld", res(readv(rds[k], q, 2))), printf(", none left %d\n", pollof(rds[k]) & POLLIN);
    }
    puts("TEST PASS unixqueue");
}
