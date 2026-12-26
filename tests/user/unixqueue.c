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
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <linux/sockios.h>
#include <time.h>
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
    puts("case: large");
    enum { MB = 1 << 20 };
    char *huge = mmap(0, 40 * MB, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0), *hin = huge + 20 * MB;
    memset(huge, 'h', 20 * MB), huge[3 * MB - 1] = 'e';
    socketpair(AF_UNIX, SOCK_DGRAM, 0, s), v = 8 * MB, setsockopt(s[0], SOL_SOCKET, SO_SNDBUFFORCE, &v, 4);
    write(s[0], huge, 120000), ioctl(s[0], SIOCOUTQ, &v), printf("  120000 bytes are %d\n", v), recv(s[1], hin, 20 * MB, 0);
    struct iovec hv = {hin, 20 * MB};
    struct msghdr hm = {.msg_iov = &hv, .msg_iovlen = 1};
    for (int k = 0; k < 4; k++) {
        printf("  send %ld", res(send(s[0], huge, 3 * MB, 0))), memset(hin, 0, 3 * MB);
        long g = k == 0 ? recv(s[1], hin, 20 * MB, 0) : k == 1 ? recvmsg(s[1], &hm, 0) : k == 2 ? read(s[1], hin, 20 * MB) : recv(s[1], hin, 20 * MB, MSG_PEEK);
        printf(", got %ld %s\n", res(g), hin[3 * MB - 1] == 'e' ? "right" : "wrong");
    }
    recv(s[1], hin, 10, 0), printf("  send of 20 MB %ld", res(send(s[0], huge, 20 * MB, 0))), printf(", write %ld\n", res(write(s[0], huge, 20 * MB)));
    printf("  none there: recv %ld", res(recv(s[1], hin, 20 * MB, MSG_DONTWAIT)));
    setsockopt(s[1], SOL_SOCKET, SO_RCVTIMEO, &(struct timeval){0, 50000}, sizeof(struct timeval)), printf(", with a timeout %ld\n", res(read(s[1], hin, 20 * MB)));
    // A receive that waits 150 ms for it, without using the CPU (110 ms:
    // time the host takes from the VM counts too).
    for (int k = 0; k < 8; k++) {
        const char *w[] = {"recv", "recvmsg", "read", "readv", "recv, shut down", "UDP recv", "UDP recv, shut down", "UDP, two readers"};
        int udp = k > 4, from, to, st;
        struct timespec t0, t1;
        if (udp) {
            struct sockaddr_in i = {AF_INET, htons(7020 + k), {htonl(INADDR_LOOPBACK)}};
            from = to = socket(AF_INET, SOCK_DGRAM, 0), bind(to, (void *)&i, sizeof i), connect(to, (void *)&i, sizeof i);
        } else
            socketpair(AF_UNIX, k & 1 ? SOCK_SEQPACKET : SOCK_DGRAM, 0, s), from = s[0], to = s[1], v = 8 * MB, setsockopt(from, SOL_SOCKET, SO_SNDBUFFORCE, &v, 4);
        fflush(stdout);
        pid_t c = fork();
        if (!c) {
            for (int j = 0; j < (k == 7 ? 2 : 1); j++)
                usleep(150000), k == 4 || k == 6 ? shutdown(to, SHUT_RD) : send(from, huge, udp ? 60000 : 3 * MB, 0);
            _exit(0);
        }
        if (k == 7 && !fork())
            alarm(3), recv(to, hin, 20 * MB, 0), _exit(0);
        struct iovec two[2] = {{hin, 5}, {hin + 5, 20 * MB - 5}};
        hm.msg_iov = two, hm.msg_iovlen = 2, memset(hin, 0, 3 * MB), alarm(5);
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t0);
        long g = k == 1 ? recvmsg(to, &hm, 0) : k == 2 ? read(to, hin, 20 * MB) : k == 3 ? readv(to, two, 2) : recv(to, hin, 20 * MB, 0);
        g = res(g), clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t1), alarm(0);
        printf("  waiting %s: %ld %s, CPU %d\n", w[k], g, udp || k == 4 || hin[3 * MB - 1] == 'e' ? "right" : "wrong", (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000 > 110);
        while (wait(&st) > 0)
            ;
        close(from), udp ? 0 : close(to);
    }
    // Ready, but nothing for this receive.
    for (int k = 0; k < 4; k++) {
        int from, to, udp = k > 1, off = 0;
        struct timespec t0, t1;
        if (udp) {
            struct sockaddr_in i = {AF_INET, htons(7030 + k), {htonl(INADDR_LOOPBACK)}};
            from = to = socket(AF_INET, SOCK_DGRAM, 0), bind(to, (void *)&i, sizeof i), connect(to, (void *)&i, sizeof i);
        } else
            socketpair(AF_UNIX, SOCK_DGRAM, 0, s), from = s[0], to = s[1];
        setsockopt(to, SOL_SOCKET, SO_PEEK_OFF, &off, 4), send(from, big, 10, 0), usleep(20000);
        printf("  %s peek %ld", udp ? "UDP" : "unix", res(recv(to, hin, 100000, MSG_PEEK))), fflush(stdout);
        if (k & 1)
            setsockopt(to, SOL_SOCKET, SO_RCVTIMEO, &(struct timeval){0, 150000}, sizeof(struct timeval));
        else if (!fork())
            usleep(150000), send(from, big, 20, 0), _exit(0);
        alarm(3), clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t0);
        printf(", %s %ld", k & 1 ? "with a timeout" : "then", res(recv(to, hin, 100000, MSG_PEEK)));
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t1), alarm(0), printf(", CPU %d\n", (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000 > 110);
        k & 1 ? 0 : wait(0), close(from), udp ? 0 : close(to);
    }
    socketpair(AF_UNIX, SOCK_STREAM, 0, s), fflush(stdout);
    if (!fork()) {
        long t = 0, g;
        close(s[0]);
        while ((g = read(s[1], hin, 20 * MB)) > 0)
            t += g;
        printf("  a stream gave %ld\n", t), fflush(stdout), _exit(0);
    }
    close(s[1]), v = send(s[0], huge, 20 * MB, 0), close(s[0]), wait(0), printf("  sent %d\n", v);
    puts("case: a sender that waits");
    for (int k = 0; k < 3; k++) {
        int o[2], st;
        unlink("/tmp/uq"), r = socket(AF_UNIX, SOCK_DGRAM, 0), bind(r, (void *)&a, sizeof a), socketpair(AF_UNIX, SOCK_DGRAM, 0, o);
        v = 4096, setsockopt(o[0], SOL_SOCKET, SO_SNDBUF, &v, 4);
        while (send(o[0], big, 1000, MSG_DONTWAIT) > 0)
            ;
        fflush(stdout);
        pid_t c = fork();
        if (!c) {
            struct pollfd p = {o[0], POLLOUT};
            alarm(3);
            if (k == 2)
                printf("  poll %d", poll(&p, 1, 2000)), printf(" %x\n", p.revents);
            else
                printf("  send %ld\n", res(send(o[0], big, 1000, 0)));
            fflush(stdout), _exit(0);
        }
        usleep(100000);
        if (k == 0)
            recv(o[1], in, 1000, 0);
        else
            v = 100000, setsockopt(o[0], SOL_SOCKET, SO_SNDBUF, &v, 4);
        waitpid(c, &st, 0), printf("  %s: %s\n", k ? "a larger SO_SNDBUF" : "a read", WIFSIGNALED(st) ? "still waits" : "woken"), close(o[0]), close(o[1]), close(r);
    }
    puts("TEST PASS unixqueue");
}
