// Socket buffer limits, binding to a device, and unix sockets shut down.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

static const char *err(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }
static int get(int s, int o) {
    int v = -1;
    socklen_t l = sizeof v;
    getsockopt(s, SOL_SOCKET, o, &v, &l);
    return v;
}
static void sysctl(const char *n, const char *v) {
    char p[80];
    snprintf(p, sizeof p, "/proc/sys/net/core/%s", n);
    int f = open(p, O_RDWR);
    char b[32] = "";
    int r = read(f, b, sizeof b - 1);
    b[strcspn(b, "\n")] = 0;
    printf("%s was %s", n, r < 0 ? err(r) : b);
    if (v)
        printf(", write %s: %s", v, err(pwrite(f, v, strlen(v), 0)));
    puts("");
    close(f);
}
static void bufs(const char *what) {
    static const int v[] = {-1, 0, 1, 1000, 1024, 2304, 5000, 100000, 212992, 212993, 10000000, 0x7fffffff};
    static const int o[] = {SO_RCVBUF, SO_SNDBUF, SO_RCVBUFFORCE, SO_SNDBUFFORCE};
    static const char *const n[] = {"rcv", "snd", "rcv force", "snd force"};
    for (int k = 0; k < 4; k++) {
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        printf("%s %s:", what, n[k]);
        for (unsigned i = 0; i < sizeof v / sizeof *v; i++) {
            int r = setsockopt(s, SOL_SOCKET, o[k], &v[i], 4);
            printf(" %s%d", r ? err(r) : "", get(s, k & 1 ? SO_SNDBUF : SO_RCVBUF));
        }
        puts("");
        close(s);
    }
}
static struct sockaddr_in at(int port, const char *a) {
    struct sockaddr_in s = {AF_INET, htons(port)};
    s.sin_addr.s_addr = inet_addr(a);
    return s;
}
static int bound(int ty, const char *dev, int port) {
    int s = socket(AF_INET, ty | SOCK_NONBLOCK, 0);
    int r = setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, dev, strlen(dev) + 1);
    struct sockaddr_in a = at(port, "0.0.0.0");
    printf("device '%s': %s", dev, err(r));
    char n[16] = "?";
    socklen_t l = sizeof n;
    r = getsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, n, &l);
    printf(", get %s '%s' %d, index %d", err(r), l ? n : "", l, get(s, SO_BINDTOIFINDEX));
    printf(", bind %s\n", err(bind(s, (void *)&a, sizeof a)));
    return s;
}
static void un(const char *what, int ty, int how, int ours) {
    int s[2];
    char b[8];
    socketpair(AF_UNIX, ty | SOCK_NONBLOCK, 0, s);
    send(s[0], "ab", 2, 0);
    send(s[1], "cd", 2, 0);
    shutdown(s[ours ? 0 : 1], how);
    int r = send(s[0], "x", 1, MSG_NOSIGNAL);
    printf("%s, %s shut %d: send %s", what, ours ? "own" : "peer", how, err(r));
    for (int k = 0; k < 2; k++) {
        r = recv(s[0], b, 8, 0);
        printf(", recv %s %d", err(r), r);
    }
    struct pollfd p = {s[0], POLLIN | POLLOUT | POLLRDHUP}, q = {s[1], POLLIN | POLLOUT | POLLRDHUP};
    poll(&p, 1, 0);
    poll(&q, 1, 0);
    printf(", poll %x %x", p.revents, q.revents);
    for (int k = 0; k < 2; k++) {
        r = recv(s[1], b, 8, 0);
        printf(", peer recv %s %d", err(r), r);
    }
    r = send(s[1], "y", 1, MSG_NOSIGNAL);
    printf(", peer send %s\n", err(r));
    close(s[0]);
    close(s[1]);
}

static volatile int pipes;
static void on_pipe(int s) { pipes++; }

int main(void) {
    setbuf(stdout, NULL);
    mkdir("/proc", 0755);
    mount("proc", "/proc", "proc", 0, 0);
    struct ifreq i = {.ifr_name = "lo"};
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    ioctl(s, SIOCGIFFLAGS, &i);
    i.ifr_flags |= IFF_UP;
    ioctl(s, SIOCSIFFLAGS, &i);
    static const char *const names[] = {"rmem_default", "wmem_default", "rmem_max", "wmem_max", "optmem_max"};
    for (int k = 0; k < 5; k++)
        sysctl(names[k], 0);
    printf("defaults: %d %d\n", get(s, SO_RCVBUF), get(s, SO_SNDBUF));
    bufs("at first");
    sysctl("rmem_max", "20000");
    sysctl("wmem_max", "30000");
    sysctl("rmem_max", "100");
    sysctl("wmem_max", "junk");
    sysctl("rmem_max", "20000");
    bufs("lowered");
    sysctl("rmem_default", "50000");
    sysctl("wmem_default", "60000");
    s = socket(AF_INET, SOCK_DGRAM, 0);
    printf("new defaults: udp %d %d", get(s, SO_RCVBUF), get(s, SO_SNDBUF));
    s = socket(AF_UNIX, SOCK_STREAM, 0);
    printf(", unix %d %d", get(s, SO_RCVBUF), get(s, SO_SNDBUF));
    s = socket(AF_INET, SOCK_STREAM, 0);
    printf(", tcp %d %d\n", get(s, SO_RCVBUF), get(s, SO_SNDBUF));
    sysctl("rmem_max", 0);

    int a = bound(SOCK_DGRAM, "lo", 5000), b = bound(SOCK_DGRAM, "lo", 5000);
    int c = bound(SOCK_DGRAM, "", 5000), d = bound(SOCK_DGRAM, "none0", 5001);
    bound(SOCK_DGRAM, "averyveryverylongname", 5002);
    s = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in to = at(5000, "127.0.0.1");
    char z[8];
    printf("send to lo: %s", err(sendto(s, "x", 1, 0, (void *)&to, sizeof to)));
    printf(", bound one reads %s", err(recv(a, z, 8, 0)));
    printf(", other %s\n", err(recv(c, z, 8, 0)));
    int one = 1;
    setsockopt(a, SOL_SOCKET, SO_BINDTODEVICE, "", 0);
    printf("unbound again: index %d\n", get(a, SO_BINDTOIFINDEX));
    printf("by index 1: %s", err(setsockopt(a, SOL_SOCKET, SO_BINDTOIFINDEX, &one, 4)));
    one = 99;
    printf(", 99: %s", err(setsockopt(a, SOL_SOCKET, SO_BINDTOIFINDEX, &one, 4)));
    one = -1;
    printf(", -1: %s", err(setsockopt(a, SOL_SOCKET, SO_BINDTOIFINDEX, &one, 4)));
    one = 0;
    printf(", 0: %s\n", err(setsockopt(a, SOL_SOCKET, SO_BINDTOIFINDEX, &one, 4)));
    static const char *const ty[] = {"", "stream", "dgram", "", "", "seqpacket"};
    for (int t = 1; t <= 5; t += t == 1 ? 1 : 3)
        for (int ours = 0; ours < 2; ours++)
            for (int how = 0; how < 3; how++)
                un(ty[t], t, how, ours);
    // SIGPIPE comes from streams only.
    signal(SIGPIPE, on_pipe);
    for (int t = 1; t <= 5; t += t == 1 ? 1 : 3)
        for (int k = 0; k < 3; k++) {
            int v[2];
            socketpair(AF_UNIX, t, 0, v);
            if (k == 2)
                close(v[1]);
            else
                shutdown(v[k ? 0 : 1], k ? SHUT_WR : SHUT_RD);
            static const char *const how[] = {"peer won't read", "own shut", "peer closed"};
            pipes = 0;
            printf("signals, %s, %s:", ty[t], how[k]);
            printf(" send %s", err(send(v[0], "x", 1, 0)));
            printf(" %d, empty %s", pipes, err(send(v[0], "", 0, 0)));
            printf(" %d, write %s", pipes, err(write(v[0], "x", 1)));
            struct iovec io[2] = {{"a", 1}, {"b", 1}};
            printf(" %d, writev %s", pipes, err(writev(v[0], io, 2)));
            int pp[2];
            pipe(pp);
            write(pp[1], "z", 1);
            printf(" %d, splice %s", pipes, err(splice(pp[0], 0, v[0], 0, 1, 0)));
            printf(" %d\n", pipes);
            close(pp[0]);
        }
    // Waiting when it happens.
    for (int k = 0; k < 5; k++) {
        static char big[4 << 20];
        int v[2];
        socketpair(AF_UNIX, k == 1 ? SOCK_DGRAM : SOCK_STREAM, 0, v);
        if (fork() == 0) {
            usleep(200000);
            shutdown(k == 3 ? v[1] : v[0], k == 2 || k == 4 ? SHUT_WR : SHUT_RD);
            _exit(0);
        }
        alarm(20);
        // A reader shut down by itself (stream, dgram), or whose peer won't
        // write; a sender whose peer won't read, or that won't write itself.
        long r = k >= 3 ? send(v[0], big, sizeof big, MSG_NOSIGNAL) : recv(v[k == 2], z, 8, 0);
        alarm(0);
        printf("waiting %d: %s %d\n", k, err(r), r > 0 && r < sizeof big);
        if (k >= 3)
            printf("then: %s\n", err(send(v[0], big, 1, MSG_NOSIGNAL)));
    }
    if (fork() == 0) {
        setresuid(1000, 1000, 1000);
        s = socket(AF_INET, SOCK_DGRAM, 0);
        int v = 100000;
        printf("user: force %s", err(setsockopt(s, SOL_SOCKET, SO_RCVBUFFORCE, &v, 4)));
        printf(", device %s", err(setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, "lo", 3)));
        printf(", again %s\n", err(setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, "", 1)));
        _exit(0);
    }
    usleep(200000);
    puts("TEST PASS sockbuf");
}
