// /proc/sys/net settings that take effect, as on Linux 7.0: ports below
// ip_unprivileged_port_start need CAP_NET_BIND_SERVICE, port 0 picks from
// ip_local_port_range, ping sockets need a group in ping_group_range, and
// a new network namespace starts with the defaults.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                  \
    do {                                                                          \
        if (!(c)) {                                                               \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno); \
            fails++;                                                              \
        }                                                                         \
    } while (0)

static int put(const char *path, const char *v) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -errno;
    int r = write(fd, v, strlen(v)) < 0 ? -errno : 0;
    close(fd);
    return r;
}

static void get(const char *path, char *buf, int n) {
    int fd = open(path, O_RDONLY);
    int r = fd < 0 ? 0 : read(fd, buf, n - 1);
    buf[r > 0 ? r : 0] = 0;
    if (fd >= 0)
        close(fd);
}

// bind(type, port) on 127.0.0.1 (or ::1): 0 or -errno; *got the port.
static int try_bind(int v6, int type, int port, int *got) {
    int s = socket(v6 ? AF_INET6 : AF_INET, type, 0);
    struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_port = htons(port), .sin6_addr = in6addr_loopback};
    struct sockaddr_in a4 = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int r = v6 ? bind(s, (void *)&a6, sizeof a6) : bind(s, (void *)&a4, sizeof a4);
    r = r ? -errno : 0;
    if (!r && got) {
        struct sockaddr_in6 b = {0};
        socklen_t l = sizeof b;
        getsockname(s, (void *)&b, &l);
        *got = ntohs(b.sin6_port); // sin_port and sin6_port share an offset
    }
    close(s);
    return r;
}

// As uid/gid 2000 with no capabilities: the result of f.
static int as_user(int (*f)(void)) {
    pid_t p = fork();
    if (p == 0) {
        setgroups(0, NULL);
        if (setgid(2000) || setuid(2000))
            _exit(99);
        _exit(f());
    }
    int st;
    waitpid(p, &st, 0);
    return WEXITSTATUS(st);
}

static int user_bind80(void) { return -try_bind(0, SOCK_STREAM, 80, NULL); }
static int user_bind80_udp6(void) { return -try_bind(1, SOCK_DGRAM, 80, NULL); }
static int user_bind2000(void) { return -try_bind(0, SOCK_STREAM, 2000, NULL); }
static int user_ping(void) {
    int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    return s < 0 ? errno : 0;
}

int main(void) {
    char b[64];
    int s;
    // lo is down at boot on Linux; binding 127.0.0.1 needs it up.
    s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r = {0};
    strcpy(r.ifr_name, "lo");
    ioctl(s, SIOCGIFFLAGS, &r);
    r.ifr_flags |= IFF_UP;
    ioctl(s, SIOCSIFFLAGS, &r);
    close(s);

    // Privileged ports: EACCES for users, fine for root.
    CHECK(as_user(user_bind80) == EACCES);
    CHECK(as_user(user_bind80_udp6) == EACCES);
    CHECK(as_user(user_bind2000) == 0);
    CHECK(try_bind(0, SOCK_STREAM, 80, NULL) == 0);
    CHECK(put("/proc/sys/net/ipv4/ip_unprivileged_port_start", "80") == 0);
    CHECK(as_user(user_bind80) == 0);
    CHECK(put("/proc/sys/net/ipv4/ip_unprivileged_port_start", "1024") == 0);

    // Port 0 picks from ip_local_port_range.
    int got = 0, in = 1;
    for (int i = 0; i < 20; i++) {
        CHECK(try_bind(0, SOCK_STREAM, 0, &got) == 0);
        in &= got >= 32768 && got <= 60999;
    }
    CHECK(in);
    CHECK(put("/proc/sys/net/ipv4/ip_local_port_range", "40000 40002") == 0);
    in = 1;
    for (int i = 0; i < 9; i++) {
        CHECK(try_bind(i & 1, i % 3 ? SOCK_DGRAM : SOCK_STREAM, 0, &got) == 0);
        in &= got >= 40000 && got <= 40002;
    }
    CHECK(in);
    CHECK(put("/proc/sys/net/ipv4/ip_local_port_range", "32768 60999") == 0);

    // Ping sockets: not even root at the default 1 0.
    errno = 0;
    CHECK(socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP) < 0 && errno == EACCES);
    errno = 0;
    CHECK(socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6) < 0 && errno == EACCES);
    CHECK(as_user(user_ping) == EACCES);
    CHECK(put("/proc/sys/net/ipv4/ping_group_range", "0 0") == 0);
    s = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    CHECK(s >= 0);
    close(s);
    CHECK(as_user(user_ping) == EACCES);
    CHECK(put("/proc/sys/net/ipv4/ping_group_range", "2000 2000") == 0);
    CHECK(as_user(user_ping) == 0);
    get("/proc/sys/net/ipv4/ping_group_range", b, sizeof b);
    CHECK(strcmp(b, "2000\t2000\n") == 0);

    // A new network namespace starts at the defaults.
    CHECK(put("/proc/sys/net/core/somaxconn", "77") == 0);
    CHECK(unshare(CLONE_NEWNET) == 0);
    get("/proc/sys/net/core/somaxconn", b, sizeof b);
    CHECK(strcmp(b, "4096\n") == 0);
    get("/proc/sys/net/ipv4/ping_group_range", b, sizeof b);
    CHECK(strcmp(b, "1\t0\n") == 0);
    errno = 0;
    CHECK(socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP) < 0 && errno == EACCES);

    if (fails)
        printf("TEST FAIL netsysctl %d\n", fails);
    else
        printf("TEST PASS netsysctl\n");
    return 0;
}
