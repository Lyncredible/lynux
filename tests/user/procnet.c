// /proc/net: TCP listener and connections, UDP, IPv6 and unix sockets are
// listed with the right state and inode; /proc/net is self/net; a new
// network namespace sees only its own sockets.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int fails;
#define CHECK(c)                                                                     \
    do {                                                                             \
        if (!(c)) {                                                                  \
            printf("FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #c, errno);    \
            fails++;                                                                 \
        }                                                                            \
    } while (0)

static unsigned long ino(int fd) {
    struct stat st;
    return fstat(fd, &st) == 0 ? st.st_ino : 0;
}

// The fields of the row of `file` whose inode is `ino`: local, remote, state.
static int row(const char *file, unsigned long want, char *local, char *remote, unsigned *st) {
    FILE *f = fopen(file, "r");
    if (!f) return 0;
    char line[512];
    int found = 0;
    if (!fgets(line, sizeof line, f)) line[0] = 0; // header
    while (fgets(line, sizeof line, f)) {
        unsigned long i;
        char l[64], r[64];
        unsigned s;
        if (sscanf(line, "%*d: %63s %63s %x %*s %*s %*s %*d %*d %lu", l, r, &s, &i) == 4 && i == want) {
            strcpy(local, l);
            strcpy(remote, r);
            *st = s;
            found = 1;
        }
    }
    fclose(f);
    return found;
}

// Whether /proc/net/unix has a row with inode `want`, flags and path.
static int unix_row(unsigned long want, unsigned flags, const char *path) {
    FILE *f = fopen("/proc/net/unix", "r");
    if (!f) return 0;
    char line[512];
    int found = 0;
    if (!fgets(line, sizeof line, f)) line[0] = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned rc, proto, fl, ty, st;
        unsigned long i;
        char p[256] = "";
        int n = sscanf(line, "%*s %x %x %x %x %x %lu %255s", &rc, &proto, &fl, &ty, &st, &i, p);
        if (n >= 6 && i == want && fl == flags && strcmp(p, path) == 0) found = 1;
    }
    fclose(f);
    return found;
}

// Whether open /proc/net file `fd`, reread from offset 0, lists `want`.
static int fd_has(int fd, unsigned long want) {
    static char buf[65536];
    int n = pread(fd, buf, sizeof buf - 1, 0);
    if (n <= 0) return 0;
    buf[n] = 0;
    for (char *line = strchr(buf, '\n'); line && line[1]; line = strchr(line + 1, '\n')) {
        unsigned long i;
        if (sscanf(line + 1, "%*d: %*s %*s %*x %*s %*s %*s %*d %*d %lu", &i) == 1 && i == want)
            return 1;
    }
    return 0;
}

static int lo_up(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r = {0};
    strcpy(r.ifr_name, "lo");
    int ok = ioctl(s, SIOCGIFFLAGS, &r) == 0;
    r.ifr_flags |= IFF_UP;
    ok = ok && ioctl(s, SIOCSIFFLAGS, &r) == 0;
    close(s);
    return ok;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30);
    CHECK(lo_up());
    char link[64] = {0};
    CHECK(readlink("/proc/net", link, sizeof link - 1) > 0 && strcmp(link, "self/net") == 0);
    char l[64], r[64];
    unsigned st;

    int ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(7811)};
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    CHECK(bind(ls, (void *)&a, sizeof a) == 0 && listen(ls, 4) == 0);
    CHECK(row("/proc/net/tcp", ino(ls), l, r, &st) && strcmp(l, "0100007F:1E83") == 0 &&
          strcmp(r, "00000000:0000") == 0 && st == 0x0a);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(connect(c, (void *)&a, sizeof a) == 0);
    int ac = accept(ls, 0, 0);
    CHECK(ac >= 0);
    CHECK(row("/proc/net/tcp", ino(c), l, r, &st) && strcmp(r, "0100007F:1E83") == 0 && st == 1);
    CHECK(row("/proc/net/tcp", ino(ac), l, r, &st) && strcmp(l, "0100007F:1E83") == 0 && st == 1);
    CHECK(row("/proc/self/net/tcp", ino(ls), l, r, &st));

    int u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in ua = {.sin_family = AF_INET, .sin_port = htons(7812)};
    CHECK(bind(u, (void *)&ua, sizeof ua) == 0);
    CHECK(row("/proc/net/udp", ino(u), l, r, &st) && strcmp(l, "00000000:1E84") == 0 && st == 7);
    CHECK(connect(u, (void *)&a, sizeof a) == 0);
    CHECK(row("/proc/net/udp", ino(u), l, r, &st) && strcmp(r, "0100007F:1E83") == 0 && st == 1);

    // A fresh socket connected without bind is autobound and listed.
    int uc = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(connect(uc, (void *)&a, sizeof a) == 0);
    CHECK(row("/proc/net/udp", ino(uc), l, r, &st) && strcmp(r, "0100007F:1E83") == 0 && st == 1);
    int uc6 = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 d6 = {.sin6_family = AF_INET6, .sin6_port = htons(7813)};
    d6.sin6_addr = in6addr_loopback;
    CHECK(connect(uc6, (void *)&d6, sizeof d6) == 0);
    CHECK(row("/proc/net/udp6", ino(uc6), l, r, &st) && st == 1);

    int l6 = socket(AF_INET6, SOCK_STREAM, 0);
    struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_port = htons(7813)};
    a6.sin6_addr = in6addr_loopback;
    CHECK(bind(l6, (void *)&a6, sizeof a6) == 0 && listen(l6, 2) == 0);
    CHECK(row("/proc/net/tcp6", ino(l6), l, r, &st) &&
          strcmp(l, "00000000000000000000000001000000:1E85") == 0 && st == 0x0a);
    CHECK(!row("/proc/net/tcp", ino(l6), l, r, &st));

    int x = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un xa = {.sun_family = AF_UNIX};
    strcpy(xa.sun_path, "/tmp/procnet.sock");
    unlink(xa.sun_path);
    CHECK(bind(x, (void *)&xa, sizeof xa) == 0 && listen(x, 1) == 0);
    CHECK(unix_row(ino(x), 0x10000, "/tmp/procnet.sock"));
    int xs[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, xs) == 0 && unix_row(ino(xs[0]), 0, ""));

    // Unbound sockets are not listed.
    int nb = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!row("/proc/net/tcp", ino(nb), l, r, &st));

    // A new namespace: none of the above, but its own. A child left in the
    // old one still shows the old sockets through /proc/<pid>/net.
    int p[2];
    CHECK(pipe(p) == 0);
    pid_t k = fork();
    if (k == 0) {
        char ch;
        close(p[1]);
        read(p[0], &ch, 1);
        _exit(0);
    }
    char outer[32];
    snprintf(outer, sizeof outer, "/proc/%d/net/tcp", k);
    // Files opened now keep this namespace: one of ours, one of the child's.
    int self_fd = open("/proc/self/net/tcp", O_RDONLY);
    int kid_fd = open(outer, O_RDONLY);
    CHECK(self_fd >= 0 && kid_fd >= 0 && fd_has(self_fd, ino(ls)));
    // Rereads refresh: a listener made after the open shows up.
    int late = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in la = a;
    la.sin_port = htons(7814);
    CHECK(bind(late, (void *)&la, sizeof la) == 0 && listen(late, 1) == 0);
    CHECK(fd_has(self_fd, ino(late)));
    CHECK(unshare(CLONE_NEWNET) == 0 && lo_up());
    CHECK(row(outer, ino(ls), l, r, &st) && st == 0x0a);
    CHECK(!row("/proc/net/tcp", ino(ls), l, r, &st));
    CHECK(!unix_row(ino(x), 0x10000, "/tmp/procnet.sock"));
    int ls2 = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(bind(ls2, (void *)&a, sizeof a) == 0 && listen(ls2, 1) == 0);
    CHECK(row("/proc/net/tcp", ino(ls2), l, r, &st) && st == 0x0a);
    CHECK(!row(outer, ino(ls2), l, r, &st));
    // The fd opened before unshare still reads the old namespace.
    CHECK(fd_has(self_fd, ino(ls)) && fd_has(self_fd, ino(late)) && !fd_has(self_fd, ino(ls2)));
    // ... and the child's, after the child has exited.
    close(p[1]);
    int ws;
    CHECK(waitpid(k, &ws, 0) == k);
    CHECK(fd_has(kid_fd, ino(ls)));
    unlink(xa.sun_path);
    if (fails == 0) printf("TEST PASS procnet\n");
    return fails != 0;
}
