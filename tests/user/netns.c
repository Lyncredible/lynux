// Network namespaces: a new one has only lo, down and without addresses;
// interface ioctls; ports, listeners and abstract unix names are per
// namespace while path sockets are shared; setns back. Runs as root.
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

static struct sockaddr_in in4(const char *ip, int port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    inet_pton(AF_INET, ip, &a.sin_addr);
    return a;
}

static int tcp_listen(const char *ip, int port) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = in4(ip, port);
    if (bind(s, (void *)&a, sizeof a) != 0 || listen(s, 4) != 0) {
        close(s);
        return -1;
    }
    return s;
}

static int tcp_connect(const char *ip, int port) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = in4(ip, port);
    if (connect(s, (void *)&a, sizeof a) != 0) {
        int e = errno;
        close(s);
        errno = e;
        return -1;
    }
    return s;
}

static struct sockaddr_un un(const char *path, socklen_t *len) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    if (path[0] == '@') {
        memcpy(a.sun_path + 1, path + 1, strlen(path) - 1);
        *len = offsetof(struct sockaddr_un, sun_path) + strlen(path);
    } else {
        strcpy(a.sun_path, path);
        *len = sizeof a;
    }
    return a;
}

static int un_listen(const char *path) {
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    socklen_t l;
    struct sockaddr_un a = un(path, &l);
    if (bind(s, (void *)&a, l) != 0 || listen(s, 4) != 0) {
        close(s);
        return -1;
    }
    return s;
}

static int un_connect(const char *path) {
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    socklen_t l;
    struct sockaddr_un a = un(path, &l);
    if (connect(s, (void *)&a, l) != 0) {
        int e = errno;
        close(s);
        errno = e;
        return -1;
    }
    return s;
}

static int ifreq(int s, unsigned long cmd, const char *name, struct ifreq *r) {
    memset(r, 0, sizeof *r);
    strncpy(r->ifr_name, name, IFNAMSIZ - 1);
    return ioctl(s, cmd, r);
}

// The interface names SIOCGIFCONF lists, space-separated.
static void ifconf_names(int s, char *out, size_t n) {
    struct ifreq rs[8];
    struct ifconf c = {.ifc_len = sizeof rs, .ifc_req = rs};
    out[0] = 0;
    if (ioctl(s, SIOCGIFCONF, &c) != 0) return;
    for (int i = 0; i < c.ifc_len / (int)sizeof(struct ifreq); i++) {
        strncat(out, rs[i].ifr_name, n - strlen(out) - 2);
        strcat(out, " ");
    }
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    alarm(30); // never hang on a missing peer
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq r;
    char names[128];
    // The initial namespace: lo up with 127.0.0.1 (the reference Linux VM's
    // init leaves it down; Lynux boots with it up).
    CHECK(ifreq(s, SIOCGIFFLAGS, "lo", &r) == 0);
    r.ifr_flags |= IFF_UP;
    CHECK(ioctl(s, SIOCSIFFLAGS, &r) == 0);
    CHECK(ifreq(s, SIOCGIFFLAGS, "lo", &r) == 0 && (r.ifr_flags & (IFF_UP | IFF_LOOPBACK)) ==
                                                         (IFF_UP | IFF_LOOPBACK));
    CHECK(ifreq(s, SIOCGIFINDEX, "lo", &r) == 0 && r.ifr_ifindex == 1);
    CHECK(ifreq(s, SIOCGIFADDR, "lo", &r) == 0 &&
          ((struct sockaddr_in *)&r.ifr_addr)->sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    CHECK(ifreq(s, SIOCGIFNETMASK, "lo", &r) == 0 &&
          ((struct sockaddr_in *)&r.ifr_addr)->sin_addr.s_addr == htonl(0xff000000));
    CHECK(ifreq(s, SIOCGIFMTU, "lo", &r) == 0 && r.ifr_mtu == 65536);
    CHECK(ifreq(s, SIOCGIFFLAGS, "nosuch0", &r) == -1 && errno == ENODEV);
    memset(&r, 0, sizeof r);
    r.ifr_ifindex = 1;
    CHECK(ioctl(s, SIOCGIFNAME, &r) == 0 && strcmp(r.ifr_name, "lo") == 0);
    CHECK(if_nametoindex("lo") == 1);
    ifconf_names(s, names, sizeof names);
    CHECK(strncmp(names, "lo ", 3) == 0);

    // Outer listeners: TCP on 127.0.0.1:7801, abstract and path unix.
    int tl = tcp_listen("127.0.0.1", 7801);
    CHECK(tl >= 0);
    int al = un_listen("@lynux-netns");
    CHECK(al >= 0);
    unlink("/tmp/netns.sock");
    int pl = un_listen("/tmp/netns.sock");
    CHECK(pl >= 0);
    int home = open("/proc/self/ns/net", O_RDONLY);
    int pre = socket(AF_UNIX, SOCK_STREAM, 0); // connected after unshare

    CHECK(unshare(CLONE_NEWNET) == 0);
    struct stat hs, ns;
    CHECK(fstat(home, &hs) == 0 && stat("/proc/self/ns/net", &ns) == 0 && hs.st_ino != ns.st_ino);
    // New sockets are in the new namespace, where lo is down.
    CHECK(tcp_connect("127.0.0.1", 7801) == -1 && errno == ENETUNREACH);
    int s2 = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(ifreq(s2, SIOCGIFFLAGS, "lo", &r) == 0 && (r.ifr_flags & IFF_LOOPBACK) &&
          !(r.ifr_flags & IFF_UP));
    CHECK(ifreq(s2, SIOCGIFFLAGS, "eth0", &r) == -1 && errno == ENODEV);
    CHECK(ifreq(s2, SIOCGIFADDR, "lo", &r) == -1 && errno == EADDRNOTAVAIL);
    ifconf_names(s2, names, sizeof names);
    CHECK(names[0] == 0);
    // The old socket still sees the initial namespace's interfaces.
    CHECK(ifreq(s, SIOCGIFFLAGS, "lo", &r) == 0 && (r.ifr_flags & IFF_UP));
    // lo down: no addresses and nowhere to go, though 127/8 can be bound.
    int b = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = in4("127.0.0.1", 7802);
    CHECK(bind(b, (void *)&a, sizeof a) == 0);
    close(b);
    CHECK(tcp_connect("10.0.2.2", 80) == -1 && errno == ENETUNREACH);
    // UDP fails at once too (a resolver must not wait for its timeout).
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in dns = in4("10.0.2.3", 53);
    CHECK(sendto(u, "q", 1, 0, (void *)&dns, sizeof dns) == -1 && errno == ENETUNREACH);
    CHECK(connect(u, (void *)&dns, sizeof dns) == -1 && errno == ENETUNREACH);
    close(u);
    // Abstract names are per namespace; path sockets are not.
    CHECK(un_connect("@lynux-netns") == -1 && errno == ECONNREFUSED);
    int al2 = un_listen("@lynux-netns");
    CHECK(al2 >= 0);
    int pc = un_connect("/tmp/netns.sock");
    CHECK(pc >= 0);
    close(pc);
    CHECK(accept(pl, 0, 0) >= 0);
    // A socket made before unshare stays in the old namespace, and so does
    // the peer its connect creates: lo is up there.
    socklen_t pl_len;
    struct sockaddr_un pa = un("/tmp/netns.sock", &pl_len);
    CHECK(connect(pre, (void *)&pa, pl_len) == 0);
    int pacc = accept(pl, 0, 0);
    CHECK(pacc >= 0);
    CHECK(ifreq(pacc, SIOCGIFFLAGS, "lo", &r) == 0 && (r.ifr_flags & IFF_UP));
    CHECK(ifreq(pre, SIOCGIFFLAGS, "lo", &r) == 0 && (r.ifr_flags & IFF_UP));

    // Bring lo up: 127.0.0.1 works, and the port is free here.
    CHECK(ifreq(s2, SIOCGIFFLAGS, "lo", &r) == 0);
    r.ifr_flags |= IFF_UP;
    CHECK(ioctl(s2, SIOCSIFFLAGS, &r) == 0);
    CHECK(ifreq(s2, SIOCGIFFLAGS, "lo", &r) == 0 &&
          (r.ifr_flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING));
    CHECK(ifreq(s2, SIOCGIFADDR, "lo", &r) == 0 &&
          ((struct sockaddr_in *)&r.ifr_addr)->sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    ifconf_names(s2, names, sizeof names);
    CHECK(strcmp(names, "lo ") == 0);
    CHECK(tcp_connect("127.0.0.1", 7801) == -1 && errno == ECONNREFUSED);
    int tl2 = tcp_listen("127.0.0.1", 7801);
    CHECK(tl2 >= 0);
    int c = tcp_connect("127.0.0.1", 7801);
    CHECK(c >= 0);
    int ac = accept(tl2, 0, 0);
    CHECK(ac >= 0 && write(c, "in", 2) == 2);
    char buf[8] = {0};
    CHECK(read(ac, buf, sizeof buf) == 2 && memcmp(buf, "in", 2) == 0);
    close(c);
    close(ac);
    CHECK(tcp_connect("10.0.2.2", 80) == -1 && errno == ENETUNREACH);
    // A child inherits the namespace.
    pid_t k = fork();
    if (k == 0) {
        int cc = tcp_connect("127.0.0.1", 7801);
        _exit(cc >= 0 ? 0 : 1);
    }
    int st;
    CHECK(waitpid(k, &st, 0) == k && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    int ak = accept(tl2, 0, 0);
    CHECK(ak >= 0);
    close(ak);

    // Back home: the outer listener and abstract name answer again.
    CHECK(setns(home, CLONE_NEWNET) == 0);
    c = tcp_connect("127.0.0.1", 7801);
    CHECK(c >= 0);
    ac = accept(tl, 0, 0);
    CHECK(ac >= 0 && write(c, "out", 3) == 3);
    CHECK(read(ac, buf, sizeof buf) == 3 && memcmp(buf, "out", 3) == 0);
    int ua = un_connect("@lynux-netns");
    CHECK(ua >= 0);
    int uacc = accept(al, 0, 0);
    CHECK(uacc >= 0);
    unlink("/tmp/netns.sock");
    if (fails == 0) printf("TEST PASS netns\n");
    return fails != 0;
}
