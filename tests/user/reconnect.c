// Calling connect again on a TCP socket: while it connects, once it has,
// after it failed; connect to AF_UNSPEC, which disconnects, also while other
// threads use the socket; shutdown at each stage; a full accept queue.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <signal.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#ifndef SO_BINDTOIFINDEX
#define SO_BINDTOIFINDEX 62
#endif
static int u, port;
static const char *name(int e) { return e ? strerrorname_np(e) : "ok"; }
static void state(void) {
    struct tcp_info i = {0};
    struct sockaddr_in a = {0};
    socklen_t l = sizeof i, n = sizeof a;
    struct pollfd p = {u, POLLIN | POLLOUT | POLLRDHUP, 0};
    getsockopt(u, IPPROTO_TCP, TCP_INFO, &i, &l);
    getsockname(u, (void *)&a, &n);
    n = sizeof a;
    printf(", state %d, bound %d %s, peer %s", i.tcpi_state, a.sin_port != 0, inet_ntoa(a.sin_addr), name(getpeername(u, (void *)&a, &n) ? errno : 0));
    poll(&p, 1, 0);
    printf(", poll %x\n", p.revents);
}
static void con(const char *w, int fam, const char *ip, int to) {
    struct sockaddr_in a = {fam, htons(to), {inet_addr(ip)}};
    printf("  %s: %s", w, name(connect(u, (void *)&a, sizeof a) ? errno : 0));
    state();
}
static void unspec(void) { con("disconnect", AF_UNSPEC, "0.0.0.0", 0); }
static void new(int fl) {
    if (u)
        close(u);
    u = socket(AF_INET, SOCK_STREAM | fl, 0);
}
static void err(void) {
    int e = -1;
    socklen_t l = sizeof e;
    getsockopt(u, SOL_SOCKET, SO_ERROR, &e, &l);
    printf("  SO_ERROR %s", name(e));
    state();
}
static int lis(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
    socklen_t l = sizeof a;
    bind(s, (void *)&a, l);
    listen(s, 100);
    getsockname(s, (void *)&a, &l);
    port = ntohs(a.sin_port);
    return s;
}
static void rw(const char *w) {
    char b[4];
    int r = recv(u, b, 1, MSG_DONTWAIT);
    printf("  %s: read %d %s", w, r, name(r < 0 ? errno : 0));
    r = send(u, "x", 1, MSG_DONTWAIT | MSG_NOSIGNAL);
    printf(", write %d %s", r, name(r < 0 ? errno : 0));
    r = shutdown(u, SHUT_RD);
    printf(", shutdown %s", name(r ? errno : 0));
    state();
}
static int sport(void) {
    struct sockaddr_in a = {0};
    socklen_t l = sizeof a;
    getsockname(u, (void *)&a, &l);
    return ntohs(a.sin_port);
}
// Block in `op` while the main thread disconnects.
static int op, result, error;
static volatile int tid;
// Until that thread has slept for a while: it may start late.
static void asleep(void) {
    char p[60], b[200];
    for (int n = 0, i = 0; n < 10 && i < 1000; i++) {
        usleep(20000);
        sprintf(p, "/proc/self/task/%d/stat", tid);
        int f = tid ? open(p, O_RDONLY) : -1, r = f < 0 ? 0 : read(f, b, 199);
        if (f >= 0)
            close(f);
        b[r > 0 ? r : 0] = 0;
        n = strstr(b, ") S") ? n + 1 : 0;
    }
}
static void *blocked(void *x) {
    static char big[1 << 20];
    struct pollfd p = {u, POLLIN, 0};
    struct sockaddr_in a = {AF_INET, htons(80), {inet_addr("127.0.0.1")}};
    int r;
    tid = gettid();
    errno = 0;
    switch (op) {
    case 0: r = read(u, big, 10); break;
    case 1: r = recv(u, big, 10, MSG_WAITALL); break;
    case 2: do r = send(u, big, sizeof big, MSG_NOSIGNAL); while (r == sizeof big); r = r > 0 ? 1 : r; break;
    case 3: r = accept(u, 0, 0); break;
    case 4: r = poll(&p, 1, 2000); r = r > 0 ? p.revents : r; break;
    default: r = connect(u, (void *)&a, sizeof a);
    }
    result = r;
    error = r < 0 ? errno : 0;
    return 0;
}
static void *stress(void *x) {
    static char big[100000];
    struct sockaddr_in a = {AF_INET, htons(port), {htonl(INADDR_LOOPBACK)}}, g;
    struct pollfd p = {u, POLLIN | POLLOUT, 0};
    unsigned n = (long)x, i = 0;
    for (time_t end = time(0) + 3; time(0) < end; i++) {
        socklen_t l = sizeof g;
        switch ((n + i * (n % 3 + 1)) % 8) {
        case 0: case 1: a.sin_family = AF_INET; connect(u, (void *)&a, sizeof a); break;
        case 2: a.sin_family = AF_UNSPEC; connect(u, (void *)&a, sizeof a); break;
        case 3: send(u, big, sizeof big, MSG_NOSIGNAL | (i & 1 ? MSG_DONTWAIT : 0)); break;
        case 4: recv(u, big, 100, i & 1 ? MSG_DONTWAIT : 0); break;
        case 5: poll(&p, 1, 1); getpeername(u, (void *)&g, &l); break;
        case 6: ioctl(u, FIONREAD, &l); getsockopt(u, SOL_SOCKET, SO_ERROR, &g, &l); break;
        case 7: if (n == 7) shutdown(u, i % 3); getsockname(u, (void *)&g, &l); break;
        }
    }
    return 0;
}
static void *server(void *x) {
    char b[1000];
    int c;
    while ((c = accept((long)x, 0, 0)) >= 0) {
        recv(c, b, sizeof b, MSG_DONTWAIT);
        send(c, b, 100, MSG_DONTWAIT | MSG_NOSIGNAL);
        close(c);
    }
    return 0;
}
int main(void) {
    mkdir("/proc", 0755);
    mount("proc", "/proc", "proc", 0, 0);
    setbuf(stdout, NULL);
    struct ifreq r = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    ioctl(socket(AF_INET, SOCK_DGRAM, 0), SIOCSIFFLAGS, &r);
    int s = lis(), c;
    char b[10];
    puts("blocking");
    new(0);
    unspec();
    con("connect", AF_INET, "127.0.0.1", port);
    con("again", AF_INET, "127.0.0.1", port);
    con("family 77", 77, "127.0.0.1", port);
    c = accept(s, 0, 0);
    unspec();
    printf("  peer reads: %s\n", name(read(c, b, 1) < 0 ? errno : 0));
    printf("  write: %s\n", name(send(u, "x", 1, MSG_NOSIGNAL) < 0 ? errno : 0));
    printf("  read: %s\n", name(read(u, b, 1) < 0 ? errno : 0));
    close(c);
    con("connect", AF_INET, "127.0.0.1", port);
    c = accept(s, 0, 0);
    int w = write(u, "abc", 3);
    printf("  carries: %d %zd\n", w, read(c, b, 10));
    close(c);
    usleep(20000);
    state();
    con("after the peer closed", AF_INET, "127.0.0.1", port);
    unspec();
    con("connect", AF_INET, "127.0.0.1", port);
    close(accept(s, 0, 0));
    puts("nonblocking");
    new(SOCK_NONBLOCK);
    con("connect", AF_INET, "127.0.0.1", port);
    usleep(20000);
    con("again", AF_INET, "127.0.0.1", port);
    con("again", AF_INET, "127.0.0.1", port);
    new(SOCK_NONBLOCK);
    con("connect", AF_INET, "127.0.0.1", port);
    usleep(20000);
    err();
    con("again", AF_INET, "127.0.0.1", port);
    con("again", AF_INET, "127.0.0.1", port);
    puts("refused");
    for (int k = 0; k < 3; k++) {
        new(k ? SOCK_NONBLOCK : 0);
        con("connect", AF_INET, "127.0.0.1", 1);
        usleep(20000);
        if (k == 2)
            err();
        con("again", AF_INET, "127.0.0.1", 1);
        usleep(20000);
        con("again", AF_INET, "127.0.0.1", port);
        usleep(20000);
        con("again", AF_INET, "127.0.0.1", port);
        unspec();
        con("connect", AF_INET, "127.0.0.1", port);
        usleep(20000);
        con("again", AF_INET, "127.0.0.1", port);
    }
    puts("bound");
    new(0);
    struct sockaddr_in a = {AF_INET, htons(4567), {htonl(INADDR_LOOPBACK)}};
    printf("  bind: %s\n", name(bind(u, (void *)&a, sizeof a) ? errno : 0));
    con("connect", AF_INET, "127.0.0.1", port);
    unspec();
    a.sin_port = htons(4568);
    printf("  bind: %s\n", name(bind(u, (void *)&a, sizeof a) ? errno : 0));
    puts("listening");
    new(0);
    listen(u, 1);
    con("connect", AF_INET, "127.0.0.1", port);
    unspec();
    printf("  accept: %s\n", name(accept4(u, 0, 0, SOCK_NONBLOCK) < 0 ? errno : 0));
    con("connect", AF_INET, "127.0.0.1", port);
    puts("shut down");
    new(0);
    con("connect", AF_INET, "127.0.0.1", port);
    shutdown(u, SHUT_WR);
    usleep(20000);
    state();
    con("again", AF_INET, "127.0.0.1", port);
    unspec();
    con("connect", AF_INET, "127.0.0.1", port);
    printf("  write: %s\n", name(send(u, "x", 1, MSG_NOSIGNAL) < 0 ? errno : 0));
    puts("unconnected");
    new(0);
    rw("new");
    rw("again");
    con("connect", AF_INET, "127.0.0.1", port);
    unspec();
    rw("disconnected");
    rw("again");
    err();
    for (int k = 0; k < 4; k++) {
        new(k ? SOCK_NONBLOCK : 0);
        con("refused", AF_INET, "127.0.0.1", 1);
        usleep(20000);
        if (k == 2)
            err();
        if (k == 3)
            state();
        rw("then");
        rw("again");
        con("connect", AF_INET, "127.0.0.1", port);
        usleep(20000);
        rw("then");
    }
    puts("reset by the peer");
    for (int k = 0; k < 4; k++) {
        new(k & 1 ? SOCK_NONBLOCK : 0);
        int t = lis();
        con("connect", AF_INET, "127.0.0.1", port);
        c = accept(t, 0, 0);
        struct linger g = {1, 0};
        if (k < 2)
            setsockopt(c, SOL_SOCKET, SO_LINGER, &g, sizeof g);
        close(c);
        usleep(20000);
        if (k == 3) {
            shutdown(u, SHUT_WR);
            usleep(20000);
        }
        con("again", AF_INET, "127.0.0.1", port);
        con("again", AF_INET, "127.0.0.1", port);
        unspec();
        err();
        con("connect", AF_INET, "127.0.0.1", port);
        close(t);
    }
    s = lis();
    puts("ports");
    new(0);
    con("connect", AF_INET, "127.0.0.1", port);
    int was = sport();
    unspec();
    printf("  kept %d\n", sport() == was);
    con("connect", AF_INET, "127.0.0.1", port);
    printf("  another %d\n", sport() != was);
    unspec();
    a.sin_port = htons(4569);
    printf("  bind: %s\n", name(bind(u, (void *)&a, sizeof a) ? errno : 0));
    printf("  bind: %s\n", name(bind(u, (void *)&a, sizeof a) ? errno : 0));
    state();
    con("connect", AF_INET, "127.0.0.1", port);
    printf("  port %d\n", sport());
    unspec();
    printf("  port %d, listen %s\n", sport(), name(listen(u, 1) ? errno : 0));
    state();
    unspec();
    new(0);
    con("connect", AF_INET, "127.0.0.1", port);
    unspec();
    was = sport();
    printf("  listen %s", name(listen(u, 1) ? errno : 0));
    printf(", same port %d", sport() == was);
    state();
    new(0);
    con("connect", AF_INET, "127.0.0.1", port);
    shutdown(u, SHUT_RDWR);
    unspec();
    con("connect", AF_INET, "127.0.0.1", port);
    rw("then");
    puts("blocked");
    for (op = 0; op < 5; op++) {
        pthread_t t;
        new(0);
        if (op == 3)
            listen(u, 1);
        else
            con("connect", AF_INET, "127.0.0.1", port);
        tid = 0;
        pthread_create(&t, 0, blocked, 0);
        asleep();
        unspec();
        pthread_join(t, 0);
        printf("  op %d: %d %s\n", op, result, name(error));
        con("connect", AF_INET, "127.0.0.1", port);
    }
    puts("connecting");
    int full = socket(AF_INET, SOCK_STREAM, 0), good = port;
    a.sin_port = htons(80);
    bind(full, (void *)&a, sizeof a);
    listen(full, 0);
    int fill = socket(AF_INET, SOCK_STREAM, 0);
    connect(fill, (void *)&a, sizeof a);
    for (int k = 0; k < 6; k++) {
        new(SOCK_NONBLOCK);
        con("connect", AF_INET, "127.0.0.1", 80);
        if (k < 3) {
            printf("  shutdown %d: %s", k, name(shutdown(u, k) ? errno : 0));
            state();
            err();
        } else if (k == 3) {
            char b[4];
            int r = read(u, b, 1);
            printf("  read: %s", name(r < 0 ? errno : 0));
            r = write(u, b, 1);
            printf(", write: %s\n", name(r < 0 ? errno : 0));
            err();
            unspec();
        } else if (k == 4) {
            struct timeval tv = {0, 100000};
            setsockopt(u, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
            fcntl(u, F_SETFL, 0);
            con("again, with a timeout", AF_INET, "127.0.0.1", 80);
            unspec();
            con("anew, with a timeout", AF_INET, "127.0.0.1", 80);
        }
        con("after", AF_INET, "127.0.0.1", good);
    }
    for (int k = 0; k < 2; k++) {
        pthread_t t;
        new(0);
        op = 5;
        tid = 0;
        pthread_create(&t, 0, blocked, 0);
        asleep();
        if (k)
            shutdown(u, SHUT_RDWR);
        else
            unspec();
        pthread_join(t, 0);
        printf("  op %d: %d %s\n", op, result, name(error));
        con("connect", AF_INET, "127.0.0.1", good);
    }
    puts("shut down listening");
    for (int k = 0; k < 3; k++) {
        new(0);
        listen(u, 1);
        printf("  shutdown %d: %s", k, name(shutdown(u, k) ? errno : 0));
        state();
        printf("  listen: %s", name(listen(u, 1) ? errno : 0));
        state();
    }
    puts("shut down first");
    for (int k = 0; k < 3; k++) {
        new(0);
        printf("  shutdown %d: %s", k, name(shutdown(u, k) ? errno : 0));
        state();
        con("connect", AF_INET, "127.0.0.1", good);
        rw("then");
        new(SOCK_NONBLOCK);
        con("refused", AF_INET, "127.0.0.1", 1);
        printf("  shutdown %d: %s", k, name(shutdown(u, k) ? errno : 0));
        state();
        con("connect", AF_INET, "127.0.0.1", good);
        printf("  listen: %s\n", name(listen(u, 1) ? errno : 0));
        unspec();
        con("connect", AF_INET, "127.0.0.1", good);
    }
    puts("stress");
    s = lis();
    pthread_t t[9];
    pthread_create(&t[8], 0, server, (void *)(long)s);
    new(0);
    struct timeval tv = {0, 50000};
    setsockopt(u, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    for (long k = 0; k < 8; k++)
        pthread_create(&t[k], 0, stress, (void *)k);
    for (int k = 0; k < 8; k++)
        pthread_join(t[k], 0);
    new(0);
    a = (struct sockaddr_in){AF_INET, htons(port), {htonl(INADDR_LOOPBACK)}};
    printf("  then: %s\n", name(connect(u, (void *)&a, sizeof a) ? errno : 0));
    puts("a full queue");
    // The SYN is dropped, and sent again a second later.
    new(SOCK_NONBLOCK);
    con("connect", AF_INET, "127.0.0.1", 80);
    c = accept(full, 0, 0);
    struct pollfd pf = {u, POLLOUT, 0};
    printf("  poll %d", poll(&pf, 1, 5000));
    con("", AF_INET, "127.0.0.1", 80);
    puts("not accepted");
    for (int k = 0; k < 3; k++) {
        int l = lis(), n = 0;
        struct sockaddr_in un = {AF_UNSPEC};
        char b[4];
        new(0);
        con("connect", AF_INET, "127.0.0.1", port);
        if (k == 0)
            close(l);
        else if (k == 1)
            connect(l, (void *)&un, sizeof un);
        else
            shutdown(l, SHUT_RD);
        n = read(u, b, 1);
        printf("  read: %s\n", name(n < 0 ? errno : 0));
        if (k)
            close(l);
    }
    puts("reset before accept");
    for (int k = 0; k < 4; k++) {
        int l = lis(), x = socket(AF_INET, SOCK_STREAM, 0), on = 1;
        struct sockaddr_in to = {AF_INET, htons(port), {htonl(INADDR_LOOPBACK)}}, me, p = {0};
        struct linger g = {k < 2, 0};
        socklen_t n = sizeof me;
        connect(x, (void *)&to, sizeof to);
        getsockname(x, (void *)&me, &n);
        if (k & 1)
            send(x, "ab", 2, 0);
        setsockopt(x, SOL_SOCKET, SO_LINGER, &g, sizeof g);
        close(x);
        usleep(20000);
        n = sizeof p;
        close(u);
        u = accept(l, (void *)&p, &n);
        ioctl(u, FIONBIO, &on);
        printf("  accept: peer %d %s", p.sin_port == me.sin_port, inet_ntoa(p.sin_addr));
        printf(", port %d", sport() == port);
        state();
        for (int i = 0; i < 3; i++) {
            char b[8];
            int r = read(u, b, 8);
            printf("  read: %d %s\n", r, name(r < 0 ? errno : 0));
        }
        close(l);
    }
    puts("families");
    for (int k = 0; k < 6; k++) {
        struct sockaddr_in6 w = {AF_INET6, htons(9), 0, IN6ADDR_ANY_INIT, k % 3 ? 1 : 0};
        inet_pton(AF_INET6, k % 3 == 1 ? "ff02::1" : "fe80::1", &w.sin6_addr);
        int x = socket(AF_INET, k < 3 ? SOCK_STREAM : SOCK_DGRAM, 0), dev = -1;
        int e = connect(x, (void *)&w, sizeof w) ? errno : 0;
        socklen_t l = sizeof dev;
        getsockopt(x, SOL_SOCKET, SO_BINDTOIFINDEX, &dev, &l);
        printf("  connect: %s, dev %d\n", name(e), dev);
        close(x);
    }
    puts("a bind that fails");
    a = (struct sockaddr_in){AF_INET, htons(80), {htonl(INADDR_LOOPBACK)}};
    s = lis();
    new(0);
    printf("  bind: %s\n", name(bind(u, (void *)&a, sizeof a) ? errno : 0));
    con("connect", AF_INET, "127.0.0.1", port);
    was = sport();
    unspec();
    con("connect", AF_INET, "127.0.0.1", port);
    printf("  another port %d\n", sport() != was);
    puts("IPv6");
    for (int k = 0; k < 2; k++) {
        int l6 = socket(AF_INET6, SOCK_STREAM, 0);
        struct sockaddr_in6 b6 = {AF_INET6, 0, 0, IN6ADDR_ANY_INIT, 0}, w = b6;
        socklen_t l = sizeof b6;
        listen(l6, 5);
        getsockname(l6, (void *)&b6, &l);
        inet_pton(AF_INET6, k ? "::ffff:127.0.0.1" : "::1", &b6.sin6_addr);
        close(u);
        u = socket(AF_INET6, SOCK_STREAM, 0);
        for (int j = 0; j < 2; j++) {
            char x[64], y[64];
            int e = connect(u, (void *)&b6, sizeof b6) ? errno : 0;
            l = sizeof w;
            getsockname(u, (void *)&w, &l);
            inet_ntop(AF_INET6, &w.sin6_addr, x, 64);
            struct sockaddr_in6 un = {AF_UNSPEC};
            int e2 = connect(u, (void *)&un, j ? sizeof un : 2) ? errno : 0;
            l = sizeof w;
            getsockname(u, (void *)&w, &l);
            inet_ntop(AF_INET6, &w.sin6_addr, y, 64);
            printf("  connect %s from %s, disconnect %s: %s\n", name(e), x, name(e2), y);
        }
        close(l6);
    }
    puts("TEST PASS reconnect");
}
