// Data held back with MSG_MORE and TCP_CORK, and what lets it go.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <linux/tcp.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e3 + t.tv_nsec / 1e6; }
static void pair(int *p) {
    struct sockaddr_in a = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
    socklen_t n = sizeof a;
    int l = socket(AF_INET, SOCK_STREAM, 0);
    bind(l, (void *)&a, n), listen(l, 1), getsockname(l, (void *)&a, &n), p[0] = socket(AF_INET, SOCK_STREAM, 0), connect(p[0], (void *)&a, n), p[1] = accept(l, 0, 0), close(l);
}
static int p[2], one = 1, zero = 0;
static char b[200000];
static int in(int s) { int n = 0; ioctl(s, FIONREAD, &n); return n; }
static void opt(int o, int v) { if (setsockopt(p[0], 6, o, &v, 4)) printf(" refused"); }
static void there(const char *w) { usleep(3000), printf(" %s%s%d", w, *w ? " " : "", in(p[1])); }
static void more(int n) { send(p[0], b, n, MSG_MORE); }
static void begin(const char *w, int nodelay) { pair(p), opt(TCP_NODELAY, nodelay), printf("  %s%s:", w, nodelay ? ", TCP_NODELAY" : ""); }
static void end(void) { puts(""), close(p[0]), close(p[1]); }
static void held(void) { // how long
    double t = now();
    int n = in(p[1]);
    while (in(p[1]) == n && now() - t < 1000) usleep(1000);
    t = now() - t, printf(" %s", t < 100 ? "soon" : t < 180 ? "early" : t < 300 ? "after 200 ms" : t < 999 ? "late" : "never"), there("then");
}
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0), alarm(55);
    for (int nd = 0; nd < 2; nd++) {
        printf("case: MSG_MORE%s\n", nd ? " with TCP_NODELAY" : "");
        begin("alone", nd), more(10), there(""), held(), end();
        begin("then a send", nd), more(10), there(""), send(p[0], b, 5, 0), there(""), end();
        begin("then an empty send", nd), more(10), there(""), send(p[0], b, 0, 0), there(""), end();
        begin("then more", nd), more(10), there(""), more(20), there(""), held(), end();
        begin("then data comes", nd), more(10), there(""), send(p[1], b, 1, 0), there(""), end();
        begin("then all is read", nd), send(p[1], b, 1, 0), usleep(1000), more(10), there(""), recv(p[0], b, 10, 0), there(""), end();
        begin("then TCP_NODELAY 1", nd), more(10), opt(TCP_NODELAY, 1), there(""), end();
        begin("then TCP_NODELAY 0", nd), more(10), opt(TCP_NODELAY, 0), there(""), end();
        begin("then TCP_CORK 1", nd), more(10), opt(TCP_CORK, 1), there(""), end();
        begin("then TCP_CORK 0", nd), more(10), opt(TCP_CORK, 0), there(""), end();
        begin("then a window update", nd), send(p[1], b, 90000, 0), usleep(5000), more(10), there(""), recv(p[0], b, 90000, MSG_WAITALL), there(""), end();
        begin("then shutdown", nd), more(10), shutdown(p[0], SHUT_WR), there(""), end();
        begin("then close", nd), more(10), close(p[0]), there(""), end();
        begin("sent before", nd), send(p[0], b, 5, 0), there(""), more(10), there(""), held(), end();
        begin("100000 bytes", nd), more(100000), usleep(20000), printf(" %s", in(p[1]) == 100000 ? "all" : in(p[1]) ? "some" : "none"), held(), end();
        printf("case: TCP_CORK%s\n", nd ? " with TCP_NODELAY" : "");
        begin("a send", nd), opt(TCP_CORK, 1), send(p[0], b, 10, 0), there(""), held(), end();
        begin("two sends, off", nd), opt(TCP_CORK, 1), send(p[0], b, 10, 0), send(p[0], b, 10, 0), there(""), opt(TCP_CORK, 0), there(""), end();
        begin("a send, on again", nd), opt(TCP_CORK, 1), send(p[0], b, 10, 0), opt(TCP_CORK, 1), there(""), end();
        begin("a send, TCP_NODELAY 1", nd), opt(TCP_CORK, 1), send(p[0], b, 10, 0), opt(TCP_NODELAY, 1), there(""), send(p[0], b, 10, 0), there(""), end();
        begin("a send, TCP_NODELAY 0", nd), opt(TCP_CORK, 1), send(p[0], b, 10, 0), opt(TCP_NODELAY, 0), there(""), end();
        begin("data comes", nd), opt(TCP_CORK, 1), send(p[0], b, 10, 0), send(p[1], b, 1, 0), there(""), end();
        begin("70000 bytes", nd), opt(TCP_CORK, 1), send(p[0], b, 70000, 0), usleep(3000), printf(" %s", in(p[1]) == 70000 ? "all" : in(p[1]) ? "a part" : "none"), usleep(300000), printf(" then %d", in(p[1])), end();
        begin("a full receive buffer", nd), opt(TCP_CORK, 1);
        fcntl(p[0], F_SETFL, O_NONBLOCK);
        long n = 0, m, got = 0;
        for (int i = 0; i < 40; i++) while ((m = send(p[0], b, 9999, 0)) > 0 || (usleep(1000), 0)) n += m;
        fcntl(p[1], F_SETFL, O_NONBLOCK);
        for (int i = 0; i < 400; i++) while ((m = recv(p[1], b, sizeof b, 0)) > 0 || (usleep(1000), 0)) got += m;
        printf(" %s", got == n ? "all came" : "lost"), end();
        begin("shutdown", nd), opt(TCP_CORK, 1), send(p[0], b, 10, 0), shutdown(p[0], SHUT_WR), there(""), end();
        begin("urgent data", nd), opt(TCP_CORK, 1), send(p[0], b, 10, 0), send(p[0], b, 1, MSG_OOB), there(""), end();
        begin("off, then a send", nd), opt(TCP_CORK, 1), opt(TCP_CORK, 0), send(p[0], b, 10, 0), there(""), end();
        begin("again and again", nd), opt(TCP_CORK, 1);
        for (int i = 0; i < 3; i++) send(p[0], b, 10, 0), held();
        end();
    }
    puts("case: others");
    int v; socklen_t l = 4;
    begin("getsockopt", 0), getsockopt(p[0], 6, TCP_CORK, &v, &l), printf(" %d", v), opt(TCP_CORK, 7), getsockopt(p[0], 6, TCP_CORK, &v, &l), printf(" %d", v), getsockopt(p[0], 6, TCP_NODELAY, &v, &l), printf(" %d", v), end();
    int f = open("/tmp/cork", O_RDWR | O_CREAT, 0600), q[2];
    write(f, b, 100), pipe(q);
    off_t o = 0;
    begin("header and sendfile", 0), more(10), there(""), sendfile(p[0], f, &o, 100), there(""), end();
    write(q[1], b, 50);
    begin("splice SPLICE_F_MORE", 0), splice(q[0], 0, p[0], 0, 20, SPLICE_F_MORE), there(""), splice(q[0], 0, p[0], 0, 30, 0), there(""), end();
    begin("SIOCOUTQNSD", 0), more(10), usleep(1000), ioctl(p[0], 0x894B, &v), printf(" %d", v), ioctl(p[0], TIOCOUTQ, &v), printf(" %d", v), end();
    struct sockaddr_in a = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
    int s = socket(AF_INET, SOCK_STREAM, 0);
    l = sizeof a, bind(s, (void *)&a, l), listen(s, 1), getsockname(s, (void *)&a, &l), p[0] = socket(AF_INET, SOCK_STREAM, 0), printf("  set before connecting:"), opt(TCP_CORK, 1), connect(p[0], (void *)&a, l), p[1] = accept(s, 0, 0), send(p[0], b, 10, 0), there(""), end(), close(s);
    s = socket(AF_INET, SOCK_STREAM, 0), a.sin_port = 0, setsockopt(s, 6, TCP_CORK, &one, 4), l = sizeof a, bind(s, (void *)&a, l), listen(s, 1), getsockname(s, (void *)&a, &l), p[1] = socket(AF_INET, SOCK_STREAM, 0), connect(p[1], (void *)&a, l), p[0] = accept(s, 0, 0), l = 4, getsockopt(p[0], 6, TCP_CORK, &v, &l), printf("  set on the listener: %d,", v), send(p[0], b, 10, 0), there(""), end(), close(s);
    unlink("/tmp/cork"), puts("TEST PASS cork");
}
