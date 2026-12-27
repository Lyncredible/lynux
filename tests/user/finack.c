// How soon a FIN is acknowledged, and TCP_QUICKACK after one.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <linux/filter.h>
#include <linux/tcp.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e3 + t.tv_nsec / 1e6; }
static int unacked(int s) { struct tcp_info i; socklen_t n = sizeof i; getsockopt(s, 6, TCP_INFO, &i, &n); return i.tcpi_unacked; }
static void pair(int *p) {
    struct sockaddr_in a = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
    socklen_t n = sizeof a;
    int l = socket(AF_INET, SOCK_STREAM, 0);
    bind(l, (void *)&a, n), listen(l, 1), getsockname(l, (void *)&a, &n), p[0] = socket(AF_INET, SOCK_STREAM, 0), connect(p[0], (void *)&a, n), p[1] = accept(l, 0, 0), close(l);
}
static char ack(int s) { // . at once, d within 60 ms, D later
    double t = now();
    usleep(2000);
    if (!unacked(s)) return '.';
    while (unacked(s) && now() - t < 300) usleep(1000);
    return now() - t < 60 ? 'd' : 'D';
}
static int state(int s) { struct tcp_info i; socklen_t n = sizeof i; getsockopt(s, 6, TCP_INFO, &i, &n); return i.tcpi_state; }
static int quick(int s) { int q; socklen_t l = 4; getsockopt(s, 6, TCP_QUICKACK, &q, &l); return q; }
int main(void) {
    int p[2], one = 1, zero = 0;
    char b[4096] = {0};
    setvbuf(stdout, 0, _IOLBF, 0), alarm(50);
    // How long until the FIN is acknowledged; after data the sender repeats it in 10 ms.
    for (int shut = 0; shut < 2; shut++)
        for (int talk = 0; talk < 3; talk++)
            for (int data = 0; data < 3; data += 2) {
                static const char *const t[] = {"new", "no quick ACKs left", "a conversation"}, *const d[] = {"alone", "", "after data"};
                printf("case: %s, FIN %s%s\n  ", t[talk], d[data], shut ? ", the other side closed before" : "");
                for (int r = 0; r < 4; r++) {
                    pair(p), setsockopt(p[0], 6, TCP_NODELAY, &one, 4), setsockopt(p[1], 6, TCP_NODELAY, &one, 4);
                    for (int i = 0; i < 40 && talk; i++) {
                        send(p[0], b, 1, 0), usleep(200), recv(p[1], b, 10, 0);
                        if (talk == 2) send(p[1], b, 1, 0), usleep(200), recv(p[0], b, 10, 0);
                    }
                    usleep(60000);
                    if (shut) shutdown(p[1], SHUT_WR), usleep(3000);
                    int q = quick(p[1]);
                    if (data) send(p[0], b, 1, 0);
                    shutdown(p[0], SHUT_WR);
                    double at = now();
                    usleep(2000);
                    int s0 = state(p[0]), s1 = state(p[1]), q1 = quick(p[1]);
                    while (unacked(p[0]) && now() - at < 300) usleep(500);
                    double took = now() - at;
                    printf("%s%c %d>%d", r ? ", " : "", took < 25 ? '.' : took < 70 ? 'd' : 'D', q, q1);
                    if (!r) printf(" (states %d %d)", s0, s1);
                    close(p[0]), close(p[1]);
                }
                puts("");
            }
    puts("case: TCP_QUICKACK 2 with unread data, then read");
    for (int v = 1; v < 4; v++) {
        printf("  %d: ", v);
        for (int r = 0; r < 6; r++) {
            pair(p), setsockopt(p[0], 6, TCP_NODELAY, &one, 4);
            for (int i = 0; i < 40; i++) send(p[0], b, 1, 0), usleep(200), recv(p[1], b, 10, 0);
            usleep(60000), setsockopt(p[1], 6, TCP_QUICKACK, &zero, 4), send(p[0], b, 1, 0), usleep(300);
            int u = unacked(p[0]);
            setsockopt(p[1], 6, TCP_QUICKACK, &v, 4), usleep(300);
            int u1 = unacked(p[0]);
            send(p[0], b, 1, 0), usleep(300);
            int u2 = unacked(p[0]);
            recv(p[1], b, 10, 0), usleep(300), printf("%d%d%d%d/%d ", u, u1, u2, unacked(p[0]), quick(p[1])), close(p[0]), close(p[1]);
        }
        puts("");
    }
    // The FIN is lost at first.
    struct sock_filter none = {BPF_RET | BPF_K, 0, 0, 0};
    struct sock_fprog f = {1, &none};
    for (int k = 0; k < 4; k++) {
        static const char *const w[] = {"data comes", "a FIN comes", "data and a FIN come", "data comes, and more was sent"};
        printf("case: a lost FIN, then %s\n ", w[k]);
        pair(p), setsockopt(p[1], 1, SO_ATTACH_FILTER, &f, sizeof f);
        if (k == 3) send(p[0], b, 700, 0);
        shutdown(p[0], SHUT_WR), usleep(1000);
        if (k != 1) send(p[1], b, 100, 0);
        if (k == 1 || k == 2) shutdown(p[1], SHUT_WR);
        usleep(3000), printf(" states %d %d", state(p[0]), state(p[1])), setsockopt(p[1], 1, SO_DETACH_FILTER, &one, 4);
        for (int i = 0; i < 2000 && state(p[0]) == 4; i++) usleep(1000);
        usleep(300000), printf(", then %d %d", state(p[0]), state(p[1])), printf(", read %d", (int)recv(p[0], b, 200, MSG_DONTWAIT)), printf(" and %d\n", (int)recv(p[1], b, 1000, MSG_DONTWAIT)), close(p[0]), close(p[1]);
    }
    puts("TEST PASS finack");
}
