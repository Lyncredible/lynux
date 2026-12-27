// When small segments are acknowledged: the first ones at once (quick ACKs), later ones delayed.
#define _GNU_SOURCE
#include <arpa/inet.h>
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
int main(void) {
    int p[2], one = 1, zero = 0;
    char b[4096] = {0};
    setvbuf(stdout, 0, _IOLBF, 0), alarm(50);
    for (int k = 0; k < 8; k++) {
        static const char *const w[] = {"one way, read", "one way, not read", "one way, 1000 bytes", "answered", "answered, then one way", "TCP_QUICKACK 0", "answered, TCP_QUICKACK 1", "the accepted one sends"};
        pair(p), setsockopt(p[0], 6, TCP_NODELAY, &one, 4), setsockopt(p[1], 6, TCP_NODELAY, &one, 4);
        int from = p[k == 7], to = p[k != 7], n = k == 2 ? 1000 : 1;
        printf("case: %s\n  ", w[k]);
        for (int i = 0; i < 40; i++) {
            if (k == 5 && i == 3) setsockopt(to, 6, TCP_QUICKACK, &zero, 4);
            if (k == 6 && i == 20) setsockopt(to, 6, TCP_QUICKACK, &one, 4);
            int back = k == 3 || k == 6 || k == 4 && i < 10;
            // Linux may send one more quick ACK for larger segments.
            send(from, b, n, 0), putchar(k == 2 && i == 16 ? ack(from), '?' : ack(from));
            if (k != 1) recv(to, b, sizeof b, 0);
            if (back) send(to, b, 1, 0), recv(from, b, 10, 0);
        }
        puts("");
        int q; socklen_t l = 4; getsockopt(to, 6, TCP_QUICKACK, &q, &l), printf("  quickack %d\n", q);
        close(p[0]), close(p[1]);
    }
    for (int k = 0; k < 9; k++) {
        static const char *const w[] = {"read", "read half", "read, two came", "read, answered before", "read, two came, answered before", "peeked", "read, 1000 bytes", "read, 1448 bytes", "read, after a pause"};
        pair(p), setsockopt(p[0], 6, TCP_NODELAY, &one, 4), setsockopt(p[1], 6, TCP_NODELAY, &one, 4);
        printf("case: no quick ACKs left, %s\n  ", w[k]);
        int n = k == 6 ? 1000 : k == 7 ? 1448 : 2;
        for (int i = 0; i < 40; i++) send(p[0], b, n, 0), usleep(300), recv(p[1], b, sizeof b, 0);
        for (int i = 0; i < 12; i++) {
            usleep(k == 8 ? 260000 : 50000);
            if (k == 3 || k == 4) send(p[1], b, 1, 0), recv(p[0], b, 10, 0);
            send(p[0], b, n, 0);
            if (k == 2 || k == 4) send(p[0], b, n, 0);
            usleep(300);
            int was = unacked(p[0]);
            putchar(was ? '-' : '+');
            recv(p[1], b, k == 1 ? 1 : sizeof b, k == 5 ? MSG_PEEK : 0), putchar(ack(p[0]));
            if (k == 1 || k == 5) recv(p[1], b, sizeof b, 0);
        }
        puts(""), close(p[0]), close(p[1]);
    }
    puts("case: TCP_DELACK_MAX_US");
    for (int us = 5000; us <= 200000; us *= 40) {
        pair(p), setsockopt(p[0], 6, TCP_NODELAY, &one, 4), printf("  %s", setsockopt(p[1], 6, 46, &us, 4) ? "refused" : "set");
        for (int i = 0; i < 30; i++) send(p[0], b, 1, 0), usleep(300), recv(p[1], b, 10, 0);
        double sum = 0;
        for (int i = 0; i < 5; i++) {
            double t = now();
            send(p[0], b, 1, 0);
            while (unacked(p[0]) && now() - t < 300) usleep(500);
            sum += now() - t, recv(p[1], b, 10, 0);
        }
        printf(": %s\n", sum < 75 ? "short" : sum < 350 ? "about 40 ms" : "long"), close(p[0]), close(p[1]);
    }
    puts("case: small writes with Nagle, in 100 ms");
    for (int k = 0; k < 2; k++) {
        pair(p);
        if (k) for (int i = 0; i < 40; i++) send(p[0], b, 1, 0), usleep(500), recv(p[1], b, 1, 0);
        double t = now();
        for (int i = 0; i < 10; i++) send(p[0], b, 1, 0);
        int got = 0;
        while (got < 10) got += recv(p[1], b, 100, 0);
        printf("  ten after %d: %s\n", k ? 40 : 0, now() - t < 10 ? "at once" : now() - t < 60 ? "a delayed ACK" : "long");
        close(p[0]), close(p[1]);
    }
    puts("TEST PASS quickack");
}
