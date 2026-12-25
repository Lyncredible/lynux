// SOL_SOCKET options on every kind of socket: what setting them returns
// and what getting them then gives.
#define _GNU_SOURCE
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
static struct { const char *n; int d, t, p; } s[] = {
    {"tcp", AF_INET, SOCK_STREAM, 0}, {"tcp6", AF_INET6, SOCK_STREAM, 0}, {"udp", AF_INET, SOCK_DGRAM, 0},
    {"raw", AF_INET, SOCK_RAW, 1}, {"unix", AF_UNIX, SOCK_STREAM, 0}, {"unixd", AF_UNIX, SOCK_DGRAM, 0},
    {"netlink", AF_NETLINK, SOCK_RAW, 0}, {"packet", AF_PACKET, SOCK_RAW, 0}};
static const char *err(int r) { return r < 0 ? strerrorname_np(errno) : "0"; }

static char out[8][4096], *w;
#define P(...) (w += sprintf(w, __VA_ARGS__))

static void show(int fd, int n, int cap) {
    unsigned char b[256];
    socklen_t len = cap;
    if (getsockopt(fd, 1, n, b, &len) < 0) {
        P(" %s", err(-1));
        return;
    }
    P(" %u", len);
    if (n == 57 || n == 71)
        return; // cookies
    P(":");
    for (unsigned k = 0; k < len && k < 40; k++)
        P("%02x", b[k]);
}

static void values(int k, int n) {
    static const int v[] = {1, 0, -1, 2, 7, 100, 3000, 100000, 0x7fffffff, (int)0x80000000};
    char last[64] = "";
    int fd = socket(s[k].d, s[k].t, s[k].p);
    for (int i = 0; i < 10; i++) {
        char now[64], *p = now;
        // TCP's largest SO_RCVLOWAT depends on the memory there is.
        if (n == 18 && k < 2 && (v[i] < 0 || v[i] > 100000))
            continue;
        int r = setsockopt(fd, 1, n, &v[i], 4);
        p += sprintf(p, "%s", err(r));
        if (!r) {
            int x = 0;
            socklen_t l = 4;
            if (!getsockopt(fd, 1, n, &x, &l))
                p += sprintf(p, "/%d", x);
        }
        if (strcmp(now, last))
            P(" %d=%s", v[i], now); // as the one before if left out
        strcpy(last, now);
    }
    P(" short=%s", err(setsockopt(fd, 1, n, "\1", 2)));
    close(fd);
}

// One line for all the kinds of socket (up to `kinds`) that do the same.
static void table(const char *what, int kinds, void (*f)(int, int)) {
    for (int n = 1; n < 86; n++) {
        for (int k = 0; k < kinds; k++) {
            w = out[k];
            *w = 0;
            f(k, n);
        }
        for (int k = 0; k < kinds; k++) {
            int seen = 0;
            for (int j = 0; j < k; j++)
                seen |= !strcmp(out[j], out[k]);
            if (seen)
                continue;
            printf("%s %d", what, n);
            for (int j = k; j < kinds; j++)
                if (!strcmp(out[j], out[k]))
                    printf(" %s", s[j].n);
            printf(":%s\n", out[k]);
        }
        fflush(stdout);
    }
}

static void gets(int k, int n) {
    int fd = socket(s[k].d, s[k].t, s[k].p);
    show(fd, n, 256);
    show(fd, n, 4);
    show(fd, n, 3);
    close(fd);
}

int main(void) {
    table("get", 8, gets);
    table("set", 8, values);
    if (setresuid(1000, 1000, 1000))
        return 1;
    table("user", 1, values);
    puts("TEST PASS sockopts");
    return 0;
}
