// SOL_SOCKET options with more than one int, those that go together, and
// what an accepted connection takes over.
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <net/if.h>
#include <linux/filter.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
static const char *err(int r) { return r < 0 ? strerrorname_np(errno) : "0"; }
static void hex(int r, unsigned char *b, socklen_t l) { if (r < 0) { printf("%s\n", err(r)); return; } printf("%u ", l); for (unsigned i = 0; i < l && i < 40; i++) printf("%02x", b[i]); printf("\n"); }
static void get(const char *w, int fd, int n, int cap) { unsigned char b[256] = {0}; socklen_t l = cap; int r = getsockopt(fd, 1, n, b, &l); printf("%s: ", w); hex(r, b, l); }
int main(void) {
    setvbuf(stdout, 0, _IOFBF, 1 << 16);
    int on = 1, off = 0;
    int s = socket(AF_INET, SOCK_DGRAM, 0), t = socket(AF_INET, SOCK_STREAM, 0);
    struct ifreq ifr = {.ifr_name = "lo"};
    ioctl(s, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    ioctl(s, SIOCSIFFLAGS, &ifr);
    printf("dev lo %s\n", err(setsockopt(s, 1, 25, "lo", 3)));
    get("dev", s, 25, 16);
    get("dev15", s, 25, 15);
    get("dev256", s, 25, 256);
    get("ifindex", s, 62, 4);
    printf("dev long %s\n", err(setsockopt(s, 1, 25, "loxxxxxxxxxxxxxxxxxxxxxxxxx", 20)));
    printf("dev len0 %s\n", err(setsockopt(s, 1, 25, "lo", 0)));
    get("dev", s, 25, 16);
    printf("ifindex 77 %s\n", err(setsockopt(s, 1, 62, &(int){77}, 4)));
    get("dev", s, 25, 16);
    setsockopt(s, 1, 62, &off, 4);
    for (int c = -1; c < 13; c++) for (int f = 0; f < 5; f++) { int x[2] = {c, f}; if (f && c != 1 && c != 11) continue; printf("txtime %d %d %s ", c, f, err(setsockopt(s, 1, 61, x, 8))); get("", s, 61, 8); }
    long pr = 0x123456789aL;
    printf("pacing %s\n", err(setsockopt(t, 1, 47, &pr, 8)));
    get("pacing", t, 47, 8);
    get("pacing4", t, 47, 4);
    int lk = 3;
    get("lock", t, 72, 4);
    setsockopt(t, 1, 7, &(int){9000}, 4);
    get("lock snd", t, 72, 4);
    setsockopt(t, 1, 8, &(int){9000}, 4);
    get("lock both", t, 72, 4);
    get("meminfo", t, 55, 36);
    setsockopt(t, 1, 72, &off, 4);
    get("unlock", t, 72, 4);
    get("snd", t, 7, 4);
    for (int n = 32; n < 34; n++) { int v[] = {100, 9000000, -1, 0x7fffffff}; for (int i = 0; i < 4; i++) { printf("force %d %d %s ", n, v[i], err(setsockopt(t, 1, n, &v[i], 4))); get("", t, n == 32 ? 7 : 8, 4); } }
    for (int i = 0; i < 20; i++) { int v = 1 << i; int q = socket(AF_INET, SOCK_DGRAM, 0); printf("tsing %d %s", i, err(setsockopt(q, 1, 37, &v, 4))); get("", q, 37, 8); if (i == 3) { setsockopt(q, 1, 65, &v, 4); get("new", q, 65, 8); get("old", q, 37, 8); get("nstimestamp", q, 64, 4); } close(q); }
    { int q = socket(AF_INET, SOCK_DGRAM, 0), v[2] = {0x18, 5}; printf("tsing8 %s", err(setsockopt(q, 1, 37, v, 8))); get("", q, 37, 8); v[0] |= 1 << 15; printf("phc %s\n", err(setsockopt(q, 1, 37, v, 8))); close(q); }
    int li[2] = {1, 5};
    setsockopt(s, 1, 13, li, 8);
    get("linger", s, 13, 8);
    li[0] = 0;
    li[1] = 9;
    setsockopt(s, 1, 13, li, 8);
    get("linger off", s, 13, 8);
    li[0] = 7;
    li[1] = -3;
    setsockopt(s, 1, 13, li, 8);
    get("linger neg", s, 13, 8);
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f000001), .sin_port = htons(5555)};
    int a = socket(AF_INET, SOCK_DGRAM, 0);
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(ls, 1, 12, &(int){4}, 4);
    setsockopt(ls, 1, 36, &(int){9}, 4);
    setsockopt(ls, 1, 8, &(int){9000}, 4);
    bind(ls, (void *)&sa, 16);
    listen(ls, 5);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (void *)&sa, 16);
    int ac = accept(ls, 0, 0);
    get("inherit prio", ac, 12, 4);
    get("inherit mark", ac, 36, 4);
    get("inherit rcvbuf", ac, 8, 4);
    get("inherit lock", ac, 72, 4);
    get("peername tcp", ac, 28, 2);
    get("reuse", ac, 2, 4);
    printf("tcp tsid %s\n", err(setsockopt(ac, 1, 37, &(int){1 << 7}, 4)));
    { unsigned long c1, c2; socklen_t l = 8; getsockopt(s, 1, 57, &c1, &l); getsockopt(t, 1, 57, &c2, &l); printf("cookies differ %d ", c1 != c2); getsockopt(s, 1, 57, &c2, &l); printf("stable %d ", c1 == c2 && c1); getsockopt(s, 1, 71, &c1, &l); getsockopt(t, 1, 71, &c2, &l); printf("netns same %d nonzero %d\n", c1 == c2, c1 != 0); }
    int rp = socket(AF_INET, SOCK_DGRAM, 0);
    setsockopt(rp, 1, 15, &on, 4);
    printf("detach: reuseport %s\n", err(setsockopt(rp, 1, 68, &on, 4)));
    setsockopt(rp, 1, 70, &(int){64}, 4);
    setresuid(1000, 1000, 1000);
    printf("budget: down %s", err(setsockopt(rp, 1, 70, &(int){5}, 4)));
    printf(" up %s\n", err(setsockopt(rp, 1, 70, &(int){6}, 4)));
    struct sock_filter f = BPF_STMT(BPF_RET | BPF_K, 0xffff);
    struct sock_fprog p = {1, &f};
    printf("user filter udp %s tcp %s\n", err(setsockopt(a, 1, 26, &p, 16)), err(setsockopt(t, 1, 26, &p, 16)));
    int us = socket(AF_INET, SOCK_DGRAM, 0);
    printf("user filter own %s len4 %s\n", err(setsockopt(us, 1, 26, &p, 16)), err(setsockopt(us, 1, 26, &p, 4)));
    printf("user lock %s", err(setsockopt(us, 1, 44, &on, 4)));
    printf(" then filter %s len4 %s\n", err(setsockopt(us, 1, 26, &p, 16)), err(setsockopt(us, 1, 26, &p, 4)));
    { int x[2] = {0, 0}; printf("user txtime real %s", err(setsockopt(us, 1, 61, x, 8))); x[0] = 1; printf(" mono %s", err(setsockopt(us, 1, 61, x, 8))); x[0] = 3; printf(" bad %s\n", err(setsockopt(us, 1, 61, x, 8))); }
    // Root in namespaces of one's own: enough for some.
    printf("unshare: %s\n", err(unshare(CLONE_NEWUSER | CLONE_NEWNET)));
    int own = socket(AF_INET, SOCK_STREAM, 0);
    static const int names[] = {1, 12, 32, 33, 36, 69, 70, 62, 7};
    for (unsigned i = 0; i < sizeof names / sizeof *names; i++)
        printf("own namespace %d: %s\n", names[i], err(setsockopt(own, 1, names[i], &(int){9}, 4)));
    printf("own namespace txtime: %s\n", err(setsockopt(own, 1, 61, (int[]){0, 0}, 8)));
    printf("own namespace filter: %s\n", err(setsockopt(own, 1, 26, &p, 16)));
    printf("old socket mark: %s\n", err(setsockopt(us, 1, 36, &on, 4)));
    printf("TEST PASS sockvals\n");
    return 0;
}
