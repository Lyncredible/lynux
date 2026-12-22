// Linux's number parsing on /proc/sys/net writes: the range of every
// writable one-number entry, found by bisection over the whole tree, and
// the many-valued ones (port and gid ranges, tcp/udp memory), including a
// bad value after good ones, which Linux stores and still fails. Output
// avoids RAM-sized values: the first values and whether the rest stayed.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
static int fd;
static char old[128];

static void fmt(char *b, __int128 v) {
    char t[64];
    int n = 0, k = 0;
    unsigned __int128 u = v < 0 ? -v : v;
    do
        t[n++] = '0' + (int)(u % 10);
    while (u /= 10);
    if (v < 0)
        b[k++] = '-';
    while (n)
        b[k++] = t[--n];
    b[k] = 0;
}

static int ok(__int128 v) {
    char b[64];
    fmt(b, v);
    ssize_t r = pwrite(fd, b, strlen(b), 0);
    if (r > 0 && pwrite(fd, old, strlen(old), 0) < 0)
        printf("restore failed\n");
    return r > 0;
}

static void range(const char *name) {
    char p[128], a[64], b[64];
    snprintf(p, sizeof p, "/proc/sys/%s", name);
    fd = open(p, O_RDWR);
    memset(old, 0, sizeof old);
    if (fd < 0 || pread(fd, old, sizeof old - 1, 0) < 0) {
        printf("%s: unreadable\n", name);
        return;
    }
    old[strcspn(old, "\n")] = 0;
    long long cur = 0;
    sscanf(old, "%lld", &cur);
    if (!ok(cur)) {
        printf("%s: current rejected\n", name);
        close(fd);
        return;
    }
    __int128 lo = cur, hi = (__int128)1 << 64;
    if (ok(hi))
        lo = hi;
    else
        while (hi - lo > 1) {
            __int128 m = lo + (hi - lo) / 2;
            if (ok(m))
                lo = m;
            else
                hi = m;
        }
    fmt(b, lo);
    lo = -((__int128)1 << 63) - 1;
    hi = cur;
    if (ok(lo))
        hi = lo;
    else
        while (hi - lo > 1) {
            __int128 m = lo + (hi - lo) / 2;
            if (ok(m))
                hi = m;
            else
                lo = m;
        }
    fmt(a, hi);
    printf("%s: %s..%s\n", name, a, b);
    close(fd);
}


static void walk(const char *d) {
    DIR *x = opendir(d);
    if (!x) return;
    struct dirent *e;
    while ((e = readdir(x))) {
        if (e->d_name[0] == '.') continue;
        char p[512];
        snprintf(p, sizeof p, "%s/%s", d, e->d_name);
        struct stat st;
        if (lstat(p, &st)) continue;
        if (S_ISDIR(st.st_mode)) { walk(p); continue; }
        if ((st.st_mode & 0600) != 0600) continue;
        char b[128] = {0};
        int f = open(p, O_RDONLY);
        int n = f >= 0 ? read(f, b, 127) : -1;
        if (f >= 0) close(f);
        if (n <= 0) continue;
        char *end;
        strtoll(b, &end, 10);
        if (end == b || *end != '\n') { if (n > 0 && strchr(b, '\t')) printf("%s: multi\n", p + 14); continue; }
        range(p + 10);
    }
    closedir(x);
}
static void multi(const char *name, const char *v) {
    char p[96], o[128] = {0}, now[128] = {0};
    snprintf(p, sizeof p, "/proc/sys/net/%s", name);
    int f = open(p, O_RDWR);
    if (pread(f, o, sizeof o - 1, 0) < 0)
        return;
    ssize_t r = pwrite(f, v, strlen(v), 0);
    int e = errno;
    if (pread(f, now, sizeof now - 1, 0) < 0)
        return;
    // Each value if it changed, "=" if it stayed.
    long long nv[3] = {0}, ov[3] = {0};
    int n = sscanf(now, "%lld %lld %lld", &nv[0], &nv[1], &nv[2]);
    sscanf(o, "%lld %lld %lld", &ov[0], &ov[1], &ov[2]);
    printf("%s <- [%s]: %zd errno %d, now", name, v, r, r < 0 ? e : 0);
    for (int k = 0; k < n; k++)
        if (nv[k] == ov[k])
            printf(" =");
        else
            printf(" %lld", nv[k]);
    printf("\n");
    if (pwrite(f, o, strlen(o), 0) < 0)
        printf("restore failed\n");
    close(f);
}

int main(void) {
    // nf_hooks_lwtunnel turns on and then stays on.
    const char *lw[] = {"1", "0", "1", "0"};
    int lf = open("/proc/sys/net/netfilter/nf_hooks_lwtunnel", O_RDWR);
    for (int i = 0; i < 4; i++) {
        char now[16] = {0};
        ssize_t r = pwrite(lf, lw[i], 1, 0);
        int e = errno;
        if (pread(lf, now, sizeof now - 1, 0) < 0)
            return 1;
        now[strcspn(now, "\n")] = 0;
        printf("nf_hooks_lwtunnel <- %s: %zd errno %d, now %s\n", lw[i], r, r < 0 ? e : 0, now);
    }
    close(lf);
    walk("/proc/sys/net");
    const char *N[] = {"ipv4/ip_local_port_range", "ipv4/ping_group_range", "ipv4/tcp_mem", "ipv4/tcp_rmem",
                       "ipv4/tcp_wmem", "ipv4/udp_mem"};
    const char *V[] = {"-1", "0", "1", "2147483647", "2147483648", "4294967294", "4294967295", "4294967296",
                       "9223372036854775807", "18446744073709551615", "0x10 0x20", "4095", "4096",
                       "40000", "4096 1", "4096 0", "4096 4096 1", "4096 4096 0", "1 1 1", "4096 100 10",
                       "1 2 x", "40000 x"};
    for (int i = 0; i < 6; i++)
        for (int j = 0; j < 22; j++)
            multi(N[i], V[j]);
    printf("TEST PASS netint\n");
    return 0;
}
