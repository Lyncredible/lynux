#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
// Pipe capacity in page slots (merging, packets), F_SETPIPE_SZ and
// F_GETPIPE_SZ, pipe sysctls and per-user limits, pipe2 flags, tee and
// splice slot use. Identical to Linux 7.0.
static char buf[1 << 20];
static long sz(int fd, long a) { long r = fcntl(fd, F_SETPIPE_SZ, a); return r < 0 ? -errno : r; }
static long w(int fd, size_t n) { long r = write(fd, buf, n); return r < 0 ? -errno : r; }
static long r(int fd, size_t n) { long x = read(fd, buf, n); return x < 0 ? -errno : x; }
static void put(const char *p, const char *v) { int fd = open(p, O_WRONLY); int n = write(fd, v, strlen(v)); printf("write %s %s: %d\n", strrchr(p, '/') + 1, v, n < 0 ? -errno : n); close(fd); }
static void cat(const char *p) { char b[64]; int fd = open(p, O_RDONLY); int n = read(fd, b, 63); close(fd); b[n > 0 ? n : 0] = 0; printf("%s: %s", strrchr(p, '/') + 1, b); }
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("first\n");
    int p[2]; pipe2(p, O_NONBLOCK);
    printf("default %d\n", fcntl(p[0], F_GETPIPE_SZ));
    printf("set 0 %ld\n", sz(p[1], 0));
    printf("set 1 %ld\n", sz(p[1], 1));
    printf("set 4097 %ld\n", sz(p[1], 4097));
    printf("set 1M+1 %ld\n", sz(p[1], 1048577));
    printf("set 2^31+1 %ld\n", sz(p[1], (1L << 31) + 1));
    printf("set 2^32+4096 %ld\n", sz(p[1], (1L << 32) + 4096));
    printf("get rd end %d\n", fcntl(p[0], F_GETPIPE_SZ));
    int f = open("/tmp/x", O_CREAT | O_RDWR, 0600);
    printf("get file %d\n", fcntl(f, F_GETPIPE_SZ) < 0 ? errno : 0);
    printf("set file %ld\n", sz(f, 4096));
    cat("/proc/sys/fs/pipe-max-size"); cat("/proc/sys/fs/pipe-user-pages-soft"); cat("/proc/sys/fs/pipe-user-pages-hard");
    // one slot
    sz(p[1], 4096);
    printf("1slot w1 %ld w4095 %ld w1 %ld\n", w(p[1], 1), w(p[1], 4095), w(p[1], 1));
    struct stat st; fstat(p[0], &st); int nr; ioctl(p[0], FIONREAD, &nr); printf("size %ld fionread %d\n", (long)st.st_size, nr);
    struct pollfd pf = {p[1], POLLOUT, 0}; poll(&pf, 1, 0); printf("full pollout %d\n", pf.revents);
    printf("r1 %ld w1 %ld\n", r(p[0], 1), w(p[1], 1));
    printf("shrink busy? set 4096 %ld\n", sz(p[1], 4096));
    printf("drain %ld\n", r(p[0], 8192));
    printf("w4097 %ld\n", w(p[1], 4097));
    printf("drain %ld\n", r(p[0], 8192));
    sz(p[1], 8192);
    printf("2slot w4096 %ld w4096 %ld\n", w(p[1], 4096), w(p[1], 4096));
    printf("shrink to 4096 %ld\n", sz(p[1], 4096));
    printf("r4096 %ld shrink %ld get %d\n", r(p[0], 4096), sz(p[1], 4096), fcntl(p[0], F_GETPIPE_SZ));
    r(p[0], 8192);
    sz(p[1], 65536);
    long tot = 0, n; int cnt = 0; while ((n = w(p[1], 1000)) > 0) { tot += n; cnt++; } printf("fill 1000s: %d writes %ld bytes last %ld\n", cnt, tot, n);
    while (r(p[0], 65536) > 0) {}
    tot = 0; cnt = 0; while ((n = w(p[1], 3000)) > 0) { tot += n; cnt++; } printf("fill 3000s: %d writes %ld bytes last %ld\n", cnt, tot, n);
    while (r(p[0], 65536) > 0) {}
    tot = 0; cnt = 0; while ((n = w(p[1], 5000)) > 0) { tot += n; cnt++; } printf("fill 5000s: %d writes %ld bytes last %ld\n", cnt, tot, n);
    while (r(p[0], 65536) > 0) {}
    w(p[1], 10); w(p[1], 10); printf("read across bufs %ld\n", r(p[0], 100));
    // packet mode
    int q[2]; printf("pipe2 O_DIRECT %d\n", pipe2(q, O_DIRECT | O_NONBLOCK) ? errno : 0);
    w(q[1], 3); w(q[1], 4); printf("packet reads %ld %ld %ld\n", r(q[0], 100), r(q[0], 2), r(q[0], 100));
    w(q[1], 5000); printf("packet big %ld %ld\n", r(q[0], 8192), r(q[0], 8192));
    printf("getfl odirect %d\n", (fcntl(q[1], F_GETFL) & O_DIRECT) != 0);
    int z[2];
    printf("pipe2 bad flag %d\n", pipe2(z, 1) ? errno : 0);
    printf("pipe2 notification %d\n", pipe2(z, 0x80) ? errno : 0);
    put("/proc/sys/fs/pipe-max-size", "5000"); cat("/proc/sys/fs/pipe-max-size");
    put("/proc/sys/fs/pipe-max-size", "3000000000"); cat("/proc/sys/fs/pipe-max-size");
    put("/proc/sys/fs/pipe-max-size", "abc");
    if (!fork()) { setresuid(1000, 1000, 1000); int a[2]; pipe(a); printf("user pipe under small max %d\n", fcntl(a[0], F_GETPIPE_SZ)); put("/proc/sys/fs/pipe-max-size", "65536"); _exit(0); }
    wait(0);
    put("/proc/sys/fs/pipe-max-size", "1048576");
    put("/proc/sys/fs/pipe-user-pages-soft", "16384");
    // tee and splice move whole slots
    int s1[2], s2[2]; pipe2(s1, O_NONBLOCK); pipe2(s2, O_NONBLOCK);
    fcntl(s2[1], F_SETPIPE_SZ, 8192);
    w(s1[1], 10); w(s1[1], 4096); w(s1[1], 10);
    printf("tee %ld\n", (long)tee(s1[0], s2[1], 100000, SPLICE_F_NONBLOCK));
    printf("tee again %ld\n", (long)tee(s1[0], s2[1], 100000, SPLICE_F_NONBLOCK) < 0 ? -errno : 0L);
    printf("after tee w1 into dst %ld\n", w(s2[1], 1));
    while (r(s2[0], 65536) > 0) {}
    printf("splice 5 %ld\n", (long)splice(s1[0], 0, s2[1], 0, 5, SPLICE_F_NONBLOCK));
    printf("merge after splice %ld\n", w(s2[1], 1));
    printf("splice rest %ld\n", (long)splice(s1[0], 0, s2[1], 0, 100000, SPLICE_F_NONBLOCK));
    printf("dst bytes %ld\n", r(s2[0], 100000));
    int nz[2]; char b[64];
    printf("notify pipe2 %d\n", pipe2(nz, 0x80 | O_NONBLOCK) ? errno : 0);
    printf("notify getsz %d\n", fcntl(nz[0], F_GETPIPE_SZ));
    printf("notify setsz %d\n", fcntl(nz[1], F_SETPIPE_SZ, 8192) < 0 ? errno : 0);
    printf("notify write %d\n", write(nz[1], "x", 1) < 0 ? errno : 0);
    printf("notify read %d\n", read(nz[0], b, 64) < 0 ? errno : 0);
    printf("notify set_size ioctl %d\n", ioctl(nz[0], 0x5760, 4) < 0 ? errno : 0);
    printf("notify set_size again %d\n", ioctl(nz[0], 0x5760, 4) < 0 ? errno : 0);
    printf("notify getsz after %d\n", fcntl(nz[0], F_GETPIPE_SZ));
    printf("notify set_size on normal pipe %d\n", ({ int y[2]; pipe(y); ioctl(y[0], 0x5760, 4) < 0 ? errno : 0; }));
    printf("notify filter null %d\n", ioctl(nz[0], 0x5761, 0) < 0 ? errno : 0);
    printf("notify splice to it %d\n", ({ int y[2]; pipe(y); write(y[1], "ab", 2); splice(y[0], 0, nz[1], 0, 2, SPLICE_F_NONBLOCK) < 0 ? errno : 0; }));

    // unprivileged
    if (!fork()) {
        struct rlimit rl = {4096, 4096}; setrlimit(RLIMIT_NOFILE, &rl);
        setresgid(1000, 1000, 1000); setresuid(1000, 1000, 1000);
        int a[2]; pipe(a);
        printf("user set 2M %ld\n", sz(a[1], 2097152));
        printf("user set 1M %ld\n", sz(a[1], 1048576));
        printf("user set 64k %ld\n", sz(a[1], 65536));
        int last = -1, i;
        for (i = 0; i < 1100; i++) { int b[2]; if (pipe(b)) break; close(b[1]); int s = fcntl(b[0], F_GETPIPE_SZ); if (s != last) { printf("pipe %d size %d\n", i, s); last = s; } }
        printf("user grow past soft %ld\n", sz(a[1], 131072));
        _exit(0);
    }
    wait(0);
    printf("TEST PASS pipesz\n");
    return 0;
}
