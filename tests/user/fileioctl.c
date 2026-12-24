// The ioctls every file has (FIGETBSZ, FIOQSIZE, FIBMAP, FS_IOC_FIEMAP,
// FIFREEZE, FS_IOC_GETFSUUID), those of /dev/random and epoll, and which of
// them landlock restricts on devices.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/landlock.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#ifndef LANDLOCK_ACCESS_FS_IOCTL_DEV
#define LANDLOCK_ACCESS_FS_IOCTL_DEV (1ULL << 15)
#endif
#ifndef FS_IOC_GETFSUUID
#define FS_IOC_GETFSUUID 0x80111500
#endif
static void pr(const char *n, const char *w, long r, void *b, int len) {
    printf("%s %s: ", n, w);
    if (r < 0) { printf("%s\n", strerrorname_np(errno)); return; }
    printf("%ld", r);
    for (int i = 0; i < len; i++) printf(" %02x", ((unsigned char *)b)[i]);
    printf("\n");
}
static void all(const char *n, int fd) {
    unsigned char b[64];
#define T(name, cmd, len, first) do { memset(b, 0, sizeof b); *(int *)b = first; pr(n, name, ioctl(fd, cmd, b), b, len); } while (0)
    T("figetbsz", FIGETBSZ, 4, 0);
    T("fioqsize", 0x5460, 8, 0);
    T("fibmap", FIBMAP, 4, 0);
    T("fibmap-neg", FIBMAP, 4, -1);
    T("fiemap", 0xc020660b, 0, 0);
    T("getversion", FS_IOC_GETVERSION, 0, 0);
    T("fsuuid", FS_IOC_GETFSUUID, 1, 0);
    T("fssysfs", 0x80811501, 1, 0);
    T("fifreeze", 0xc0045877, 0, 0);
    T("fithaw", 0xc0045878, 0, 0);
    T("fitrim", 0xc0185879, 0, 0);
    T("fslabel", 0x81009431, 0, 0);
    T("unknown", 0xffffffff, 0, 0);
    T("zero", 0, 0, 0);
    pr(n, "figetbsz-null", ioctl(fd, FIGETBSZ, 0), b, 0);
    pr(n, "fioqsize-null", ioctl(fd, 0x5460, 0), b, 0);
    pr(n, "fsuuid-null", ioctl(fd, FS_IOC_GETFSUUID, 0), b, 0);
}
int main(void) {
    static char obuf[1 << 17];
    setvbuf(stdout, obuf, _IOFBF, sizeof obuf);
    printf("start\n");
    mkdir("/tmp/m", 0755); mkdir("/tmp/p", 0755); mkdir("/tmp/s", 0755); mkdir("/tmp/r", 0755);
    mount("t", "/tmp/m", "tmpfs", 0, 0);
    mount("t", "/tmp/r", "ramfs", 0, 0);
    mount("p", "/tmp/p", "proc", 0, 0);
    mount("s", "/tmp/s", "sysfs", 0, 0);
    int f = open("/tmp/m/f", O_RDWR | O_CREAT, 0600);
    write(f, "hello", 5);
    all("tmpfs", f);
    int v = 0;
    all("dir", open("/tmp/m", O_RDONLY));
    int g = open("/tmp/r/f", O_RDWR | O_CREAT, 0600);
    write(g, "hello", 5);
    all("ramfs", g);
    all("proc", open("/tmp/p/version", O_RDONLY));
    all("procdir", open("/tmp/p", O_RDONLY));
    all("sysfs", open("/tmp/s/devices/system/cpu/online", O_RDONLY));
    all("sysdir", open("/tmp/s", O_RDONLY));
    int pp[2]; pipe(pp);
    all("pipe", pp[0]);
    all("null", open("/dev/null", O_RDWR));
    all("urandom", open("/dev/urandom", O_RDWR));
    all("epoll", epoll_create1(0));
    int m = memfd_create("x", MFD_ALLOW_SEALING);
    ftruncate(m, 100);
    all("memfd", m);
    all("socket", socket(AF_UNIX, SOCK_STREAM, 0));
    all("nsfd", open("/tmp/p/self/ns/uts", O_RDONLY));
    int o = open("/tmp/m", O_PATH);
    all("opath", o);
    pr("opath", "fioclex", ioctl(o, FIOCLEX), &v, 0);
    pr("opath", "fionbio", ioctl(o, FIONBIO, &v), &v, 0);
    pr("bad", "fioclex", ioctl(99, FIOCLEX), &v, 0);
    int u = open("/dev/urandom", O_RDWR);
    v = 0;
    pr("urandom", "entcnt", ioctl(u, 0x80045200, &v), &v, 4);
    v = 8;
    pr("urandom", "addtoentcnt", ioctl(u, 0x40045201, &v), &v, 0);
    v = -8;
    pr("urandom", "addtoentcnt-neg", ioctl(u, 0x40045201, &v), &v, 0);
    struct { int c, s; char b[8]; } ae = {8, 8, "abcdefg"};
    pr("urandom", "addentropy", ioctl(u, 0x40085203, &ae), &v, 0);
    ae.c = -1;
    pr("urandom", "addentropy-neg", ioctl(u, 0x40085203, &ae), &v, 0);
    pr("urandom", "zapentcnt", ioctl(u, 0x5204), &v, 0);
    pr("urandom", "clearpool", ioctl(u, 0x5206), &v, 0);
    pr("urandom", "reseed", ioctl(u, 0x5207), &v, 0);
    pr("urandom", "getpool", ioctl(u, 0x80085202, &ae), &v, 0);
    int ep = epoll_create1(0);
    struct { unsigned us; unsigned short bud; unsigned char pref, pad; } ep1 = {7, 64, 1, 0}, ep2;
    pr("epoll", "setparams", ioctl(ep, 0x40088a01, &ep1), &v, 0);
    pr("epoll", "getparams", ioctl(ep, 0x80088a02, &ep2), &ep2, 8);
    ep1.pad = 1; pr("epoll", "set-pad", ioctl(ep, 0x40088a01, &ep1), &v, 0);
    ep1.pad = 0; ep1.pref = 2; pr("epoll", "set-prefer", ioctl(ep, 0x40088a01, &ep1), &v, 0);
    ep1.pref = 0; ep1.us = 1u << 31; pr("epoll", "set-usecs", ioctl(ep, 0x40088a01, &ep1), &v, 0);
    ep1.us = 0; ep1.bud = 65; pr("epoll", "set-budget", ioctl(ep, 0x40088a01, &ep1), &v, 0);
    v = 77; ioctl(f, FIBMAP, &v); pr("tmpfs", "fibmap-out", 0, &v, 4);
    ae.c = 8; ae.s = -1; pr("urandom", "addentropy-len", ioctl(u, 0x40085203, &ae), &v, 0);
    {   // The UUID: one per filesystem, version 4, and the same each time.
        unsigned char x[4][17] = {0};
        int fds[4] = {open("/tmp/m", O_RDONLY), open("/tmp/s", O_RDONLY), open("/dev/null", O_RDONLY), open("/dev/zero", O_RDONLY)};
        for (int i = 0; i < 4; i++) ioctl(fds[i], FS_IOC_GETFSUUID, x[i]);
        v = (memcmp(x[0], x[1], 17) != 0) | (memcmp(x[2], x[3], 17) == 0) << 1 | (memcmp(x[0], x[2], 17) != 0) << 2;
        pr("uuid", "compare", x[0][7] >> 4, &v, 1);
    }
    int r = open("/dev/random", O_RDONLY);
    v = 0;
    pr("random", "entcnt", ioctl(r, 0x80045200, &v), &v, 4);
    fflush(stdout);
    if (!fork()) {
        struct landlock_ruleset_attr la = {.handled_access_fs = LANDLOCK_ACCESS_FS_IOCTL_DEV};
        int l = syscall(SYS_landlock_create_ruleset, &la, sizeof la, 0);
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        pr("landlock", "restrict", syscall(SYS_landlock_restrict_self, l, 0), &v, 0);
        all("lldev", open("/dev/urandom", O_RDWR));
        fflush(stdout);
        _exit(0);
    }
    wait(0);
    setresuid(1000, 1000, 1000);
    pr("user", "fibmap", ioctl(f, FIBMAP, &v), &v, 0);
    pr("user", "fifreeze", ioctl(f, 0xc0045877, 0), &v, 0);
    pr("user", "zapentcnt", ioctl(u, 0x5204), &v, 0);
    pr("user", "addtoentcnt", ioctl(u, 0x40045201, &v), &v, 0);
    pr("user", "reseed", ioctl(u, 0x5207), &v, 0);
    pr("user", "epoll-budget", ioctl(ep, 0x40088a01, &ep1), &v, 0);
    pr("user", "fithaw", ioctl(f, 0xc0045878, 0), &v, 0);
    printf("TEST PASS fileioctl\n");
    return 0;
}
