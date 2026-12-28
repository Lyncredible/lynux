// fallocate's modes on ext4.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>
static const char *res(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }
static char b[1 << 20]; static int bs;
// The file as runs: a letter or 0 for each block (? mixed), its size and blocks.
static void show(int f) {
    struct stat s; fstat(f, &s); long n = pread(f, b, sizeof b, 0); printf("    size %ld, blocks %ld:", (long)s.st_size, (long)s.st_blocks * 512 / bs);
    int last = -1, c = 0; for (long i = 0; i <= n; i += bs) { int v = -2; if (i < n) { v = b[i]; for (long k = i; k < n && k < i + bs; k++) if (b[k] != v) { v = '?'; break; } } if (v == last) c++; else { if (c) printf(" %d*%c", c, last ? last : '0'); last = v, c = 1; } } puts("");
    printf("    data"); off_t a = 0, e; for (int i = 0; i < 9; i++) { if ((a = lseek(f, a, SEEK_DATA)) < 0) { printf(" %s", strerrorname_np(errno)); break; } e = lseek(f, a, SEEK_HOLE), printf(" %ld-%ld", (long)a, (long)e), a = e; } puts("");
}
static int fresh(int n, int tail) { unlink("/d/f"); int f = open("/d/f", O_CREAT | O_RDWR, 0600); static char w[65536]; for (int i = 0; i < n; i++) memset(w, 'a' + i % 26, bs), pwrite(f, w, bs, (long)i * bs); if (tail) memset(w, 'z', tail), pwrite(f, w, tail, (long)n * bs); fsync(f); return f; }
static void one(const char *n, int blocks, int tail, int mode, long off, long len) { int f = fresh(blocks, tail); printf("  %s: %s\n", n, res(fallocate(f, mode, off, len))); show(f); fsync(f); close(f); }
static volatile char *map, val; static volatile int go; static long at;
static void *store(void *x) { while (!go) ; map[at] = val; return 0; }
int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IOLBF, 0); mkdir("/proc", 0755), mount("p", "/proc", "proc", 0, 0), mkdir("/dev", 0755), mkdir("/d", 0755); char l[99]; int maj, min; FILE *q = fopen("/proc/partitions", "r");
    while (fgets(l, 99, q)) if (strstr(l, " vda") && sscanf(l, "%d %d", &maj, &min) == 2) unlink("/dev/vda"), mknod("/dev/vda", S_IFBLK | 0600, makedev(maj, min));
    printf("mount: %s\n", res(mount("/dev/vda", "/d", "ext4", 0, 0))); struct stat s; stat("/d", &s); { struct statfs v; statfs("/d", &v), bs = v.f_bsize; } printf("block size %d\n", bs); if (!fork()) {
    enum { KEEP = 1, PUNCH = 2, COLLAPSE = 8, ZERO = 16, INSERT = 32, UNSHARE = 64, WZERO = 128 }; int B = bs;
    puts("case: allocate"); one("past the end", 2, 0, 0, 0, 6 * B), one("keeping the size", 2, 0, KEEP, 0, 6 * B), one("a gap", 2, 0, 0, 5 * B + 1, 10), one("within", 4, 0, 0, B, B), one("unshare", 2, 0, UNSHARE, 0, 4 * B), one("too far", 1, 0, 0, 1l << 45, B), one("beyond", 1, 0, 0, (1l << 44) - B, B);
    int f = fresh(2, 0); fallocate(f, 0, 0, 8 * B), memset(b, 'W', B), pwrite(f, b, B, 5 * B), puts("  then written in the middle"), show(f); fsync(f), ftruncate(f, 6 * B), puts("  and cut"), show(f), ftruncate(f, 7 * B), puts("  and grown"), show(f), close(f); f = fresh(2, 0), fallocate(f, KEEP, 0, 8 * B), ftruncate(f, 2 * B), puts("  kept size, cut to it"), show(f), ftruncate(f, 4 * B), puts("  and grown"), show(f), close(f);
    puts("case: punch"); one("whole", 6, 0, PUNCH | KEEP, B, 2 * B), one("parts", 6, 0, PUNCH | KEEP, B / 2, 3 * B), one("within one", 6, 0, PUNCH | KEEP, B + 8, 16), one("to the tail", 3, 100, PUNCH | KEEP, B, 9 * B), one("the tail itself", 3, 100, PUNCH | KEEP, 3 * B, 50), one("past the end", 3, 0, PUNCH | KEEP, 5 * B, B), one("without keep", 3, 0, PUNCH, B, B);
    puts("case: zero"); one("whole", 6, 0, ZERO, B, 2 * B), one("parts", 6, 0, ZERO, B / 2, 3 * B), one("within one", 6, 0, ZERO, B + 8, 16), one("growing", 3, 0, ZERO, 2 * B, 4 * B), one("growing, kept", 3, 0, ZERO | KEEP, 2 * B, 4 * B), one("past the end", 2, 0, ZERO, 4 * B, B + 5);
    puts("case: collapse"); one("middle", 6, 0, COLLAPSE, B, 2 * B), one("start", 6, 100, COLLAPSE, 0, B), one("unaligned", 6, 0, COLLAPSE, B, B + 1), one("to the end", 6, 0, COLLAPSE, 4 * B, 2 * B), one("past the end", 6, 0, COLLAPSE, 9 * B, B), one("with keep", 6, 0, COLLAPSE | KEEP, B, B);
    puts("case: insert"); one("middle", 4, 0, INSERT, B, 2 * B), one("start", 4, 100, INSERT, 0, B), one("unaligned", 4, 0, INSERT, 1, B), one("at the end", 4, 0, INSERT, 4 * B, B), one("within a tail", 4, 100, INSERT, 4 * B, B), one("too long", 4, 0, INSERT, B, 1l << 44);
    puts("case: write zeroes"); one("whole", 4, 0, WZERO, B, B), one("growing", 2, 0, WZERO, B, 4 * B);
    puts("case: many"); f = fresh(40, 0); int e = 0; for (int i = 1; i < 40; i += 2) e |= fallocate(f, PUNCH | KEEP, (long)i * B, B); printf("  every other: %d\n", e), show(f), fsync(f); for (int i = 0; i < 10; i++) e |= fallocate(f, COLLAPSE, (long)(i + 1) * B, B); printf("  closed up: %d\n", e), show(f); e = fallocate(f, INSERT, 3 * B, 5 * B); printf("  opened: %d\n", e), show(f), close(f);
    puts("case: times"); static const struct { const char *n; int mode; long off, len; } T[] = {{"allocate", 0, 0, 8}, {"keep", KEEP, 0, 8}, {"nothing new", 0, 0, 1}, {"punch", PUNCH | KEEP, 0, 1}, {"punch past the end", PUNCH | KEEP, 9, 1}, {"zero", ZERO, 0, 1}, {"collapse", COLLAPSE, 0, 1}, {"insert", INSERT, 1, 1}};
    for (int i = 0; i < 8; i++) { f = fresh(3, 0); struct timespec old[2] = {{1000, 0}, {1000, 0}}; futimens(f, old); fchmod(f, 06755); struct stat x, y; fstat(f, &x); usleep(20000); int r = fallocate(f, T[i].mode, T[i].off * B, T[i].len * B); fstat(f, &y); printf("  %s: %s%s%s, mode %o\n", T[i].n, res(r), y.st_mtime != 1000 ? ", mtime" : "", y.st_ctim.tv_sec != x.st_ctim.tv_sec || y.st_ctim.tv_nsec != x.st_ctim.tv_nsec ? ", ctime" : "", y.st_mode & 07777); close(f); }
    puts("case: by another"); chmod("/d", 0777); for (int i = 0; i < 8; i++) { f = fresh(3, 0); fchmod(f, 06777); struct stat y; fflush(stdout); if (!fork()) { setgid(1000), setuid(1000); int g = open("/d/f", O_RDWR); int r = fallocate(g, T[i].mode, T[i].off * B, T[i].len * B); fstat(f, &y); printf("  %s: %s, mode %o\n", T[i].n, res(r), y.st_mode & 07777); fflush(stdout); _exit(0); } wait(0); close(f); }
    puts("case: a full disk"); f = fresh(1, 0); printf("  more than there is: %s\n", res(fallocate(f, 0, 0, 1l << 30))); printf("  write to it: %s\n", res(pwrite(f, "x", 1, 9 * B))); int g = open("/d/g", O_CREAT | O_RDWR, 0600); pwrite(g, b, 1, 0); while (!fallocate(f, 1, 0, 1l << 30)); printf("  past the end: %s", res(fallocate(g, 0, 5 * B, B))); fstat(g, &s); printf(", size %ld\n", (long)s.st_size); fchmod(f, 06777); fflush(stdout); if (!fork()) { setgid(1000), setuid(1000); f = open("/d/f", O_RDWR); printf("  zeroed by another: %s", res(fallocate(f, ZERO, B / 2, 1l << 30))); fstat(f, &s); printf(", mode %o\n", s.st_mode & 07777); fflush(stdout); _exit(0); } wait(0); close(g), unlink("/d/g"); ftruncate(f, 0), fsync(f); printf("  after a cut: %s\n", res(fallocate(f, 0, 0, 1 << 20))); close(f);
    puts("case: stores meanwhile"); f = fresh(8, 0); map = mmap(0, 65536, 3, MAP_SHARED, f, 0); int lost[2] = {}; for (int r = 1; r <= 1000; r++) { pthread_t t; long far = 5 * 4096; at = far; char v = r % 100 + 1; char x = 0, y = 0; val = v; memset(b, 0, 8 * 4096), pwrite(f, b, 8 * 4096, 0), ftruncate(f, 8 * 4096); go = 0; pthread_create(&t, 0, store, 0); int ins = r & 1; go = 1; for (volatile int d = r % 97 * 8; d > 0; d--) ; fallocate(f, ins ? INSERT : COLLAPSE, 0, 4096); pthread_join(t, 0); pread(f, &x, 1, far), pread(f, &y, 1, far + (ins ? 4096 : -4096)); lost[ins] += x != v && y != v; } printf("  lost: %d, %d\n", lost[0], lost[1]); munmap((void *)map, 65536), close(f);
    puts("case: no room for the tree"); f = fresh(20, 0); fsync(f); for (int i = 0; i < 3; i++) fallocate(f, PUNCH | KEEP, (i * 5 + 4) * B, B); map = mmap(0, 20 * B, 3, MAP_SHARED, f, 0); { int g = open("/d/g", O_CREAT | O_RDWR, 0600); while (!fallocate(g, KEEP, 0, 1l << 30)) ; for (long i = 1 << 20; i > 0; i /= 2) while (!fallocate(g, KEEP, 1l << 30, i)) ;
      for (int i = 0; i < 2; i++) { memset((void *)(map + 16 * B), 'X' + i, B); int r = fallocate(f, i ? COLLAPSE : INSERT, i ? 4096 * 2 : 4096 * 2, 4096); long at = 16l * B + (r ? 0 : i ? -4096 : 4096); char x = 0, y = 0; pread(f, &x, 1, at), pread(f, &y, 1, 0); printf("  %s: stored %c, start %c\n", i ? "collapse" : "insert", x, y); if (!r && !i) fallocate(f, COLLAPSE, 4096 * 2, 4096); } close(g), unlink("/d/g"); } munmap((void *)map, 20 * B), close(f);
    puts("case: converted meanwhile"); f = fresh(3, 0); fsync(f); fflush(stdout); { int k = fork(), odd = 0, okd = 0; if (!k) for (;;) { int fl = 0; ioctl(f, FS_IOC_GETFLAGS, &fl), fl ^= FS_EXTENT_FL, ioctl(f, FS_IOC_SETFLAGS, &fl); } for (int i = 0; i < 20000; i++) { int r = i % 3 ? fallocate(f, KEEP, 0, 3 * B) : fallocate(f, PUNCH | KEEP, 5 * B, B); if (!r) okd = 1; else if (errno != EOPNOTSUPP) odd = errno; } kill(k, SIGKILL), waitpid(k, 0, 0); printf("  worked %d, other errors %d\n", okd, odd); } close(f);
    puts("case: conversion"); static const struct { const char *n; int blocks; long hole; int extra; } C[] = {{"empty", 0, 0, 0}, {"three", 3, 0, 0}, {"twelve", 12, 0, 0}, {"thirteen", 13, 0, 0}, {"late", 5, 3, 0}, {"two parts", 5, 1, 1}, {"reserved", 2, 0, 2}};
    for (int i = 0; i < 7; i++) { f = fresh(C[i].blocks, 0); if (C[i].hole && !C[i].extra) fallocate(f, PUNCH | KEEP, 0, C[i].hole * B); if (C[i].extra == 1) fallocate(f, PUNCH | KEEP, B, B); if (C[i].extra == 2) fallocate(f, 0, 0, 5 * B); int fl = 0, g = 0; ioctl(f, FS_IOC_GETFLAGS, &fl); g = fl & ~FS_EXTENT_FL; printf("  %s: off %s", C[i].n, res(ioctl(f, FS_IOC_SETFLAGS, &g))); ioctl(f, FS_IOC_GETFLAGS, &g); printf(" %x", g); if (!(g & FS_EXTENT_FL)) { g |= FS_EXTENT_FL; printf(", on %s", res(ioctl(f, FS_IOC_SETFLAGS, &g))); ioctl(f, FS_IOC_GETFLAGS, &g); printf(" %x", g); } puts(""); show(f); close(f); }
    f = fresh(0, 0); { int fl = 0; ioctl(f, FS_IOC_GETFLAGS, &fl), fl &= ~FS_EXTENT_FL, ioctl(f, FS_IOC_SETFLAGS, &fl); for (int i = 0; i < 30; i++) if (i % 7 != 3) memset(b, 'a' + i % 26, B), pwrite(f, b, B, (long)i * B); fsync(f); show(f); fl |= FS_EXTENT_FL; printf("  a longer one: on %s\n", res(ioctl(f, FS_IOC_SETFLAGS, &fl))); show(f); memset(b, 'Z', B), pwrite(f, b, B, 3l * B), show(f), close(f); }
    puts("case: a file from before extents"); unlink("/d/f"); f = open("/d/f", O_CREAT | O_RDWR, 0600); int fl = 0; ioctl(f, FS_IOC_GETFLAGS, &fl); printf("  flags %x", fl); fl &= ~FS_EXTENT_FL; printf(", without extents %s\n", res(ioctl(f, FS_IOC_SETFLAGS, &fl))); for (int i = 0; i < 30; i++) memset(b, 'a' + i % 26, B), pwrite(f, b, B, (long)i * B); fsync(f); show(f);
    for (int i = 0; i < 8; i++) if (i != 4) printf("  %s: %s\n", T[i].n, res(fallocate(f, T[i].mode, T[i].off * B, T[i].len * B))); show(f); printf("  punch across: %s\n", res(fallocate(f, PUNCH | KEEP, 10 * B + 5, 8 * B))), show(f), printf("  punch the rest: %s\n", res(fallocate(f, PUNCH | KEEP, 0, 99 * B))), show(f), close(f);
    f = fresh(3, 0), ftruncate(f, 20 * B), puts("  a sparse one"), show(f), fallocate(f, 0, 0, 20 * B), puts("  filled"), show(f), close(f); _exit(0); } wait(0);
    printf("umount: %s\n", res(umount("/d"))); puts("TEST PASS extfalloc"); return 0;
}
