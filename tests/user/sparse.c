// Far pages of huge, mostly empty files and mappings.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
typedef unsigned long ul;
static const char *res(long r) { return r < 0 ? strerrorname_np(errno) : "ok"; }
static ul blocks(int f) { struct stat s; fstat(f, &s); return s.st_blocks; }
static void where(int f, const char *n) { struct stat s; fstat(f, &s); printf("  %s: size %lx, blocks %lu, data", n, s.st_size, s.st_blocks); off_t a = 0, b; for (int i = 0; i < 8; i++) { a = lseek(f, a, SEEK_DATA); if (a < 0) { printf(" %s", strerrorname_np(errno)); break; } b = lseek(f, a, SEEK_HOLE); printf(" %lx-%lx", a, b); a = b; } puts(""); }
static void on(const char *n, int f) {
    printf("case: %s\n", n); char c = 0, *p; for (int i = 40; i < 64; i += 5) errno = 0, printf("  ftruncate 1<<%d: %s\n", i, res(ftruncate(f, 1ul << i))); ftruncate(f, 1ul << 50); where(f, "empty");
    printf("  pwrite: %s\n", res(pwrite(f, "x", 1, (1ul << 50) - 1))), printf("  in the middle: %s\n", res(pwrite(f, "yy", 2, (1ul << 40) - 1))); where(f, "written"); printf("  pread: %s", res(pread(f, &c, 1, (1ul << 50) - 1))), printf(" %c", c), printf(", %s", res(pread(f, &c, 1, 1ul << 45))), printf(" %d\n", c);
    p = mmap(0, 8192, 3, MAP_SHARED, f, 1ul << 48); printf("  mmap: %s", res((long)p)); if (p != MAP_FAILED) p[4096] = 'z', printf(", touched"); puts(""); where(f, "touched");
    printf("  punch the middle: %s\n", res(fallocate(f, 3, 4096, (1ul << 49)))); where(f, "punched"); if (p != MAP_FAILED) printf("  there now %d\n", p[4096]); printf("  punch part: %s\n", res(fallocate(f, 3, (1ul << 50) - 100, 50))); where(f, "part"); printf("  punch past the end: %s\n", res(fallocate(f, 3, 1ul << 51, 1ul << 52))); ftruncate(f, 1ul << 40); where(f, "cut"); ftruncate(f, 0); where(f, "emptied");
    pwrite(f, "abc", 3, 0), fallocate(f, 3, 1, 1); char b[4] = ""; pread(f, b, 3, 0); printf("  within a page: %c %d %c\n", b[0], b[1], b[2]); static char q[20000]; memset(q, 'q', sizeof q); pwrite(f, q, sizeof q, 0), fallocate(f, 3, 100, 12000); pread(f, q, sizeof q, 0); int z = 0, lo = -1, hi = 0; for (int i = 0; i < sizeof q; i++) if (!q[i]) { z++, hi = i; if (lo < 0) lo = i; } printf("  over pages: %d zeros, %d to %d\n", z, lo, hi); where(f, "after"); ftruncate(f, 0), pwrite(f, q, 5000, 0), fallocate(f, 3, 0, 5000); where(f, "up to the end"); fallocate(f, 3, 0, 8192); where(f, "past the end"); close(f);
}
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0); mkdir("/t", 0755), mount("t", "/t", "tmpfs", 0, 0); int st;
    puts("case: far away"); static const int s[] = {30, 38, 44, 46}; for (int i = 0; i < 4; i++) for (int how = 0; how < 3; how++) { fflush(stdout); int k = fork(); if (!k) { ul l = 1ul << s[i]; int f = how == 2 ? syscall(447, 0) : -1; if (f >= 0) ftruncate(f, l); if (how == 2 && f < 0) { printf("  1<<%d secret: %s\n", s[i], res(-1)); _exit(0); } char *p = mmap(0, l, 3, (how == 1 ? MAP_PRIVATE | MAP_ANONYMOUS : how == 2 ? MAP_SHARED : MAP_SHARED | MAP_ANONYMOUS) | MAP_NORESERVE, f, 0); printf("  1<<%d %s: %s", s[i], how == 0 ? "shared" : how == 1 ? "private" : "secret", res((long)p)); if (p != MAP_FAILED) p[l - 1] = 1, p[l / 2] = 2, printf(", %d %d %d", p[l - 1], p[l / 2], p[l / 4]); puts(""); fflush(stdout), _exit(0); } waitpid(k, &st, 0); if (st) printf("  status %x\n", st); }
    on("a file of tmpfs", open("/t/f", O_CREAT | O_RDWR, 0600)); on("a memfd", memfd_create("m", 0)); puts("TEST PASS sparse"); return 0;
}
