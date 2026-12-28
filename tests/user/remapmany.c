// mremap over several mappings: what moves, and that nothing becomes writable.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define A 0x200000000ul
#define B 0x300000000ul
typedef unsigned long ul;
static int ro;
static const char *er(void) { return strerrorname_np(errno); }
static void maps(void) {
    char l[512]; FILE *f = fopen("/proc/self/maps", "r");
    while (fgets(l, sizeof l, f)) { ul a, b, off; char p[8]; int n = 0; sscanf(l, "%lx-%lx %7s %lx %*s %*s %n", &a, &b, p, &off, &n); if (a >= A && a < B + (1ul << 32)) { l[strcspn(l, "\n")] = 0; printf("    %lx-%lx %s %lx %s\n", a, b, p, off, n ? l + n : ""); } }
    fclose(f);
}
static void look(ul a, int n) { printf("    pages"); for (int i = 0; i < n; i++) { char c; int p[2]; pipe(p); printf(" %s", write(p[1], (void *)(a + i * 4096), 1) == 1 && read(p[0], &c, 1) == 1 ? (char[]){c > ' ' ? c : '.', 0} : "-"); close(p[0]), close(p[1]); } puts(""); }
static void setup(int how) {
    mmap((void *)A, 4096, 3, MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1, 0); *(char *)A = 'a';
    if (how != 1) mmap((void *)(A + 4096), 4096, 1, MAP_PRIVATE | MAP_FIXED, ro, 0), *(volatile char *)(A + 4096);
    mmap((void *)(A + 8192), 8192, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0), *(char *)(A + 8192) = 'c', *(char *)(A + 12288) = 'd';
    if (how == 2) syscall(462, A + 8192, 4096, 0); // mseal
}
static void one(const char *what, int how, ul at, ul ol, ul nl, int fl, ul to) {
    fflush(stdout); int st, k = fork(); if (k) { waitpid(k, &st, 0); if (st) printf("    status %x\n", st); return; }
    setup(how); ul r = syscall(SYS_mremap, A + at, ol, nl, fl, to); printf("  %s, %lu+%lu to %lu: ", what, at / 4096, ol / 4096, nl / 4096);
    if (r == -1ul) puts(er()); else printf("%s\n", r == A + at ? "in place" : r == to ? "there" : "elsewhere");
    maps(); look(A, 5); if (r != -1ul && r != A + at) look(r, nl / 4096 > 5 ? 5 : nl / 4096);
    if (r != -1ul && r != A + at) { int e = mprotect((void *)r, nl, 3); printf("    writable: %s\n", e ? er() : "ok"); for (ul i = 0; i < nl && i < 16384; i += 4096) { int z = open("/dev/zero", 0); int n = read(z, (void *)(r + i), 1); printf("    write %lu %s\n", i / 4096, n == 1 ? "ok" : er()); close(z); } }
    fflush(stdout), _exit(0);
}
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0); mkdir("/proc", 0755), mount("p", "/proc", "proc", 0, 0), mkdir("/tmp", 0777), mount("t", "/tmp", "tmpfs", 0, 0);
    int f = open("/tmp/secret", O_CREAT | O_RDWR, 0644); write(f, "secret", 6), ftruncate(f, 4096), close(f);
    int st, k = fork(); if (!k) {
        setresgid(1000, 1000, 1000), setresuid(1000, 1000, 1000); ro = open("/tmp/secret", O_RDONLY);
        printf("case: may move\n"); one("grow", 0, 0, 8192, 12288, 1, 0); one("same", 0, 0, 8192, 8192, 1, 0); one("shrink", 0, 0, 12288, 8192, 1, 0); one("shrink", 0, 0, 12288, 4096, 0, 0); one("grow the last", 0, 8192, 8192, 12288, 1, 0); one("grow the first", 0, 0, 4096, 8192, 1, 0); one("grow from the middle", 0, 8192, 4096, 8192, 1, 0); one("grow from the middle", 0, 8192, 4096, 8192, 0, 0);
        printf("case: fixed\n"); one("same", 0, 0, 8192, 8192, 3, B); one("same", 0, 0, 16384, 16384, 3, B); one("part", 0, 4096, 8192, 8192, 3, B); one("grow", 0, 0, 8192, 12288, 3, B); one("shrink", 0, 0, 12288, 4096, 3, B); one("shrink", 0, 0, 16384, 8192, 3, B); one("with a hole", 1, 0, 12288, 12288, 3, B); one("from a hole", 1, 4096, 8192, 8192, 3, B); one("past the last", 0, 8192, 12288, 12288, 3, B); one("one sealed", 2, 0, 16384, 16384, 3, B); one("onto the next", 0, 0, 4096, 4096, 3, A + 8192);
        printf("case: kept\n"); one("one", 0, 8192, 8192, 8192, 5, 0); one("several", 0, 0, 16384, 16384, 5, 0); one("several, fixed", 0, 0, 16384, 16384, 7, B); one("with a hole, fixed", 1, 0, 12288, 12288, 7, B);
        fflush(stdout), _exit(0);
    }
    waitpid(k, &st, 0); char b[8] = ""; f = open("/tmp/secret", 0), read(f, b, 6); printf("case: the file\n  %s\n", b); puts("TEST PASS remapmany"); return 0;
}
