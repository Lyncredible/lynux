// Which mappings merge after a fork: inherited memory only with its own pieces.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define A 0x200000000ul
#define P 4096ul
static char *a = (char *)A; static char b[1 << 16];
static void *map(int at, int n, int prot) { return mmap(a + at * P, n * P, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); }
static void show(const char *n) { FILE *f = fopen("/proc/self/maps", "r"); unsigned long s, e; char p[5]; printf("  %s:", n); while (fgets(b, sizeof b, f)) if (sscanf(b, "%lx-%lx %4s", &s, &e, p) == 3 && s >= A && s < A + 256 * P && s != A + 48 * P) printf(" %ld-%ld %s", (s - A) / P, (e - A) / P, p); puts(""); fclose(f); }
static void steps(const char *who) {
    printf(" %s\n", who); show("at first"); map(18, 2, 3); show("another after it"); map(14, 2, 3); show("another before it"); a[14 * P] = 1, a[18 * P] = 1; show("written");
    mprotect(a + 17 * P, P, 1); show("its end read-only"); mprotect(a + 17 * P, P, 3); show("and back"); mprotect(a + 16 * P, P, 0), mprotect(a + 16 * P, P, 3); show("its start too");
    munmap(a + 17 * P, P), map(17, 1, 3); show("its end anew"); a[17 * P] = 1; map(40, 1, 3), map(42, 1, 3), map(41, 1, 3); show("new ones"); a[40 * P] = 1, a[42 * P] = 1; map(41, 1, 3); show("a hole filled"); map(34, 2, 3); show("after an untouched one");
    mprotect(a + 50 * P, P, 3); show("pieces of one"); mlock(a + 32 * P, P), munlock(a + 32 * P, P); show("locked and back"); madvise(a + 60 * P, 2 * P, 1), madvise(a + 60 * P, 2 * P, 0); show("advised and back"); mremap(a + 60 * P, 2 * P, 4 * P, 0); show("grown in place"); mremap(a + 60 * P, 2 * P, 2 * P, 3, a + 80 * P), mremap(a + 80 * P, 2 * P, 2 * P, 3, a + 60 * P); show("moved away and back");
    map(150, 2, 3), a[150 * P] = 1, map(155, 2, 3), a[155 * P] = 1; mremap(a + 150 * P, 2 * P, 2 * P, 3, a + 157 * P); show("used, moved to another"); mremap(a + 155 * P, P, P, 3, a + 165 * P), mremap(a + 156 * P, P, P, 3, a + 166 * P); show("two, moved together");
    map(170, 2, 3), map(175, 2, 3); mremap(a + 170 * P, 2 * P, 2 * P, 3, a + 177 * P); show("unused, moved to another"); map(180, 1, 3), map(182, 2, 3); mremap(a + 180 * P, P, 2 * P, 0); show("grown up to another"); map(190, 4, 3), a[190 * P] = 1; syscall(SYS_mremap, a + 190 * P, 2 * P, 2 * P, 5, a + 200 * P), map(202, 1, 3); show("its pages moved"); a[190 * P] = 1; munmap(a + 200 * P, 3 * P); munmap(a + 157 * P, 2 * P), map(157, 1, 3); show("after them");
    unsigned long m = 1; syscall(SYS_mbind, a + 100 * P, 2 * P, 1, &m, 64, 0), syscall(SYS_mbind, a + 102 * P, 2 * P, 1, &m, 64, 0); show("a policy, twice"); syscall(462, a + 110 * P, P, 0), syscall(462, a + 111 * P, P, 0); show("sealed, twice"); prctl(PR_SET_VMA, 0, a + 120 * P, P, "x"), prctl(PR_SET_VMA, 0, a + 121 * P, P, "x"); show("named, twice"); fflush(stdout);
}
int main(void) {
    setvbuf(stdout, 0, _IOFBF, 0); mkdir("/proc", 0755), mount("p", "/proc", "proc", 0, 0); int st;
    for (int g = 0; g < 4; g++) { fflush(stdout); int k = fork(); if (!k) {
        map(16, 2, 3), a[16 * P] = 1, a[17 * P] = 1; map(32, 2, 3); map(48, 6, 3), memset(a + 48 * P, 1, 6 * P), mprotect(a + 50 * P, P, 1); map(60, 2, 3), a[60 * P] = 1; map(100, 4, 3), a[100 * P] = 1, a[102 * P] = 1; map(110, 3, 3), a[110 * P] = 1; map(120, 3, 3), a[120 * P] = 1;
        static const char *const w[] = {"nobody forked", "the child", "the parent", "a grandchild"}; if (g == 0) steps(w[0]); else if (g == 1) { if (!fork()) steps(w[1]), _exit(0); wait(0); } else if (g == 2) { int p[2]; pipe(p); int c = fork(); if (!c) close(p[1]), read(p[0], b, 1), _exit(0); steps(w[2]); close(p[1]); wait(0); } else { if (!fork()) { if (!fork()) steps(w[3]), _exit(0); wait(0), _exit(0); } wait(0); } _exit(0); }
        waitpid(k, &st, 0); if (st) printf("  status %x\n", st); }
    puts("TEST PASS forkmerge"); return 0;
}
