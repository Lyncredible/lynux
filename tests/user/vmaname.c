#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>
// prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME): [anon:N] / [anon_shmem:N] in
// maps, name rules, splitting and merging, fork, mremap. Identical to Linux 7.0.
#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#define PR_SET_VMA_ANON_NAME 0
#endif
static unsigned long base;
static void maps(const char *tag) {
    char l[512]; FILE *f = fopen("/proc/self/maps", "r"); printf("%s:\n", tag);
    while (fgets(l, sizeof l, f)) { unsigned long s, e; sscanf(l, "%lx-%lx", &s, &e); if (s >= base && e <= base + (64 << 12)) { char *p = strchr(l, ' ') + 1; char *n = strchr(p, '/'); char *b = strchr(p, '['); printf("  +%lx-+%lx %.4s %s", (s - base) >> 12, (e - base) >> 12, p, b && (!n || b < n) ? b : n ? "file\n" : "\n"); } }
    fclose(f);
}
static int sv(void *a, long len, const char *n) { return prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, a, len, n) ? errno : 0; }
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    char *r = mmap(0, 64 << 12, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); base = (unsigned long)r; munmap(r, 64 << 12);
    char *a = mmap(r, 8 << 12, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    char *s = mmap(r + (10 << 12), 2 << 12, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    int fd = open("/proc/self/exe", O_RDONLY);
    char *fp = mmap(r + (14 << 12), 1 << 12, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, 0);
    printf("name 1-3 %d\n", sv(a + 4096, 2 << 12, "foo"));
    printf("name 3-4 same %d\n", sv(a + (3 << 12), 1 << 12, "foo"));
    printf("name 6 %d\n", sv(a + (6 << 12), 1 << 12, "bar baz"));
    printf("shared %d\n", sv(s, 2 << 12, "shm"));
    printf("file %d\n", sv(fp, 1 << 12, "f"));
    printf("bad char %d\n", sv(a, 4096, "a[b"));
    printf("bad dollar %d\n", sv(a, 4096, "a$b"));
    printf("bad nl %d\n", sv(a, 4096, "a\nb"));
    printf("bad backslash %d\n", sv(a, 4096, "a\\b"));
    printf("bad ` %d\n", sv(a, 4096, "a`b"));
    printf("long %d\n", sv(a, 4096, "0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890"));
    printf("len80 %d\n", sv(a + (7 << 12), 4096, "0123456789012345678901234567890123456789012345678901234567890123456789012345678"));
    printf("len81 %d\n", sv(a + (7 << 12), 4096, "01234567890123456789012345678901234567890123456789012345678901234567890123456789"));
    printf("empty %d\n", sv(a + (6 << 12), 4096, ""));
    printf("unaligned %d\n", sv(a + 1, 4096, "x"));
    printf("unmapped %d\n", sv(r + (20 << 12), 4096, "x"));
    printf("partly unmapped %d\n", sv(r + (7 << 12), 2 << 12, "y"));
    printf("bad ptr %d\n", sv(a, 4096, (char *)8));
    printf("bad opt %d\n", prctl(PR_SET_VMA, 1, a, 4096, "x") ? errno : 0);
    printf("zero len %d\n", sv(a, 0, "x"));
    maps("named");
    printf("clear null %d\n", sv(a + (3 << 12), 1 << 12, NULL));
    maps("cleared");
    if (!fork()) { maps("child"); _exit(0); }
    wait(0);
    char *m = mremap(a + 4096, 2 << 12, 2 << 12, MREMAP_MAYMOVE | MREMAP_FIXED, r + (30 << 12)); (void)m;
    maps("mremap");
    FILE *f = fopen("/proc/self/smaps", "r"); char l[512]; while (fgets(l, sizeof l, f)) if (strstr(l, "[anon:")) { printf("smaps: %s", strchr(l, '[')); break; } fclose(f);
    printf("TEST PASS vmaname\n");
    return 0;
}
