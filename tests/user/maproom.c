// How many mappings each call that splits one needs room for: limit - count, 0 to 7.
#define _GNU_SOURCE
#include <errno.h>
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
#define M ((char *)A + 65536)
static void limit(int n) { char b[20]; int f = open("/proc/sys/vm/max_map_count", O_WRONLY); write(f, b, sprintf(b, "%d", n)); close(f); }
static int count(void) { static char b[65536]; int n = 0, r, f = open("/proc/self/maps", 0); while ((r = read(f, b, sizeof b)) > 0) for (int i = 0; i < r; i++) n += b[i] == '\n'; close(f); return n - 1; }
static long bind_(char *p, long l) { unsigned long m = 1; return syscall(SYS_mbind, p, l, 1, &m, 64, 0); }
static const char *const name[] = {"munmap the middle", "munmap the start", "munmap the end", "mmap over the middle", "mmap over the start", "mmap over it all", "mprotect the middle", "mprotect the start", "mprotect the end", "mprotect, no change", "madvise the middle", "madvise the start", "mlock the middle", "mlock the end", "name the middle", "mbind the middle", "mseal the middle", "mremap: shrink the middle", "mremap: move the middle", "mremap: move it all", "mremap: move over another", "mremap: grow in place", "mremap: grow the middle", "mremap: copy", "mremap: leave the old", "remap_file_pages", "brk", "mremap: leave the old, a place given", "mremap: leave all of the old", "mremap: grow the start", "mremap: grow the end", "mremap: grow it all elsewhere", "mremap: move and grow", "mremap: move and shrink", "mremap: shrink it all", "mprotect over two", "munmap over two", "madvise: no longer needed", "pkey_mprotect", "mlockall", "munlockall", "shared mmap", "mmap next to another"};
static long go(int i) {
    char *a = (char *)A; long L = 1 << 20, P = 4096; char *far = (char *)0x280000000ul;
    switch (i) {
    case 0: return munmap(M, P); case 1: return munmap(a, P); case 2: return munmap(a + L - P, P);
    case 3: return (long)mmap(M, P, 1, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); case 4: return (long)mmap(a, P, 1, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); case 5: return (long)mmap(a, L, 1, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    case 6: return mprotect(M, P, 1); case 7: return mprotect(a, P, 1); case 8: return mprotect(a + L - P, P, 1); case 9: return mprotect(M, P, 3);
    case 10: return madvise(M, P, 1); case 11: return madvise(a, P, 1); case 12: return mlock(M, P); case 13: return mlock(a + L - P, P);
    case 14: return prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, M, P, "x"); case 15: return bind_(M, P); case 16: return syscall(462, M, P, 0);
    case 17: return (long)mremap(M, 2 * P, P, 0); case 18: return (long)mremap(M, P, P, 3, far); case 19: return (long)mremap(a, L, L, 3, far); case 20: return (long)mremap(M, P, P, 3, (char *)0x240000000ul + P);
    case 21: return (long)mremap(a, L, L + P, 0); case 22: return (long)mremap(M, P, 2 * P, 1); case 23: return (long)mremap((char *)0x260000000ul, 0, P, 1); case 24: return syscall(SYS_mremap, M, P, P, 5, 0);
    case 25: return syscall(SYS_remap_file_pages, (char *)0x260000000ul + P, P, 0, 3, 0); case 26: { char *b = sbrk(0); return syscall(SYS_brk, b + 65536) == (long)b + 65536 ? 0 : (errno = ENOMEM, -1); }
    case 27: return (long)mremap(M, P, P, 7, far); case 28: return syscall(SYS_mremap, a, L, L, 5, 0); case 29: return (long)mremap(a, P, 2 * P, 1); case 30: mmap(a + L, P, 0, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0); return (long)mremap(a + L - P, P, 2 * P, 1);
    case 31: return (long)mremap((char *)0x240000000ul, 65536, 131072, 1); case 32: return (long)mremap(M, P, 2 * P, 3, far); case 33: return (long)mremap(M, 2 * P, P, 3, far); case 34: return (long)mremap(a, L, P, 0);
    case 35: return mprotect((char *)0x240000000ul - P, 3 * P, 1); case 36: return munmap((char *)0x240000000ul - P, 3 * P);
    case 37: return madvise(M, P, 4); case 38: return pkey_mprotect(M, P, 1, -1); case 39: return mlockall(1); case 40: return munlockall(); case 41: return (long)mmap(0, P, 1, MAP_SHARED | MAP_ANONYMOUS, -1, 0); case 42: return (long)mmap(a + L, P, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    }
    return 0;
}
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0); mkdir("/proc", 0755), mount("p", "/proc", "proc", 0, 0); int st;
    for (int i = 0; i < sizeof name / sizeof *name; i++) {
        printf("%s:", name[i]);
        for (int left = -1; left < 8; left++) {
            fflush(stdout); int k = fork(); if (!k) {
                mmap((char *)A, 1 << 20, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); *M = 1; mmap((char *)0x240000000ul, 65536, 3, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); mmap((char *)0x260000000ul, 65536, 3, MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
                if (i == 31) mmap((char *)0x240000000ul + 65536, 4096, 0, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0); if (i == 35 || i == 36) mmap((char *)0x240000000ul - 8192, 8192, 1, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
                sbrk(0); int n = count(); limit(n + left); errno = 0; long r = go(i); int e = errno; limit(65530); printf(" %s%+d", r == -1 ? strerrorname_np(e) : "ok", count() - n); fflush(stdout), _exit(0);
            }
            waitpid(k, &st, 0); if (st) printf(" status %x", st);
        }
        puts("");
    }
    limit(65530); puts("TEST PASS maproom"); return 0;
}
